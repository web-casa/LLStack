// Package backup — S3 ve Cloudflare R2 uyumlu uzak depolama motoru.
// AWS Signature Version 4 (SigV4) protokolünü saf Go (pure-Go) ile uygular;
// harici ağır AWS SDK bağımlılığı içermez.
package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// S3Config, S3 / Cloudflare R2 bağlantı yapılandırması.
type S3Config struct {
	Endpoint                 string `json:"endpoint"`   // örn: "https://<account_id>.r2.cloudflarestorage.com" veya "https://s3.amazonaws.com"
	Bucket                   string `json:"bucket"`     // bucket adı
	Region                   string `json:"region"`     // örn: "auto" (R2 için) veya "us-east-1"
	AccessKey                string `json:"access_key"` // Access Key ID
	SecretKey                string `json:"secret_key"` // Secret Access Key
	StagingDir               string `json:"-"`          // Disk-backed staging dir (DataDir/tmp) to avoid PrivateTmp tmpfs OOM
	ResponseHeaderTimeoutSec int    `json:"response_header_timeout_sec,omitempty"`
}

// S3Storage, backup.Storage arayüzünü S3 REST API üzerinden uygular.
type S3Storage struct {
	cfg        S3Config
	httpClient *http.Client
}

// isBlockedS3Addr blocks link-local, cloud metadata (169.254.0.0/16, fe80::/10),
// multicast, and unspecified destinations after DNS resolution to mitigate S3 SSRF.
func isBlockedS3Addr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func safeS3DialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid s3 endpoint address %q: %w", addr, err)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if isBlockedS3Addr(ip) {
				return nil, fmt.Errorf("s3 endpoint blocked: disallowed target IP %s", ip)
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve s3 endpoint host %q: %w", host, err)
		}
		var lastErr error
		for _, ip := range ips {
			if isBlockedS3Addr(ip) {
				return nil, fmt.Errorf("s3 endpoint blocked: host %q resolved to disallowed IP %s", host, ip)
			}
		}
		for _, ip := range ips {
			conn, dErr := base.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		return nil, lastErr
	}
}

// NewS3Storage constructs an S3 / Cloudflare R2 storage backend with post-DNS metadata SSRF
// protection and disabled HTTP redirect following (preventing SigV4 header leakage).
func NewS3Storage(cfg S3Config) *S3Storage {
	if cfg.Region == "" {
		cfg.Region = "auto"
	}
	if !strings.HasPrefix(cfg.Endpoint, "http://") && !strings.HasPrefix(cfg.Endpoint, "https://") {
		cfg.Endpoint = "https://" + cfg.Endpoint
	}
	cfg.Endpoint = strings.TrimRight(cfg.Endpoint, "/")

	respHdrTimeout := 5 * time.Minute
	if cfg.ResponseHeaderTimeoutSec > 0 {
		sec := cfg.ResponseHeaderTimeoutSec
		if sec < 3 {
			sec = 3
		}
		if sec > 600 {
			sec = 600
		}
		respHdrTimeout = time.Duration(sec) * time.Second
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &S3Storage{
		cfg: cfg,
		// No hard overall http.Client.Timeout so multi-GB backup PUTs respect caller ctx;
		// transport timeouts still guard against stalled dials/TLS/response headers.
		httpClient: &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				DialContext:           safeS3DialContext(dialer),
				TLSHandshakeTimeout:   15 * time.Second,
				ResponseHeaderTimeout: respHdrTimeout,
				IdleConnTimeout:       90 * time.Second,
			},
		},
	}
}

func (s *S3Storage) objectURL(objectKey string) string {
	cleanKey := strings.TrimLeft(objectKey, "/")
	parts := strings.Split(cleanKey, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return fmt.Sprintf("%s/%s/%s", s.cfg.Endpoint, url.PathEscape(s.cfg.Bucket), strings.Join(parts, "/"))
}

// Save streams r to a private 0600 temp file (in StagingDir when configured) to measure exact
// Content-Length & SHA-256 without buffering gigabyte site backups into RAM, then streams PUT to S3/R2.
func (s *S3Storage) Save(ctx context.Context, name string, r io.Reader) error {
	if s.cfg.StagingDir != "" {
		if err := os.MkdirAll(s.cfg.StagingDir, 0o700); err != nil {
			return fmt.Errorf("s3 staging dir: %w", err)
		}
	}
	tmp, err := os.CreateTemp(s.cfg.StagingDir, ".llstack-s3put-*")
	if err != nil {
		return fmt.Errorf("s3 temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	defer tmp.Close()
	_ = tmp.Chmod(0o600)

	h := sha256.New()
	size, err := io.Copy(tmp, io.TeeReader(r, h))
	if err != nil {
		return fmt.Errorf("veri okunamadı: %w", err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	payloadHash := hex.EncodeToString(h.Sum(nil))

	u := s.objectURL(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, tmp)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	s.signRequestWithHash(req, payloadHash)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		// Best-effort remote cleanup with detached timeout in case the server committed the object
		// before the connection reset/timed out while sending the HTTP response.
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = s.Delete(cleanCtx, name)
		cancel()
		return fmt.Errorf("s3 put isteği: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("s3 put başarısız (%d): %s", resp.StatusCode, string(body))
	}
	return nil
}

// Open, S3/R2'den nesneyi indirir (GET).
func (s *S3Storage) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	u := s.objectURL(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	s.signRequest(req, nil)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 get isteği: %w", err)
	}

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("s3 get başarısız (%d): %s", resp.StatusCode, string(body))
	}
	return resp.Body, nil
}

// Delete, S3/R2'deki nesneyi siler (DELETE).
func (s *S3Storage) Delete(ctx context.Context, name string) error {
	ctrlCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	u := s.objectURL(name)
	req, err := http.NewRequestWithContext(ctrlCtx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}

	s.signRequest(req, nil)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 delete isteği: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("s3 delete başarısız (%d): %s", resp.StatusCode, string(body))
	}
	return nil
}

// List lists all object keys in the bucket using ListObjectsV2 pagination.
func (s *S3Storage) List(ctx context.Context) ([]string, error) {
	type Contents struct {
		Key string `xml:"Key"`
	}
	type ListBucketResult struct {
		Contents              []Contents `xml:"Contents"`
		IsTruncated           bool       `xml:"IsTruncated"`
		NextContinuationToken string     `xml:"NextContinuationToken"`
	}

	var keys []string
	var contToken string
	const maxPages = 1000
	for page := 0; page < maxPages; page++ {
		pageCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		u := fmt.Sprintf("%s/%s?list-type=2", s.cfg.Endpoint, url.PathEscape(s.cfg.Bucket))
		if contToken != "" {
			u += "&continuation-token=" + url.QueryEscape(contToken)
		}
		req, err := http.NewRequestWithContext(pageCtx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		s.signRequest(req, nil)

		resp, err := s.httpClient.Do(req)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("s3 list isteği: %w", err)
		}
		if resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			cancel()
			return nil, fmt.Errorf("s3 list başarısız (%d): %s", resp.StatusCode, string(body))
		}
		var res ListBucketResult
		decErr := xml.NewDecoder(resp.Body).Decode(&res)
		resp.Body.Close()
		cancel()
		if decErr != nil {
			return nil, fmt.Errorf("s3 list xml parse: %w", decErr)
		}
		for _, c := range res.Contents {
			keys = append(keys, c.Key)
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			return keys, nil
		}
		contToken = res.NextContinuationToken
	}
	return nil, fmt.Errorf("s3 list exceeded %d pages without completing pagination", maxPages)
}

// TestConnection verifies write AND delete permissions on S3/R2 within a bounded control timeout.
func (s *S3Storage) TestConnection(ctx context.Context) error {
	ctrlCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	testFile := fmt.Sprintf("llstack-test-%d.txt", time.Now().UTC().UnixNano())
	testContent := []byte("llstack s3 connection test ok")

	if err := s.Save(ctrlCtx, testFile, bytes.NewReader(testContent)); err != nil {
		return fmt.Errorf("yazma testi başarısız: %w", err)
	}
	if err := s.Delete(ctrlCtx, testFile); err != nil {
		return fmt.Errorf("silme testi başarısız: %w", err)
	}
	return nil
}

// --- AWS Signature Version 4 (SigV4) ---

func (s *S3Storage) signRequest(req *http.Request, payload []byte) {
	s.signRequestWithHash(req, hex.EncodeToString(hashSHA256(payload)))
}

func (s *S3Storage) signRequestWithHash(req *http.Request, payloadHash string) {
	now := time.Now().UTC()
	dateStamp := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("Host", req.URL.Host)

	// Payload SHA256
	req.Header.Set("x-amz-content-sha256", payloadHash)

	// Canonical headers
	headers := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		headers = append(headers, "content-type")
	}
	sort.Strings(headers)

	var canonicalHeaders strings.Builder
	for _, h := range headers {
		canonicalHeaders.WriteString(fmt.Sprintf("%s:%s\n", h, strings.TrimSpace(req.Header.Get(h))))
	}
	signedHeaders := strings.Join(headers, ";")

	// Canonical URI & Query
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := s.buildCanonicalQuery(req.URL.Query())

	canonicalReq := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s",
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	)

	// String to sign
	service := "s3"
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, s.cfg.Region, service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s",
		amzDate,
		credentialScope,
		hex.EncodeToString(hashSHA256([]byte(canonicalReq))),
	)

	// Signature
	signingKey := getSignatureKey(s.cfg.SecretKey, dateStamp, s.cfg.Region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	// Authorization Header
	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.cfg.AccessKey,
		credentialScope,
		signedHeaders,
		signature,
	)
	req.Header.Set("Authorization", authHeader)
}

func (s *S3Storage) buildCanonicalQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	var keys []string
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf strings.Builder
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte('&')
		}
		buf.WriteString(url.QueryEscape(k))
		v := values.Get(k)
		if v != "" {
			buf.WriteByte('=')
			buf.WriteString(url.QueryEscape(v))
		}
	}
	return buf.String()
}

func hashSHA256(data []byte) []byte {
	h := sha256.New()
	h.Write(data)
	return h.Sum(nil)
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func getSignatureKey(secret, dateStamp, regionName, serviceName string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(regionName))
	kService := hmacSHA256(kRegion, []byte(serviceName))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	return kSigning
}

// Ensure S3Storage implements Storage
var _ Storage = (*S3Storage)(nil)
var _ = path.Base
