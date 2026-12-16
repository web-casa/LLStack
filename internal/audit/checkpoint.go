package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/store"
)

const auditCheckpointDomain = "llstack-audit-checkpoint-v1"

// PayloadSigner is satisfied by *backup.SigningKeyring so audit checkpoints use
// the same separated Ed25519 signing keyring with strict domain separation.
type PayloadSigner interface {
	SignPayloadWithPublic(domain string, payload []byte) (keyVersion, pubKeyB64, sigB64 string, err error)
	VerifyPayload(domain, keyVersion string, payload []byte, sigB64 string) error
}

// CheckpointStorage is satisfied by S3Storage (or any backup.Storage) for pushing
// signed audit chain head checkpoints off-host.
type CheckpointStorage interface {
	Save(ctx context.Context, name string, r io.Reader) error
}

// CheckpointPayload is the canonical signed document anchored off-host.
type CheckpointPayload struct {
	SchemaVersion  int    `json:"schema_version"`
	AnchorID       int64  `json:"anchor_id"`
	ChainHead      string `json:"chain_head"`
	TotalEntries   int    `json:"total_entries"`
	ChainedEntries int    `json:"chained_entries"`
	CreatedAt      string `json:"created_at"`
}

// SignedCheckpointEnvelope is the JSON artifact pushed to S3 or Webhook targets.
type SignedCheckpointEnvelope struct {
	Payload      CheckpointPayload `json:"payload"`
	KeyVersion   string            `json:"key_version"`
	PublicKeyB64 string            `json:"public_key_b64"`
	SignatureB64 string            `json:"signature_b64"`
}

// CheckpointManager creates Ed25519-signed checkpoints of the SHA-256 audit
// hash chain and optionally ships them to an external S3 bucket or HTTPS webhook.
type CheckpointManager struct {
	store          *store.Store
	audit          *Service
	signer         PayloadSigner
	s3Provider     func() CheckpointStorage
	httpClient     *http.Client
	allowLocalHTTP bool // strictly for unit tests using httptest.NewServer
}

// NewCheckpointManager constructs a CheckpointManager with SSRF-hardened HTTP egress.
func NewCheckpointManager(st *store.Store, au *Service, signer PayloadSigner, s3Provider func() CheckpointStorage) *CheckpointManager {
	return &CheckpointManager{
		store:      st,
		audit:      au,
		signer:     signer,
		s3Provider: s3Provider,
		httpClient: newSSRFGuardedHTTPClient(10 * time.Second),
	}
}

// List returns recent audit checkpoints (newest first).
func (m *CheckpointManager) List(ctx context.Context, limit int) ([]store.AuditCheckpoint, error) {
	return m.store.ListAuditCheckpoints(ctx, limit)
}

// CreateAndPush verifies the full audit hash chain, signs the chain head with
// Ed25519, ships it to destination ("local" | "s3" | "webhook"), and persists
// the record in audit_checkpoints.
func (m *CheckpointManager) CreateAndPush(ctx context.Context, destination, webhookURL string) (*store.AuditCheckpoint, error) {
	if m.signer == nil {
		return nil, errors.New("signing keyring is not configured")
	}
	destination = strings.ToLower(strings.TrimSpace(destination))
	if destination == "" {
		destination = "local"
	}
	if destination != "local" && destination != "s3" && destination != "webhook" {
		return nil, fmt.Errorf("invalid checkpoint destination %q (allowed: local, s3, webhook)", destination)
	}
	if destination == "webhook" {
		if err := m.validateWebhookURL(webhookURL); err != nil {
			return nil, err
		}
	}

	// Refuse to sign a corrupted audit chain (fail closed).
	rep, err := m.store.VerifyAuditChain(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify audit chain: %w", err)
	}
	if !rep.Valid {
		return nil, fmt.Errorf("refusing to sign corrupted audit chain (broken_at_id=%d): %s", rep.BrokenAtID, rep.Detail)
	}

	var anchorID int64
	if raw, ok, _ := m.store.GetSetting(ctx, "audit.chain.anchor_id"); ok && raw != "" {
		anchorID, _ = strconv.ParseInt(raw, 10, 64)
	}

	now := time.Now().UTC()
	payload := CheckpointPayload{
		SchemaVersion:  1,
		AnchorID:       anchorID,
		ChainHead:      rep.HeadHash,
		TotalEntries:   rep.TotalEntries,
		ChainedEntries: rep.ChainedEntries,
		CreatedAt:      now.Format(time.RFC3339),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	keyVersion, pubB64, sigB64, err := m.signer.SignPayloadWithPublic(auditCheckpointDomain, payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("sign checkpoint: %w", err)
	}

	envelope := SignedCheckpointEnvelope{
		Payload:      payload,
		KeyVersion:   keyVersion,
		PublicKeyB64: pubB64,
		SignatureB64: sigB64,
	}
	envelopeBytes, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return nil, err
	}

	cp := store.AuditCheckpoint{
		ChainHead:      rep.HeadHash,
		AnchorID:       anchorID,
		TotalEntries:   rep.TotalEntries,
		ChainedEntries: rep.ChainedEntries,
		KeyVersion:     keyVersion,
		SignatureB64:   sigB64,
		PayloadJSON:    string(payloadBytes),
		Destination:    destination,
		Status:         "pushed",
	}

	var pushErr error
	switch destination {
	case "local":
		cp.RemoteRef = "local"
		cp.Status = "local_only"
	case "s3":
		var s3 CheckpointStorage
		if m.s3Provider != nil {
			s3 = m.s3Provider()
		}
		if s3 == nil {
			pushErr = errors.New("S3 / R2 storage is not configured")
		} else {
			headShort := rep.HeadHash
			if len(headShort) > 12 {
				headShort = headShort[:12]
			}
			objKey := fmt.Sprintf("audit-checkpoints/%s-%s.json", now.Format("20060102T150405Z"), headShort)
			cp.RemoteRef = objKey
			if err := s3.Save(ctx, objKey, bytes.NewReader(envelopeBytes)); err != nil {
				pushErr = fmt.Errorf("s3 checkpoint upload: %w", err)
			}
		}
	case "webhook":
		cp.RemoteRef = sanitizeWebhookRef(webhookURL)
		if err := m.postWebhook(ctx, webhookURL, envelopeBytes); err != nil {
			pushErr = err
		}
	}

	if pushErr != nil {
		cp.Status = "failed"
		cp.ErrorMessage = pushErr.Error()
	}

	id, dbErr := m.store.InsertAuditCheckpoint(ctx, cp)
	if dbErr != nil {
		return nil, dbErr
	}
	cp.ID = id
	cp.CreatedAt = payload.CreatedAt

	if m.audit != nil {
		result := "success"
		if pushErr != nil {
			result = "failed"
		}
		_ = m.audit.Write(ctx, Event{
			Action: "audit.checkpoint",
			Target: destination,
			Result: result,
			Extra: map[string]any{
				"checkpoint_id": cp.ID,
				"chain_head":    cp.ChainHead,
				"key_version":   cp.KeyVersion,
				"remote_ref":    cp.RemoteRef,
				"error":         cp.ErrorMessage,
			},
		})
	}
	return &cp, pushErr
}

// VerifyCheckpoint verifies a stored AuditCheckpoint's Ed25519 signature AND
// cross-checks every redundant DB column against the signed canonical payload.
func (m *CheckpointManager) VerifyCheckpoint(cp store.AuditCheckpoint) error {
	if m.signer == nil {
		return errors.New("signing keyring is not configured")
	}
	if err := m.signer.VerifyPayload(auditCheckpointDomain, cp.KeyVersion, []byte(cp.PayloadJSON), cp.SignatureB64); err != nil {
		return err
	}
	var payload CheckpointPayload
	if err := json.Unmarshal([]byte(cp.PayloadJSON), &payload); err != nil {
		return fmt.Errorf("parse signed checkpoint payload: %w", err)
	}
	if payload.ChainHead != cp.ChainHead ||
		payload.AnchorID != cp.AnchorID ||
		payload.TotalEntries != cp.TotalEntries ||
		payload.ChainedEntries != cp.ChainedEntries {
		return errors.New("checkpoint DB columns do not match signed payload")
	}
	return nil
}

// sanitizeWebhookRef strips query strings, fragments, and credentials before persisting
// webhook destinations into audit_checkpoints or audit_logs.
func sanitizeWebhookRef(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "webhook"
	}
	return fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, u.Path)
}

func (m *CheckpointManager) validateWebhookURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("webhook_url is required when destination is webhook")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid webhook_url: %w", err)
	}
	if u.User != nil {
		return errors.New("webhook_url must not contain embedded credentials")
	}
	if u.Host == "" {
		return errors.New("webhook_url must include a host")
	}
	if m.allowLocalHTTP {
		if u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("webhook_url must use http or https")
		}
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("webhook_url must use https")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local") || strings.HasSuffix(strings.ToLower(host), ".internal") {
		return errors.New("webhook_url cannot target local/internal hostnames")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if isBlockedIP(ip) {
			return errors.New("webhook_url cannot target private, loopback, or link-local IP addresses")
		}
	}
	return nil
}

func (m *CheckpointManager) postWebhook(ctx context.Context, webhookURL string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LLStack-Audit-Checkpoint/2.0")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func newSSRFGuardedHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			var safeIP net.IP
			for _, ipAddr := range ips {
				addrIP, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok {
					return nil, errors.New("unparseable resolved IP")
				}
				if isBlockedIP(addrIP.Unmap()) {
					return nil, fmt.Errorf("blocked webhook egress to non-public IP %s", addrIP.String())
				}
				if safeIP == nil {
					safeIP = ipAddr.IP
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are disabled for audit checkpoint webhooks")
		},
	}
}

var blockedIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved / broadcast 255.255.255.255
	netip.MustParsePrefix("64:ff9b::/96"),       // NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),     // NAT64 local-use
	netip.MustParsePrefix("2002::/16"),          // 6to4
	netip.MustParsePrefix("2001:db8::/32"),      // Documentation
	netip.MustParsePrefix("100::/64"),           // Discard-only
}

func isBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() ||
		!ip.IsGlobalUnicast() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	for _, p := range blockedIPPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
