// Package alerts provides SSRF-hardened outbound alerting (HTTPS Webhook, Telegram,
// and lightweight outbound SMTP Relay) plus SPF/DKIM/DMARC DNS deliverability diagnostics.
// LLStack intentionally does NOT bundle a local MTA/mailserver (Postfix/Dovecot).
package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var blockedIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-local / Cloud Metadata
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use
	netip.MustParsePrefix("2001::/32"),       // Teredo tunneling
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID (deprecated)
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("100::/64"),        // Discard-only
}

// IsBlockedIP reports whether ip resolves to loopback, private, CGNAT, link-local,
// cloud metadata, multicast, NAT64, or non-public address space (after IPv4-in-IPv6 unmapping).
func IsBlockedIP(ip netip.Addr) bool {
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

// SafeDialContext resolves host at dial time, validates EVERY resolved IP against IsBlockedIP,
// and pins the connection directly to the verified public IP to defeat DNS rebinding.
func SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip) {
			return nil, fmt.Errorf("blocked outbound egress to non-public IP %s", ip.String())
		}
		d := &net.Dialer{Timeout: 8 * time.Second}
		return d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	var safeIP netip.Addr
	for _, ipAddr := range ips {
		parsed, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, errors.New("unparseable resolved IP")
		}
		if IsBlockedIP(parsed) {
			return nil, fmt.Errorf("blocked outbound egress to non-public IP %s", parsed.String())
		}
		if !safeIP.IsValid() {
			safeIP = parsed.Unmap()
		}
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	return d.DialContext(ctx, network, net.JoinHostPort(safeIP.String(), port))
}

// NewSSRFGuardedClient creates an HTTP client using SafeDialContext and strictly disabling 3xx redirects.
func NewSSRFGuardedClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: SafeDialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("HTTP redirects are disabled for outbound alert webhooks")
		},
	}
}

// WebhookConfig configures an HTTPS alert webhook.
type WebhookConfig struct {
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

// TelegramConfig configures a Telegram Bot API alert channel.
type TelegramConfig struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

// SMTPConfig configures a lightweight outbound SMTP relay (STARTTLS or SMTPS).
type SMTPConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	To       string `json:"to"`
	UseTLS   bool   `json:"use_tls"`
}

// Payload is the structured alert message delivered to channels.
type Payload struct {
	EventType string `json:"event_type"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// ValidateWebhookURL enforces HTTPS scheme and rejects literal private/loopback hosts.
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid webhook URL: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("webhook URL must use https://")
	}
	host := u.Hostname()
	if host == "" || strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local") {
		return fmt.Errorf("forbidden webhook host: %q", host)
	}
	if ip, err := netip.ParseAddr(host); err == nil && IsBlockedIP(ip) {
		return fmt.Errorf("webhook target IP %s is blocked", ip.String())
	}
	return nil
}

// SendWebhook dispatches a signed JSON payload using the Dial-time SSRF-guarded client.
func SendWebhook(ctx context.Context, client *http.Client, cfg WebhookConfig, p Payload) error {
	if err := ValidateWebhookURL(cfg.URL); err != nil {
		return err
	}
	if client == nil {
		client = NewSSRFGuardedClient(10 * time.Second)
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LLStack-Alert/2.0")
	if cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.Secret))
		mac.Write(body)
		req.Header.Set("X-LLStack-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// SendTelegram sends an alert via the pinned official Telegram Bot API.
func SendTelegram(ctx context.Context, client *http.Client, cfg TelegramConfig, p Payload) error {
	tok := strings.TrimSpace(cfg.BotToken)
	chat := strings.TrimSpace(cfg.ChatID)
	if tok == "" || chat == "" || strings.ContainsAny(tok, "/? \r\n") {
		return errors.New("invalid telegram bot_token or chat_id")
	}
	if client == nil {
		client = NewSSRFGuardedClient(10 * time.Second)
	}
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", tok)
	text := fmt.Sprintf("[%s] %s\n%s\n(%s)", strings.ToUpper(p.Severity), p.Title, p.Message, p.Timestamp)
	body, _ := json.Marshal(map[string]string{"chat_id": chat, "text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram API returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// SendSMTP relays a notification email over an SSRF-guarded STARTTLS/TLS SMTP connection.
func SendSMTP(ctx context.Context, cfg SMTPConfig, p Payload) error {
	host := strings.TrimSpace(cfg.Host)
	if host == "" || strings.ContainsAny(host, " \r\n") {
		return errors.New("invalid SMTP host")
	}
	port := cfg.Port
	if port <= 0 {
		port = 587
	}
	if port != 25 && port != 465 && port != 587 && port != 2525 {
		return fmt.Errorf("unsupported SMTP relay port %d (allowed: 25, 465, 587, 2525)", port)
	}
	from := strings.TrimSpace(cfg.From)
	to := strings.TrimSpace(cfg.To)
	if !strings.Contains(from, "@") || !strings.Contains(to, "@") || strings.ContainsAny(from+to, "\r\n<> ") {
		return errors.New("invalid SMTP from/to address")
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := SafeDialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	defer conn.Close()

	var client *smtp.Client
	if cfg.UseTLS || port == 465 {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("smtp tls handshake: %w", err)
		}
		client, err = smtp.NewClient(tlsConn, host)
	} else {
		client, err = smtp.NewClient(conn, host)
		if err == nil {
			if ok, _ := client.Extension("STARTTLS"); ok {
				if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
					client.Close()
					return fmt.Errorf("smtp starttls: %w", err)
				}
			}
		}
	}
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Quit()

	if cfg.Username != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: [LLStack %s] %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n\r\nEvent: %s\r\nTime: %s\r\n",
		from, to, strings.ToUpper(p.Severity), sanitizeHeader(p.Title), p.Message, p.EventType, p.Timestamp)
	if _, err := wc.Write([]byte(msg)); err != nil {
		wc.Close()
		return err
	}
	return wc.Close()
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", " ").Replace(s)
}

// MailDNSReport summarizes SPF, DMARC, DKIM, and MX DNS records for a domain.
type MailDNSReport struct {
	Domain       string   `json:"domain"`
	MXRecords    []string `json:"mx_records"`
	SPFRecord    string   `json:"spf_record"`
	SPFOk        bool     `json:"spf_ok"`
	DMARCRecord  string   `json:"dmarc_record"`
	DMARCOk      bool     `json:"dmarc_ok"`
	DKIMSelector string   `json:"dkim_selector"`
	DKIMRecord   string   `json:"dkim_record"`
	DKIMOk       bool     `json:"dkim_ok"`
}

// CheckMailDNS inspects live MX, SPF, DMARC, and DKIM TXT records for a domain.
func CheckMailDNS(ctx context.Context, domain, dkimSelector string) MailDNSReport {
	if dkimSelector == "" {
		dkimSelector = "default"
	}
	rep := MailDNSReport{Domain: domain, DKIMSelector: dkimSelector, MXRecords: []string{}}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := net.DefaultResolver

	if mxs, err := r.LookupMX(c, domain); err == nil {
		for _, mx := range mxs {
			rep.MXRecords = append(rep.MXRecords, fmt.Sprintf("%s (pref %d)", strings.TrimSuffix(mx.Host, "."), mx.Pref))
		}
	}
	if txts, err := r.LookupTXT(c, domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				rep.SPFRecord = t
				rep.SPFOk = true
				break
			}
		}
	}
	if txts, err := r.LookupTXT(c, "_dmarc."+domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
				rep.DMARCRecord = t
				rep.DMARCOk = true
				break
			}
		}
	}
	if txts, err := r.LookupTXT(c, dkimSelector+"._domainkey."+domain); err == nil {
		for _, t := range txts {
			if strings.Contains(strings.ToLower(t), "v=dkim1") || strings.Contains(strings.ToLower(t), "p=") {
				rep.DKIMRecord = t
				rep.DKIMOk = true
				break
			}
		}
	}
	return rep
}
