package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var captchaHTTPClient = &http.Client{Timeout: 8 * time.Second}

// verifyCaptcha verifies a Turnstile or reCAPTCHA token against an allowlisted provider endpoint.
func verifyCaptcha(ctx context.Context, provider, secret, token, ip string) (bool, error) {
	if secret == "" || token == "" {
		return false, nil
	}

	var endpoint string
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "turnstile":
		endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	case "", "recaptcha":
		endpoint = "https://www.google.com/recaptcha/api/siteverify"
	default:
		return false, fmt.Errorf("unsupported captcha provider %q", provider)
	}

	data := url.Values{
		"secret":   []string{secret},
		"response": []string{token},
	}
	if ip != "" {
		data.Set("remoteip", ip)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := captchaHTTPClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	var result struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return false, err
	}

	return result.Success, nil
}
