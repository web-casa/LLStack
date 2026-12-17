package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	altchaAlgorithm        = "SHA-256"
	altchaChallengeTTL     = 120 * time.Second
	altchaMaxPayloadBytes  = 4096
	altchaMaxConsumedItems = 16384
	altchaAdaptiveTrigger  = 2
	altchaHMACSettingKey   = "altcha_hmac_key"
)

// AltchaChallenge is the standard ALTCHA v1 challenge payload served to browsers.
type AltchaChallenge struct {
	Algorithm string `json:"algorithm"`
	Challenge string `json:"challenge"`
	MaxNumber int64  `json:"maxnumber"`
	Salt      string `json:"salt"`
	Signature string `json:"signature"`
}

// AltchaPayload is the standard ALTCHA v1 solution payload submitted by clients.
type AltchaPayload struct {
	Algorithm string `json:"algorithm"`
	Challenge string `json:"challenge"`
	Number    int64  `json:"number"`
	Salt      string `json:"salt"`
	Signature string `json:"signature"`
	Took      int64  `json:"took,omitempty"`
}

type altchaEngine struct {
	store  *store.Store
	cipher *crypto.Cipher

	keyMu   sync.Mutex
	hmacKey []byte

	replayMu sync.Mutex
	consumed map[string]time.Time
}

func newAltchaEngine(st *store.Store, cipher *crypto.Cipher) *altchaEngine {
	return &altchaEngine{
		store:    st,
		cipher:   cipher,
		consumed: make(map[string]time.Time),
	}
}

// altchaDifficultyMaxNumber maps (baseDifficulty, recentFailures) -> PoW iteration ceiling.
// Tier 0 (0 failures) solves in ~60-150ms in a browser Web Worker; repeated failures escalate
// work factor exponentially to raise credential-stuffing cost without breaking NAT users.
func altchaDifficultyMaxNumber(difficulty string, failures int) int64 {
	var tiers [4]int64
	switch strings.ToLower(strings.TrimSpace(difficulty)) {
	case "low":
		tiers = [4]int64{25_000, 80_000, 220_000, 600_000}
	case "high":
		tiers = [4]int64{120_000, 300_000, 750_000, 1_500_000}
	default: // "medium"
		tiers = [4]int64{50_000, 150_000, 400_000, 1_000_000}
	}
	switch {
	case failures <= 0:
		return tiers[0]
	case failures <= 2:
		return tiers[1]
	case failures <= 4:
		return tiers[2]
	default:
		return tiers[3]
	}
}

func normalizeCaptchaDifficulty(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low":
		return "low"
	case "high":
		return "high"
	default:
		return "medium"
	}
}

func normalizeCaptchaMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "adaptive":
		return "adaptive"
	default:
		return "always"
	}
}

func (e *altchaEngine) loadOrCreateHMACKey(ctx context.Context) ([]byte, error) {
	e.keyMu.Lock()
	defer e.keyMu.Unlock()
	if len(e.hmacKey) == 32 {
		return e.hmacKey, nil
	}

	if e.store != nil && e.cipher != nil {
		if stored, ok, err := e.store.GetSetting(ctx, altchaHMACSettingKey); err == nil && ok && stored != "" {
			if plain, decErr := e.cipher.DecryptSetting(stored); decErr == nil {
				if raw, hexErr := hex.DecodeString(strings.TrimSpace(plain)); hexErr == nil && len(raw) == 32 {
					e.hmacKey = raw
					return e.hmacKey, nil
				}
			}
		}
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("altcha hmac key generation failed: %w", err)
	}
	if e.store != nil && e.cipher != nil {
		if enc, err := e.cipher.EncryptSetting(hex.EncodeToString(key)); err == nil {
			_ = e.store.SetSetting(ctx, altchaHMACSettingKey, enc)
		}
	}
	e.hmacKey = key
	return e.hmacKey, nil
}

func (e *altchaEngine) signChallenge(key []byte, challengeHex string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(challengeHex))
	return hex.EncodeToString(mac.Sum(nil))
}

// CreateChallenge generates an ALTCHA v1 SHA-256 challenge whose salt cryptographically embeds
// expiration and minimum required maxnumber (preventing pre-harvesting low-difficulty puzzles).
func (e *altchaEngine) CreateChallenge(ctx context.Context, maxNumber int64) (AltchaChallenge, error) {
	if maxNumber < 1_000 {
		maxNumber = 1_000
	}
	key, err := e.loadOrCreateHMACKey(ctx)
	if err != nil {
		return AltchaChallenge{}, err
	}

	saltRand := make([]byte, 12)
	if _, err := rand.Read(saltRand); err != nil {
		return AltchaChallenge{}, fmt.Errorf("altcha salt rng failed: %w", err)
	}

	// Draw secret number uniformly from [maxNumber/5, maxNumber] so trivial guesses near 0
	// cannot bypass PoW work while average browser solve stays fast (~0.6 * maxNumber).
	minNum := maxNumber / 5
	span := maxNumber - minNum + 1
	nBig, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return AltchaChallenge{}, fmt.Errorf("altcha number rng failed: %w", err)
	}
	secretNum := minNum + nBig.Int64()

	expires := time.Now().Add(altchaChallengeTTL).Unix()
	salt := fmt.Sprintf("%s?expires=%d&max=%d", hex.EncodeToString(saltRand), expires, maxNumber)

	sum := sha256.Sum256([]byte(salt + strconv.FormatInt(secretNum, 10)))
	challengeHex := hex.EncodeToString(sum[:])
	sig := e.signChallenge(key, challengeHex)

	return AltchaChallenge{
		Algorithm: altchaAlgorithm,
		Challenge: challengeHex,
		MaxNumber: maxNumber,
		Salt:      salt,
		Signature: sig,
	}, nil
}

// Verify validates a base64-encoded (or raw JSON) ALTCHA v1 solution payload, enforces expiration,
// checks minimum adaptive difficulty, and atomically consumes the challenge against replay attacks.
func (e *altchaEngine) Verify(ctx context.Context, token string, minRequiredMax int64) (bool, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > altchaMaxPayloadBytes {
		return false, nil
	}

	var rawJSON []byte
	if strings.HasPrefix(token, "{") {
		rawJSON = []byte(token)
	} else {
		dec, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(token)
			if err != nil {
				return false, nil
			}
		}
		rawJSON = dec
	}
	if len(rawJSON) > altchaMaxPayloadBytes {
		return false, nil
	}

	var p AltchaPayload
	if err := json.Unmarshal(rawJSON, &p); err != nil {
		return false, nil
	}
	if p.Algorithm != altchaAlgorithm || p.Challenge == "" || p.Salt == "" || p.Signature == "" {
		return false, nil
	}

	// 1. Parse and validate embedded salt parameters (expires & max).
	qIdx := strings.IndexByte(p.Salt, '?')
	if qIdx < 16 {
		return false, nil
	}
	q, err := url.ParseQuery(p.Salt[qIdx+1:])
	if err != nil {
		return false, nil
	}
	expUnix, err := strconv.ParseInt(q.Get("expires"), 10, 64)
	if err != nil {
		return false, nil
	}
	now := time.Now()
	if now.Unix() > expUnix || expUnix > now.Add(altchaChallengeTTL+10*time.Second).Unix() {
		return false, nil
	}
	saltMax, err := strconv.ParseInt(q.Get("max"), 10, 64)
	if err != nil || saltMax < 1_000 {
		return false, nil
	}
	if minRequiredMax > 0 && saltMax < minRequiredMax {
		return false, nil
	}
	if p.Number < 0 || p.Number > saltMax {
		return false, nil
	}

	// 2. Verify HMAC signature in constant time.
	key, err := e.loadOrCreateHMACKey(ctx)
	if err != nil {
		return false, err
	}
	expectedSig := e.signChallenge(key, p.Challenge)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(p.Signature)), []byte(expectedSig)) != 1 {
		return false, nil
	}

	// 3. Verify SHA-256(salt + number) == challenge in constant time.
	sum := sha256.Sum256([]byte(p.Salt + strconv.FormatInt(p.Number, 10)))
	computed := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(p.Challenge)), []byte(computed)) != 1 {
		return false, nil
	}

	// 4. Atomic one-time replay protection.
	if !e.consumeChallenge(p.Challenge, time.Unix(expUnix, 0)) {
		return false, nil
	}
	return true, nil
}

func (e *altchaEngine) consumeChallenge(challenge string, exp time.Time) bool {
	e.replayMu.Lock()
	defer e.replayMu.Unlock()
	now := time.Now()
	if _, already := e.consumed[challenge]; already {
		return false
	}
	if len(e.consumed) >= altchaMaxConsumedItems {
		for k, ts := range e.consumed {
			if now.After(ts) {
				delete(e.consumed, k)
			}
		}
		// Still full under extreme flood -> evict one entry to stay bounded.
		if len(e.consumed) >= altchaMaxConsumedItems {
			for k := range e.consumed {
				delete(e.consumed, k)
				break
			}
		}
	}
	e.consumed[challenge] = exp.Add(5 * time.Second)
	return true
}

// SolveAltchaChallenge solves an ALTCHA v1 SHA-256 challenge and returns its base64-encoded payload.
// Exported for Go integration tests and CLI tooling.
func SolveAltchaChallenge(ch AltchaChallenge) (string, error) {
	if ch.Algorithm != altchaAlgorithm {
		return "", fmt.Errorf("unsupported algorithm %q", ch.Algorithm)
	}
	target := strings.ToLower(ch.Challenge)
	for n := int64(0); n <= ch.MaxNumber; n++ {
		sum := sha256.Sum256([]byte(ch.Salt + strconv.FormatInt(n, 10)))
		if hex.EncodeToString(sum[:]) == target {
			raw, err := json.Marshal(AltchaPayload{
				Algorithm: ch.Algorithm,
				Challenge: ch.Challenge,
				Number:    n,
				Salt:      ch.Salt,
				Signature: ch.Signature,
			})
			if err != nil {
				return "", err
			}
			return base64.StdEncoding.EncodeToString(raw), nil
		}
	}
	return "", errors.New("altcha challenge solution not found within maxnumber")
}
