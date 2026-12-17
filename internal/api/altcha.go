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
	Algorithm  string `json:"algorithm"`
	Challenge  string `json:"challenge"`
	MaxNumber  int64  `json:"maxnumber"`
	Salt       string `json:"salt"`
	Signature  string `json:"signature"`
	TTLSeconds int    `json:"ttl_seconds"`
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

type altchaVerifyStatus int

const (
	altchaOK altchaVerifyStatus = iota
	altchaInvalid
	altchaDifficultyTooLow
	altchaReplayed
	altchaCapacityFull
)

type altchaEngine struct {
	store  *store.Store
	cipher *crypto.Cipher

	keyMu   sync.RWMutex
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
	e.keyMu.RLock()
	if len(e.hmacKey) == 32 {
		key := e.hmacKey
		e.keyMu.RUnlock()
		return key, nil
	}
	e.keyMu.RUnlock()

	e.keyMu.Lock()
	defer e.keyMu.Unlock()
	if len(e.hmacKey) == 32 {
		return e.hmacKey, nil
	}

	if e.store != nil && e.cipher != nil {
		stored, ok, err := e.store.GetSetting(ctx, altchaHMACSettingKey)
		if err != nil {
			return nil, fmt.Errorf("altcha hmac key read failed: %w", err)
		}
		if ok {
			if strings.TrimSpace(stored) == "" {
				return nil, errors.New("altcha hmac key setting is empty")
			}
			plain, decErr := e.cipher.DecryptSetting(stored)
			if decErr != nil {
				return nil, fmt.Errorf("altcha hmac key decrypt failed: %w", decErr)
			}
			raw, hexErr := hex.DecodeString(strings.TrimSpace(plain))
			if hexErr != nil || len(raw) != 32 {
				return nil, errors.New("altcha hmac key format invalid")
			}
			e.hmacKey = raw
			return e.hmacKey, nil
		}
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("altcha hmac key generation failed: %w", err)
	}
	if e.store != nil && e.cipher != nil {
		enc, err := e.cipher.EncryptSetting(hex.EncodeToString(key))
		if err != nil {
			return nil, fmt.Errorf("altcha hmac key encrypt failed: %w", err)
		}
		// Atomic insert-or-read prevents split keys if multiple processes start simultaneously.
		winnerEnc, err := e.store.CreateSettingIfAbsent(ctx, altchaHMACSettingKey, enc)
		if err != nil {
			return nil, fmt.Errorf("altcha hmac key persist failed: %w", err)
		}
		plain, decErr := e.cipher.DecryptSetting(winnerEnc)
		if decErr != nil {
			return nil, fmt.Errorf("altcha hmac key verify decrypt failed: %w", decErr)
		}
		raw, hexErr := hex.DecodeString(strings.TrimSpace(plain))
		if hexErr != nil || len(raw) != 32 {
			return nil, errors.New("altcha hmac key persisted format invalid")
		}
		key = raw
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
		Algorithm:  altchaAlgorithm,
		Challenge:  challengeHex,
		MaxNumber:  maxNumber,
		Salt:       salt,
		Signature:  sig,
		TTLSeconds: int(altchaChallengeTTL.Seconds()),
	}, nil
}

// Verify validates a base64-encoded (or raw JSON) ALTCHA v1 solution payload, enforces expiration,
// checks minimum adaptive difficulty, and atomically consumes the challenge against replay attacks.
func (e *altchaEngine) Verify(ctx context.Context, token string, minRequiredMax int64) (bool, error) {
	status, err := e.VerifyDetailed(ctx, token, minRequiredMax)
	return status == altchaOK, err
}

// VerifyDetailed validates an ALTCHA v1 solution and distinguishes difficulty-escalation mismatch
// and replay-table saturation from invalid/forged payloads.
func (e *altchaEngine) VerifyDetailed(ctx context.Context, token string, minRequiredMax int64) (altchaVerifyStatus, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > altchaMaxPayloadBytes {
		return altchaInvalid, nil
	}

	var rawJSON []byte
	if strings.HasPrefix(token, "{") {
		rawJSON = []byte(token)
	} else {
		dec, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(token)
			if err != nil {
				return altchaInvalid, nil
			}
		}
		rawJSON = dec
	}
	if len(rawJSON) > altchaMaxPayloadBytes {
		return altchaInvalid, nil
	}

	var p AltchaPayload
	if err := json.Unmarshal(rawJSON, &p); err != nil {
		return altchaInvalid, nil
	}
	if p.Algorithm != altchaAlgorithm || p.Challenge == "" || p.Salt == "" || p.Signature == "" {
		return altchaInvalid, nil
	}

	// 1. Parse and validate embedded salt parameters (expires & max).
	qIdx := strings.IndexByte(p.Salt, '?')
	if qIdx < 16 {
		return altchaInvalid, nil
	}
	q, err := url.ParseQuery(p.Salt[qIdx+1:])
	if err != nil {
		return altchaInvalid, nil
	}
	expUnix, err := strconv.ParseInt(q.Get("expires"), 10, 64)
	if err != nil {
		return altchaInvalid, nil
	}
	now := time.Now()
	if now.Unix() > expUnix || expUnix > now.Add(altchaChallengeTTL+10*time.Second).Unix() {
		return altchaInvalid, nil
	}
	saltMax, err := strconv.ParseInt(q.Get("max"), 10, 64)
	if err != nil || saltMax < 1_000 {
		return altchaInvalid, nil
	}
	if p.Number < 0 || p.Number > saltMax {
		return altchaInvalid, nil
	}

	// 2. Verify HMAC signature in constant time.
	key, err := e.loadOrCreateHMACKey(ctx)
	if err != nil {
		return altchaInvalid, err
	}
	expectedSig := e.signChallenge(key, p.Challenge)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(p.Signature)), []byte(expectedSig)) != 1 {
		return altchaInvalid, nil
	}

	// 3. Verify SHA-256(salt + number) == challenge in constant time.
	sum := sha256.Sum256([]byte(p.Salt + strconv.FormatInt(p.Number, 10)))
	computed := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(p.Challenge)), []byte(computed)) != 1 {
		return altchaInvalid, nil
	}

	// 4. Enforce minimum adaptive difficulty AFTER verifying cryptographic authenticity so only
	// genuinely solved lower-tier challenges trigger the non-penalizing escalation signal.
	if minRequiredMax > 0 && saltMax < minRequiredMax {
		return altchaDifficultyTooLow, nil
	}

	// 5. Atomic one-time replay protection (SQLite-backed when Store is attached; fail-closed at capacity).
	return e.consumeChallenge(ctx, strings.ToLower(p.Challenge), time.Unix(expUnix, 0))
}

func (e *altchaEngine) consumeChallenge(ctx context.Context, challenge string, exp time.Time) (altchaVerifyStatus, error) {
	expWithGrace := exp.Add(5 * time.Second)
	if e.store != nil {
		ok, full, err := e.store.ConsumeAltchaChallenge(ctx, challenge, expWithGrace.Unix(), altchaMaxConsumedItems)
		if err != nil {
			return altchaInvalid, err
		}
		if full {
			return altchaCapacityFull, nil
		}
		if !ok {
			return altchaReplayed, nil
		}
		return altchaOK, nil
	}

	e.replayMu.Lock()
	defer e.replayMu.Unlock()
	now := time.Now()
	if _, already := e.consumed[challenge]; already {
		return altchaReplayed, nil
	}
	if len(e.consumed) >= altchaMaxConsumedItems {
		for k, ts := range e.consumed {
			if now.After(ts) {
				delete(e.consumed, k)
			}
		}
		// Still full with unexpired entries -> fail closed (never evict valid replay guards).
		if len(e.consumed) >= altchaMaxConsumedItems {
			return altchaCapacityFull, nil
		}
	}
	e.consumed[challenge] = expWithGrace
	return altchaOK, nil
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
