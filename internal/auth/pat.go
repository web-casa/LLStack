package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// PAT, CLI/dış API erişimi için Personal Access Token (ARCHITECTURE §9.1):
// 256-bit rastgele "ap_" ön ekli, SHA-256 hash saklanır, yalnızca bir kez döner.

// NewPAT generates a cryptographically random PAT ("ap_" + 64 hex), failing closed on CSPRNG error.
func NewPAT() (string, error) {
	h, err := RandHex(32)
	if err != nil {
		return "", err
	}
	return "ap_" + h, nil
}

// HashPAT hashes a PAT with SHA-256 for database lookup.
func HashPAT(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// VerifyPAT compares the token hash in constant time.
func VerifyPAT(token, hash string) bool {
	got := HashPAT(token)
	return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
}
