package sftp

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// randPassword generates a cryptographically secure random password using rejection sampling
// (no modulo bias, fail-closed on CSPRNG error — never falls back to timestamps).
func randPassword(n int) (string, error) {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	max := big.NewInt(int64(len(alphabet)))
	out := make([]byte, n)
	for i := range out {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("crypto/rand password generation failed: %w", err)
		}
		out[i] = alphabet[idx.Int64()]
	}
	return string(out), nil
}
