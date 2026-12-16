//go:build !failpoint

// Package failpoint provides deterministic fault injection points that compile
// to zero-overhead no-ops in production builds (without `-tags failpoint`).
package failpoint

// Enabled reports whether the binary was compiled with `-tags failpoint`.
const Enabled = false

// Hit evaluates a named failpoint. In default production builds it is an inlined no-op.
func Hit(_ string) error {
	return nil
}
