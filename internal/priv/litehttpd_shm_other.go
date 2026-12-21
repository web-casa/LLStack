//go:build !linux

package priv

func ReadLitehttpdMetricsSHM(string) (SHMMetrics, string, error) {
	return SHMMetrics{}, "unavailable", ErrShmUnavailable
}

func BumpLitehttpdPolicyEpoch(string) (uint64, string, error) {
	return 0, "unsupported_legacy", nil
}
