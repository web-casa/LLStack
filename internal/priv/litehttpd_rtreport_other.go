//go:build !linux

package priv

import "time"

func ReadRTReport(string) (RTReportSnapshot, error) {
	return RTReportSnapshot{
		Available:   false,
		Status:      "unavailable",
		Sampled:     true,
		CollectedAt: time.Now().UTC(),
		VHostRates:  []RTReqRate{},
		ExtApps:     []RTExtApp{},
	}, ErrRTReportUnavailable
}
