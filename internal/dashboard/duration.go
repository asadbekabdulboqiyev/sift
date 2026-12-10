package dashboard

// duration.go - one rule for measured durations that become sealed evidence.

import "time"

// positiveDuration keeps a measured duration usable as evidence. A run can
// finish inside one clock tick on coarse clocks (virtualised Windows runners
// have been observed to measure exactly zero), and zero is rejected as an
// unpopulated report by the certificate parsers. The run provably took at
// least one tick, so the smallest positive bound is reported instead of zero.
func positiveDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Nanosecond
	}
	return d
}
