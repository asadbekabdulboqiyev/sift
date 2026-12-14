package certificate

// validity.go - the signed validity period.
//
// A certificate carries a human-readable validity_period ("90 days") inside
// its signed envelope. Verification does NOT enforce it by default: a
// certificate is evidence, and old evidence must stay verifiable. The
// enforced lifecycle is revocation (a signed statement travels with the file)
// and the issuer key's validity window in its trust statement. Relying
// parties that DO want a freshness check call ValidityAt, which is what the
// CLI's opt-in --require-valid flag does.

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ValidityDuration parses the human-readable validity period ("90 days",
// "12 hours", "2 weeks"). ok is false when the period is empty or not
// understood - the caller decides whether that is a failure.
func ValidityDuration(period string) (time.Duration, bool) {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(period)))
	if len(fields) != 2 {
		return 0, false
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil || n <= 0 {
		return 0, false
	}
	var unit time.Duration
	switch strings.TrimSuffix(fields[1], "s") {
	case "hour":
		unit = time.Hour
	case "day":
		unit = 24 * time.Hour
	case "week":
		unit = 7 * 24 * time.Hour
	case "month":
		unit = 30 * 24 * time.Hour
	case "year":
		unit = 365 * 24 * time.Hour
	default:
		return 0, false
	}
	return time.Duration(n) * unit, true
}

// ValidityEndsAt returns the instant the signed validity period ends.
func (c Certificate) ValidityEndsAt() (time.Time, error) {
	period := strings.TrimSpace(c.ValidityPeriod)
	d, ok := ValidityDuration(period)
	if !ok {
		return time.Time{}, fmt.Errorf("validity period %q is not understood", period)
	}
	signedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(c.Assessment.SignedAt))
	if err != nil {
		return time.Time{}, fmt.Errorf("signed_at %q is not a timestamp", c.Assessment.SignedAt)
	}
	return signedAt.Add(d), nil
}

// ValidityAt checks the certificate's signed validity period against now. It
// returns nil when the certificate is inside the period and a describing
// error otherwise (including an unparsable period or signed_at).
func (c Certificate) ValidityAt(now time.Time) error {
	period := strings.TrimSpace(c.ValidityPeriod)
	d, ok := ValidityDuration(period)
	if !ok {
		return fmt.Errorf("validity period %q is not understood", period)
	}
	signedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(c.Assessment.SignedAt))
	if err != nil {
		return fmt.Errorf("signed_at %q is not a timestamp", c.Assessment.SignedAt)
	}
	if now.After(signedAt.Add(d)) {
		return fmt.Errorf("certificate expired at %s (validity %s from %s)",
			signedAt.Add(d).UTC().Format(time.RFC3339), period, signedAt.UTC().Format(time.RFC3339))
	}
	return nil
}
