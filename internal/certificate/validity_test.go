package certificate_test

import (
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func TestValidityDuration(t *testing.T) {
	cases := map[string]time.Duration{
		"90 days":  90 * 24 * time.Hour,
		"12 hours": 12 * time.Hour,
		"2 weeks":  14 * 24 * time.Hour,
		"1 day":    24 * time.Hour,
		"1 month":  30 * 24 * time.Hour,
		"1 year":   365 * 24 * time.Hour,
	}
	for in, want := range cases {
		got, ok := certificate.ValidityDuration(in)
		if !ok || got != want {
			t.Errorf("ValidityDuration(%q) = %v/%v, want %v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "90", "days", "0 days", "-1 days", "90 fortnights", "abc days"} {
		if _, ok := certificate.ValidityDuration(bad); ok {
			t.Errorf("ValidityDuration(%q) accepted", bad)
		}
	}
}

func TestCertificateValidityAt(t *testing.T) {
	signed := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	c := certificate.Certificate{ValidityPeriod: "90 days"}
	c.Assessment.SignedAt = signed.Format(time.RFC3339)

	if err := c.ValidityAt(signed.Add(89 * 24 * time.Hour)); err != nil {
		t.Errorf("inside the period: %v", err)
	}
	if err := c.ValidityAt(signed.Add(91 * 24 * time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("outside the period: got %v, want an expired error", err)
	}

	c.ValidityPeriod = "soon"
	if err := c.ValidityAt(signed); err == nil {
		t.Error("an unparsable period must fail closed")
	}
	c.ValidityPeriod = "90 days"
	c.Assessment.SignedAt = "not-a-time"
	if err := c.ValidityAt(signed); err == nil {
		t.Error("an unparsable signed_at must fail closed")
	}
}

// ValidityEndsAt is the displayed expiry: signed_at plus the signed period.
func TestCertificateValidityEndsAt(t *testing.T) {
	c := certificate.Certificate{
		ValidityPeriod: "90 days",
		Assessment:     certificate.Assessment{SignedAt: "2026-01-01T00:00:00Z"},
	}
	end, err := c.ValidityEndsAt()
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC); !end.Equal(want) {
		t.Fatalf("ends at %v, want %v", end, want)
	}
	for _, bad := range []certificate.Certificate{
		{ValidityPeriod: "soon", Assessment: c.Assessment},
		{ValidityPeriod: "90 days", Assessment: certificate.Assessment{SignedAt: "not a time"}},
	} {
		if _, err := bad.ValidityEndsAt(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}
