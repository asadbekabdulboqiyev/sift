package certificate

// capacity_test.go - the measured-capacity block.
//
// Capacity is evidence: it must appear in the document and the text PDF when
// present, be absent (not a row of dashes) when no load test measured it, and
// - most importantly - be part of the signed payload, so editing the crash
// RPS after issuance breaks verification.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func capacityTestCert(t *testing.T, cap *Capacity) *Certificate {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	a := NewFromPentest("https://example.com", "full scope", "QA Lead", "0.16.6", 12, "B", "PASS",
		Counts{}, 10, "2026-12-12T08:00:00Z", "2026-12-12T08:01:00Z", "1m0s")
	a.Capacity = cap
	c, err := Issue(kp, a, strings.Repeat("0", 64), "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return c
}

func TestHTMLCapacityBlock(t *testing.T) {
	c := capacityTestCert(t, &Capacity{
		Source: "dashboard load-test history (run run-1)", Measured: true,
		MaxSafeRPS: 120, CrashRPS: 480.6, CrashUsers: 480,
		Verdict: "safe to 120 req/s; crash near 480 req/s",
	})
	doc := HTML(c)
	for _, want := range []string{
		"Measured capacity",
		"480", // the crash point, rounded
		"120", // the safe limit
		"measured",
		"dashboard load-test history (run run-1)",
		"safe to 120 req/s; crash near 480 req/s",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("certificate HTML misses %q", want)
		}
	}

	// An extrapolated block says so.
	extrapolated := HTML(capacityTestCert(t, &Capacity{Measured: false, CrashRPS: 10}))
	if !strings.Contains(extrapolated, "extrapolated") {
		t.Error("an unmeasured capacity block must say extrapolated")
	}

	// No capacity, no block - never a row of dashes that could be read as a
	// measurement.
	if none := HTML(capacityTestCert(t, nil)); strings.Contains(none, "Measured capacity") {
		t.Error("a certificate without capacity must not render the block")
	}
}

func TestPDFLinesCapacity(t *testing.T) {
	c := capacityTestCert(t, &Capacity{
		Source: "test history", Measured: true,
		MaxSafeRPS: 120, CrashRPS: 481, CrashUsers: 480,
	})
	text := strings.Join(PDFLines(c.Assessment, c), "\n")
	if !strings.Contains(text, "Capacity: safe ~120 req/s, crash ~481 req/s at 480 users (measured; test history)") {
		t.Errorf("PDF lines miss the capacity line:\n%s", text)
	}
	if no := strings.Join(PDFLines(capacityTestCert(t, nil).Assessment, nil), "\n"); strings.Contains(no, "Capacity:") {
		t.Error("PDF lines must not carry capacity when none was measured")
	}
}

// Capacity is inside the signed payload: a certificate verifies as issued, and
// any edit to the block afterwards fails.
func TestCapacityIsSigned(t *testing.T) {
	c := capacityTestCert(t, &Capacity{Measured: true, MaxSafeRPS: 120, CrashRPS: 480, CrashUsers: 480})
	if err := Verify(c); err != nil {
		t.Fatalf("a freshly issued certificate with capacity must verify: %v", err)
	}

	for _, edit := range []func(*Capacity){
		func(x *Capacity) { x.CrashRPS = 99999 },
		func(x *Capacity) { x.MaxSafeRPS = 0 },
		func(x *Capacity) { x.Measured = false },
		func(x *Capacity) { x.CrashUsers = 1 },
		func(x *Capacity) { x.Verdict = "edited" },
	} {
		tampered := capacityTestCert(t, &Capacity{Measured: true, MaxSafeRPS: 120, CrashRPS: 480, CrashUsers: 480})
		edit(tampered.Assessment.Capacity)
		if err := Verify(tampered); err == nil {
			t.Errorf("an edited capacity block still verifies: %+v", *tampered.Assessment.Capacity)
		}
	}
}
