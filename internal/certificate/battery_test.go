package certificate

// battery_test.go - pins the signed-output helpers that the coverage profile
// showed untested: assurance grading, control-row canonicalization, lifecycle
// description, the CRL snapshot, the v1 envelope refusal and UTF-8 scrubbing.

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
)

// TestAssuranceGradeBoundaries pins each threshold from both sides.
func TestAssuranceGradeBoundaries(t *testing.T) {
	cases := map[int]string{
		0: "A+", 5: "A+", 6: "A",
		15: "A", 16: "B",
		30: "B", 31: "C",
		50: "C", 51: "D",
		75: "D", 76: "F", 100: "F",
	}
	for risk, want := range cases {
		if got := AssuranceGrade(risk); got != want {
			t.Errorf("AssuranceGrade(%d) = %q, want %q", risk, got, want)
		}
	}
}

// TestAssuranceLabelAllGradesAndUnknown: every letter has institutional
// wording and anything else is UNRATED, never a blank.
func TestAssuranceLabelAllGradesAndUnknown(t *testing.T) {
	cases := map[string]string{
		"A+": "EXEMPLARY", "A": "LOW RISK", "B": "MODERATE RISK",
		"C": "ELEVATED RISK", "D": "HIGH RISK", "F": "CRITICAL RISK",
		"a": "LOW RISK", " b ": "MODERATE RISK", "?": "UNRATED", "": "UNRATED",
	}
	for grade, want := range cases {
		if got := AssuranceLabel(grade); got != want {
			t.Errorf("AssuranceLabel(%q) = %q, want %q", grade, got, want)
		}
	}
}

// TestAssuranceGradeForNeverImprovesOnTheAssessment: the assurance grade is
// the worse of the risk-derived grade and the assessment's own, and a
// critical finding forces F.
func TestAssuranceGradeForNeverImprovesOnTheAssessment(t *testing.T) {
	a := Assessment{RiskScore: 10, Grade: "C"}
	if got := AssuranceGradeFor(a); got != "C" {
		t.Errorf("worse assessment grade was ignored: %q", got)
	}
	a.Grade = "A+"
	if got := AssuranceGradeFor(a); got != "A" {
		t.Errorf("a better assessment grade improved the assurance: %q", got)
	}
	a.Grade = "z" // unknown: never beats the computed grade
	if got := AssuranceGradeFor(a); got != "A" {
		t.Errorf("an unknown assessment grade changed the assurance: %q", got)
	}
	a.Counts.Critical = 1
	if got := AssuranceGradeFor(a); got != "F" {
		t.Errorf("a critical finding did not force F: %q", got)
	}
}

// TestEnsureSerialIsDeterministicAndRFC4122: the serial is derived from the
// seed, is a valid RFC 4122 version-5 UUID, never overwrites an explicit one
// and is safe on a nil receiver.
func TestEnsureSerialIsDeterministicAndRFC4122(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	var a, b Institutional
	a.EnsureSerial("target|signed-at")
	b.EnsureSerial("target|signed-at")
	if a.SerialNumber != b.SerialNumber {
		t.Errorf("same seed produced different serials: %q vs %q", a.SerialNumber, b.SerialNumber)
	}
	if !re.MatchString(a.SerialNumber) {
		t.Errorf("serial %q is not an RFC 4122 v5 UUID", a.SerialNumber)
	}
	var c Institutional
	c.EnsureSerial("another-seed")
	if c.SerialNumber == a.SerialNumber {
		t.Error("different seeds produced the same serial")
	}
	explicit := Institutional{SerialNumber: "keep-me"}
	explicit.EnsureSerial("seed")
	if explicit.SerialNumber != "keep-me" {
		t.Errorf("an explicit serial was overwritten: %q", explicit.SerialNumber)
	}
	var nilInst *Institutional
	nilInst.EnsureSerial("seed") // must not panic
}

// TestControlStatusRankWorstWins: the dedupe order is FAIL > PASS >
// NOT_TESTED, and anything unrecognized folds to NOT_TESTED (rank 1).
func TestControlStatusRankWorstWins(t *testing.T) {
	cases := map[string]int{
		"FAIL": 3, "fail": 3, " Fail ": 3,
		"PASS": 2, "pass": 2,
		"NOT_TESTED": 1, "attention": 1, "": 1,
	}
	for status, want := range cases {
		if got := controlStatusRank(status); got != want {
			t.Errorf("controlStatusRank(%q) = %d, want %d", status, got, want)
		}
	}
}

// TestCanonicalControlsCollapsesDuplicatesKeepingWorst: the same control under
// a prefixed and a bare id is one row, the worst status wins whatever the
// order, and the first non-empty title/evidence fills the gaps.
func TestCanonicalControlsCollapsesDuplicatesKeepingWorst(t *testing.T) {
	for _, rows := range [][]ControlStatus{
		{
			{Framework: "PCI-DSS v4.0", ID: "6.2.4", Status: "PASS"},
			{Framework: "pci dss v4", ID: "PCI-6.2.4", Title: "  Secure   coding ", Status: "fail", Evidence: "E"},
		},
		{
			{Framework: "pci dss v4", ID: "PCI-6.2.4", Title: "  Secure   coding ", Status: "fail", Evidence: "E"},
			{Framework: "PCI-DSS v4.0", ID: "6.2.4", Status: "PASS"},
		},
	} {
		out := CanonicalControls(rows)
		if len(out) != 1 {
			t.Fatalf("got %d rows, want 1: %+v", len(out), out)
		}
		r := out[0]
		if r.Status != "FAIL" {
			t.Errorf("status = %q, want FAIL", r.Status)
		}
		if r.Title != "Secure coding" || r.Evidence != "E" {
			t.Errorf("title/evidence not filled: %+v", r)
		}
		if r.ID != "PCI-6.2.4" {
			t.Errorf("id = %q, want the most specific spelling", r.ID)
		}
	}

	// A NOT_TESTED duplicate never hides a PASS.
	out := CanonicalControls([]ControlStatus{
		{Framework: "PCI-DSS v4.0", ID: "6.2.4", Status: "PASS"},
		{Framework: "PCI-DSS v4.0", ID: "6.2.4", Status: "attention"},
	})
	if len(out) != 1 || out[0].Status != "PASS" {
		t.Fatalf("a weaker duplicate changed the status: %+v", out)
	}
}

// TestCanonicalControlsDropsUnkeyableRowsAndNormalizes: rows with no framework
// or no id are dropped, statuses are folded into the three-state vocabulary
// and titles are whitespace-collapsed.
func TestCanonicalControlsDropsUnkeyableRowsAndNormalizes(t *testing.T) {
	out := CanonicalControls([]ControlStatus{
		{Framework: "", ID: "1", Status: "PASS"},
		{Framework: "PCI-DSS v4.0", ID: "   ", Status: "PASS"},
		{Framework: "PCI-DSS v4.0", ID: " 3.4.1 ", Title: "PAN   masked", Status: "pass"},
		{Framework: "PCI-DSS v4.0", ID: "3.4.1", Status: "attention"},
	})
	if len(out) != 1 {
		t.Fatalf("got %d rows, want 1: %+v", len(out), out)
	}
	if out[0].ID != "3.4.1" || out[0].Title != "PAN masked" || out[0].Status != "PASS" {
		t.Errorf("row = %+v", out[0])
	}
}

// TestNormalizeTLSFingerprint: colons, spaces and dashes are formatting; a
// non-SHA-256 value is never passed through as if it were a pin.
func TestNormalizeTLSFingerprint(t *testing.T) {
	hex := strings.Repeat("a1", 32)
	if got := normalizeTLSFingerprint(strings.ToUpper(hex[:32] + ":" + hex[32:])); got != hex {
		t.Errorf("colon-separated uppercase = %q, want %q", got, hex)
	}
	if got := normalizeTLSFingerprint(strings.Join([]string{hex[:8], hex[8:24], hex[24:]}, "-")); got != hex {
		t.Errorf("dash-separated = %q, want %q", got, hex)
	}
	for _, bad := range []string{"", "not-hex", hex[:63], hex + "a", strings.Repeat("zz", 32)} {
		if got := normalizeTLSFingerprint(bad); got != "" {
			t.Errorf("normalizeTLSFingerprint(%q) = %q, want empty", bad, got)
		}
	}
}

// TestResolvedIPNeverResolves: signing is offline, so only the scan-observed
// address or an IP literal may appear - a hostname must never trigger DNS.
func TestResolvedIPNeverResolves(t *testing.T) {
	if got := resolvedIP("https://api.example.com/x", SubjectMeta{ResolvedIP: "203.0.113.5"}); got != "203.0.113.5" {
		t.Errorf("observed address ignored: %q", got)
	}
	if got := resolvedIP("https://10.0.0.1:8443/x", SubjectMeta{}); got != "10.0.0.1" {
		t.Errorf("IP literal = %q", got)
	}
	if got := resolvedIP("http://[2001:db8::1]:8080/", SubjectMeta{}); got != "2001:db8::1" {
		t.Errorf("IPv6 literal = %q", got)
	}
	if got := resolvedIP("https://api.example.com/x", SubjectMeta{}); got != "" {
		t.Errorf("a hostname produced %q without resolution", got)
	}
	if got := resolvedIP("://bad", SubjectMeta{}); got != "" {
		t.Errorf("an unparsable target produced %q", got)
	}
}

// TestLifecycleDescribeAllBadges: the terminal form of every badge, with and
// without the supporting numbers.
func TestLifecycleDescribeAllBadges(t *testing.T) {
	const exp = "2026-12-01T09:30:00Z"
	cases := []struct {
		lc   Lifecycle
		want string
	}{
		{Lifecycle{Badge: LifecycleValid, ExpiresAt: exp}, "VALID (expires " + exp + ")"},
		{Lifecycle{Badge: LifecycleValid}, "VALID"},
		{Lifecycle{Badge: LifecycleExpiringSoon, DaysLeft: 2, ExpiresAt: exp}, "EXPIRING SOON (2 days left, expires " + exp + ")"},
		{Lifecycle{Badge: LifecycleExpired, ExpiresAt: exp}, "EXPIRED (expired " + exp + ")"},
		{Lifecycle{Badge: LifecycleRevoked, ExpiresAt: exp}, "REVOKED (was valid until " + exp + ")"},
		{Lifecycle{Badge: LifecycleRevoked}, "REVOKED"},
	}
	for _, c := range cases {
		if got := c.lc.Describe(); got != c.want {
			t.Errorf("Describe(%+v) = %q, want %q", c.lc, got, c.want)
		}
	}
}

// TestCRLSnapshotAtNormalizesRegistryStatus: the registry's lowercase verdict
// is translated to the badge vocabulary, an unknown one is uppercased rather
// than dropped, and the snapshot mirrors the lifecycle.
func TestCRLSnapshotAtNormalizesRegistryStatus(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	c := &Certificate{
		CertificateID: "ss-cert-1",
		Assessment:    Assessment{Issuer: "Sift assessment"},
		Institutional: &Institutional{SerialNumber: "serial-1", NotAfter: now.Add(30 * 24 * time.Hour).Format(time.RFC3339)},
	}
	cases := map[string]string{
		"":         LifecycleValid,
		"active":   LifecycleValid,
		"valid":    LifecycleValid,
		"expiring": LifecycleExpiringSoon,
		"expired":  LifecycleExpired,
		"revoked":  LifecycleRevoked,
		"pending":  "PENDING",
	}
	for status, want := range cases {
		snap := CRLSnapshotAt(c, now, status, "", "")
		if snap.Status != want {
			t.Errorf("status %q -> %q, want %q", status, snap.Status, want)
		}
		if snap.Version != "sift.crl-snapshot/v1" || snap.GeneratedAt != now.Format(time.RFC3339) {
			t.Errorf("snapshot header = %+v", snap)
		}
		if snap.CertificateID != "ss-cert-1" || snap.SerialNumber != "serial-1" || snap.ExpiresAt == "" {
			t.Errorf("snapshot identity = %+v", snap)
		}
		if len(snap.Entries) != 1 || snap.Entries[0].CertificateID != "ss-cert-1" || snap.Entries[0].Status != want {
			t.Errorf("entries = %+v", snap.Entries)
		}
	}
}

// TestCRLSnapshotAtRevocationDefaultsAndExplicitArgs: an attached revocation
// statement fills revoked_at/reason, and an explicit registry value wins.
func TestCRLSnapshotAtRevocationDefaultsAndExplicitArgs(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	c := &Certificate{
		CertificateID: "ss-cert-2",
		Revocation: &revocation.Proof{Statement: revocation.Statement{
			RevokedAt: "2026-05-01T00:00:00Z",
			Reason:    "key compromise",
		}},
	}
	snap := CRLSnapshotAt(c, now, "", "", "")
	if snap.Status != LifecycleRevoked {
		t.Errorf("status = %q, want REVOKED from the attached proof", snap.Status)
	}
	if snap.Entries[0].RevokedAt != "2026-05-01T00:00:00Z" || snap.Entries[0].RevocationReason != "key compromise" {
		t.Errorf("statement not copied: %+v", snap.Entries[0])
	}
	snap = CRLSnapshotAt(c, now, "", "2026-05-02T00:00:00Z", "superseded")
	if snap.Entries[0].RevokedAt != "2026-05-02T00:00:00Z" || snap.Entries[0].RevocationReason != "superseded" {
		t.Errorf("explicit values did not win: %+v", snap.Entries[0])
	}
}

// TestValidateV1EnvelopeRejectsUnsignedClaims: a v1 document may not carry
// envelope claims that nothing signed, and its id must derive from signed
// fields only.
func TestValidateV1EnvelopeRejectsUnsignedClaims(t *testing.T) {
	base := func() *Certificate {
		c := &Certificate{
			Version:    Version,
			Signature:  "sig",
			PublicKey:  "pub",
			Assessment: Assessment{SignedAt: "2026-01-01T00:00:00Z", Target: "https://x"},
		}
		c.CertificateID = signedCertificateID(c)
		return c
	}
	if err := validateV1Envelope(base()); err != nil {
		t.Fatalf("a clean v1 envelope was refused: %v", err)
	}

	rejected := map[string]func(*Certificate){
		"validity_period":         func(c *Certificate) { c.ValidityPeriod = "P30D" },
		"previous_certificate":    func(c *Certificate) { c.PreviousCertificateHash = "abc" },
		"experiment_reference":    func(c *Certificate) { c.ExperimentReference = "exp" },
		"foreign signed_at":       func(c *Certificate) { c.SignedAt = "2026-02-02T00:00:00Z" },
		"non-derived certificate": func(c *Certificate) { c.CertificateID = "ss-cert-0000000000000000" },
	}
	for name, mutate := range rejected {
		c := base()
		mutate(c)
		err := validateV1Envelope(c)
		if err == nil {
			t.Errorf("%s: accepted an unsigned v1 claim", name)
			continue
		}
		if !strings.Contains(err.Error(), VersionV2) && !strings.Contains(err.Error(), "not derived") {
			t.Errorf("%s: error %q does not point at the fix", name, err)
		}
	}

	// Whitespace is not a claim, and a matching signed_at is fine.
	c := base()
	c.ValidityPeriod = "  "
	c.SignedAt = c.Assessment.SignedAt
	if err := validateV1Envelope(c); err != nil {
		t.Errorf("whitespace-only validity_period or a matching signed_at was refused: %v", err)
	}
}

// TestValidUTF8ReplacesOnlyInvalidBytes: the signed string must survive a JSON
// round trip, so every invalid byte becomes one U+FFFD and valid text is
// untouched.
func TestValidUTF8ReplacesOnlyInvalidBytes(t *testing.T) {
	cases := map[string]string{
		"plain ascii": "plain ascii",
		"日本語 ok":      "日本語 ok",
		"a\xffb":      "a\uFFFDb",
		"\xe2\x82":    "\uFFFD\uFFFD", // truncated euro, one replacement per byte
		"x\x80y":      "x\uFFFDy",
	}
	for in, want := range cases {
		got := validUTF8(in)
		if got != want {
			t.Errorf("validUTF8(%q) = %q, want %q", in, got, want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("validUTF8(%q) is still invalid UTF-8", in)
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Errorf("marshal(%q): %v", got, err)
			continue
		}
		var back string
		if err := json.Unmarshal(raw, &back); err != nil || back != got {
			t.Errorf("JSON round trip changed %q: %q, %v", got, back, err)
		}
	}
}

// TestSortedComplianceIsStableAndDoesNotMutate: canonicalization sorts a copy
// by framework then id, keeps equal rows in input order, and returns an empty
// (not nil) slice so the signed JSON stays [] rather than null.
func TestSortedComplianceIsStableAndDoesNotMutate(t *testing.T) {
	in := []ComplianceResult{
		{Framework: "B", ID: "2"},
		{Framework: "A", ID: "1", Title: "first"},
		{Framework: "A", ID: "1", Title: "second"},
	}
	original := append([]ComplianceResult(nil), in...)
	got := sortedCompliance(in)
	want := []string{"A/1/first", "A/1/second", "B/2/"}
	var names []string
	for _, r := range got {
		names = append(names, r.Framework+"/"+r.ID+"/"+r.Title)
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("sorted order = %v, want %v", names, want)
	}
	for i := range in {
		if in[i] != original[i] {
			t.Fatalf("input was mutated at %d: %+v", i, in)
		}
	}
	if empty := sortedCompliance(nil); empty == nil || len(empty) != 0 {
		t.Errorf("sortedCompliance(nil) = %#v, want a non-nil empty slice", empty)
	}
}
