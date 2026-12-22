package compliance

import (
	"reflect"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func row(t *testing.T, rows []certificate.ControlStatus, id string) certificate.ControlStatus {
	t.Helper()
	for _, r := range rows {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("control %q missing from %+v", id, rows)
	return certificate.ControlStatus{}
}

func TestPCIProfileMapsKnownFinding(t *testing.T) {
	// A BOLA (broken object-level authorization) finding must land on the
	// least-privilege control, not on some generic bucket.
	rows, err := Map("pci-dss", []certificate.Finding{
		{ID: "BOLA-IDOR", Severity: "high", CWE: "CWE-639", Title: "object-level authorization bypass"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := row(t, rows, "7.2.1")
	if got.Status != "FAIL" {
		t.Fatalf("7.2.1 = %s, want FAIL", got.Status)
	}
	if !strings.Contains(got.Evidence, "BOLA-IDOR") {
		t.Errorf("evidence %q does not name the finding", got.Evidence)
	}
	if got.Framework != "PCI-DSS v4.0" {
		t.Errorf("framework = %q", got.Framework)
	}
	// Every other control must stay NOT_TESTED: no stage ran.
	for _, r := range rows {
		if r.ID != "7.2.1" && r.Status != "NOT_TESTED" {
			t.Errorf("%s = %s, want NOT_TESTED", r.ID, r.Status)
		}
	}
}

func TestCBUProfileMapsKnownFinding(t *testing.T) {
	// A PAN reaching a response body is both a CBU cardholder-data failure and
	// an Article 16 protection-measures failure.
	rows, err := Map("cbu-uz", []certificate.Finding{
		{ID: "DLP-PAN", Severity: "critical", CWE: "CWE-200", Title: "card number in response"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"Art. 16", "CBU cardholder data"} {
		if got := row(t, rows, id); got.Status != "FAIL" {
			t.Errorf("%s = %s, want FAIL", id, got.Status)
		}
	}
	if got := row(t, rows, "Art. 7-9"); got.Status != "NOT_TESTED" {
		t.Errorf("Art. 7-9 = %s, want NOT_TESTED (no stage can prove localization)", got.Status)
	}
}

func TestPassOnlyWhenStageRan(t *testing.T) {
	// The DLP stage ran and found nothing: the masking control passes.
	rows, err := Map("pci-dss", nil, []string{"dlp"})
	if err != nil {
		t.Fatal(err)
	}
	if got := row(t, rows, "3.4.1"); got.Status != "PASS" {
		t.Fatalf("3.4.1 = %s, want PASS", got.Status)
	}
	// The load stage did not run: its control is NOT_TESTED, never PASS.
	if got := row(t, rows, "6.4.2"); got.Status != "NOT_TESTED" {
		t.Fatalf("6.4.2 = %s, want NOT_TESTED", got.Status)
	}
	if !strings.Contains(row(t, rows, "6.4.2").Evidence, "load") {
		t.Errorf("NOT_TESTED evidence should name the missing stage")
	}
}

func TestFindingWinsOverCleanStage(t *testing.T) {
	rows, err := Map("pci-dss",
		[]certificate.Finding{{ID: "DLP-IBAN", Severity: "medium", Title: "iban"}},
		[]string{"dlp"})
	if err != nil {
		t.Fatal(err)
	}
	if got := row(t, rows, "3.4.1"); got.Status != "FAIL" {
		t.Fatalf("3.4.1 = %s, want FAIL", got.Status)
	}
}

func TestInfoFindingDoesNotFail(t *testing.T) {
	rows, err := Map("pci-dss", []certificate.Finding{
		{ID: "GQL-INFO", Severity: "info", CWE: "CWE-200"},
	}, []string{"graphql"})
	if err != nil {
		t.Fatal(err)
	}
	if got := row(t, rows, "6.2.4"); got.Status != "PASS" {
		t.Fatalf("6.2.4 = %s, want PASS (informational findings never fail)", got.Status)
	}
}

func TestUnknownProfileIsAnError(t *testing.T) {
	if _, err := Map("nope", nil, nil); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if ids := Supported(); !reflect.DeepEqual(ids, []string{"cbu-uz", "dora", "iso27001", "owasp-api-top10", "pci-dss", "swift-csp"}) {
		t.Fatalf("Supported() = %v", ids)
	}
	if _, ok := Lookup("PCI-DSS"); !ok {
		t.Fatal("Lookup should be case-insensitive")
	}
}

func TestMapIsDeterministic(t *testing.T) {
	findings := []certificate.Finding{
		{ID: "GQL-B", Severity: "high", CWE: "CWE-89"},
		{ID: "GQL-A", Severity: "low", CWE: "CWE-89"},
		{ID: "WS-X", Severity: "medium", CWE: "CWE-74"},
	}
	a, err := Map("cbu-uz", findings, []string{"graphql", "dlp"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Map("cbu-uz", findings, []string{"graphql", "dlp"})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("two runs differ:\n%+v\n%+v", a, b)
	}
	if ev := row(t, a, "Art. 16").Evidence; strings.Index(ev, "GQL-A") > strings.Index(ev, "GQL-B") {
		t.Errorf("evidence is not sorted: %q", ev)
	}
}
