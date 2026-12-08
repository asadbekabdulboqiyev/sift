package app

import "testing"

func TestCategoryVerdicts(t *testing.T) {
	ids := []string{"A01", "A02", "A03"}
	statuses := map[string]string{"A01": "PASS", "A02": "FAIL", "A03": "PASS"}
	names := map[string]string{"A01": "Broken Access Control", "A02": "Cryptographic Failures"}
	coverage := map[string]int{"A01": 3, "A02": 2, "A03": 0} // A03 probes never reached server

	verdicts, tested, passed, notTested := CategoryVerdicts(ids, statuses, names, coverage)
	if len(verdicts) != 3 {
		t.Fatalf("verdicts = %d, want 3", len(verdicts))
	}
	if verdicts[0].Status != "PASS" || verdicts[0].Name != "Broken Access Control" {
		t.Errorf("A01 = %+v", verdicts[0])
	}
	if verdicts[1].Status != "FAIL" {
		t.Errorf("A02 = %+v, want FAIL", verdicts[1])
	}
	// Coverage-honesty: checker PASS with zero coverage is NOT TESTED,
	// and the display name falls back to the ID.
	if verdicts[2].Status != "NOT TESTED" || verdicts[2].Name != "A03" {
		t.Errorf("A03 = %+v, want NOT TESTED with ID fallback name", verdicts[2])
	}
	if tested != 2 || passed != 1 {
		t.Errorf("tested/passed = %d/%d, want 2/1", tested, passed)
	}
	if len(notTested) != 1 || notTested[0] != "A03" {
		t.Errorf("notTested = %v, want [A03]", notTested)
	}
}
