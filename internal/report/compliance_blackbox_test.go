package report

import "testing"

func TestBlackBoxScanDoesNotPassUntestableControls(t *testing.T) {
	// No findings, no OWASP failures: black-box scan has no evidence to prove
	// internal backup/session/audit controls.
	owasp := map[string]bool{}
	for _, k := range []string{owaspCatAccess, owaspCatAuthN, owaspCatCrypto, owaspCatInjection, owaspCatMisconfig, owaspCatOutdated} {
		owasp[k] = true
	}
	res := AssessCompliance(CompISO, nil, owasp)
	if res == nil {
		t.Fatal("nil result")
	}
	for _, ctl := range res.Controls {
		switch ctl.ID {
		case "ISO-A.8.13", "ISO-A.5.15":
			if ctl.Status == CompStatusPass {
				t.Fatalf("control %s must not PASS on black-box scan; got %s", ctl.ID, ctl.Status)
			}
			if ctl.Status != CompStatusNotTested && ctl.Status != CompStatusFail {
				t.Fatalf("control %s expected NOT_TESTED/FAIL, got %s", ctl.ID, ctl.Status)
			}
		}
	}

	resPCI := AssessCompliance(CompPCI, nil, owasp)
	if resPCI == nil {
		t.Fatal("nil pci result")
	}
	for _, ctl := range resPCI.Controls {
		if ctl.ID == "PCI-8.2.8" {
			if ctl.Status == CompStatusPass {
				t.Fatalf("control %s must not PASS on black-box scan; got %s", ctl.ID, ctl.Status)
			}
		}
	}
}
