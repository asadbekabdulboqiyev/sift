package bankdlp

import (
	"encoding/json"
	"strings"
	"testing"
)

// The PANs below are Luhn-valid issuer-prefixed fixtures.
const (
	visaPAN = "4111111111111111"
	visaFmt = "4111 1111 1111 1111"
	mcPAN   = "5500000000000004"
	uzcPAN  = "8600123456789012"
	humoPAN = "9860123456789015"
)

func TestScanLuhnValidPANs(t *testing.T) {
	cases := map[string]string{
		"visa":       "card " + visaFmt,
		"mastercard": `"card_number": "` + mcPAN + `"`,
		"uzcard":     "hisob: " + uzcPAN,
		"humo":       "humo " + humoPAN,
	}
	for brand, body := range cases {
		rep := Scan([]byte(body))
		if !rep.Has(KindPAN) {
			t.Fatalf("%s: PAN not detected in %q", brand, body)
		}
		if rep.Matches[0].Brand != brand {
			t.Fatalf("%s: brand = %q", brand, rep.Matches[0].Brand)
		}
	}
}

func TestScanRejectsInvalidLuhn(t *testing.T) {
	for _, body := range []string{"4111 1111 1111 1112", "8600 1234 5678 9013", "card 1234567890123456"} {
		if rep := Scan([]byte(body)); !rep.Empty() {
			t.Fatalf("%q: false positive %v", body, rep.Matches)
		}
	}
}

func TestScanIgnoresMaskedPANs(t *testing.T) {
	for _, body := range []string{
		"8600 **** **** 1234",
		"4111 xxxx xxxx 1111",
		"5500-XXXX-XXXX-0004",
		"card ending 1111",
	} {
		if rep := Scan([]byte(body)); rep.Has(KindPAN) {
			t.Fatalf("%q: a masked card was reported as a leak", body)
		}
	}
}

func TestScanPANNeedsBrandOrContext(t *testing.T) {
	// Luhn-valid, no known issuer prefix, no label: not a finding.
	generic := "7000000000000001"
	if luhnBytes([]byte(generic)) != true {
		t.Skip("fixture is not Luhn-valid")
	}
	if rep := Scan([]byte("order " + generic)); !rep.Empty() {
		t.Fatalf("unlabelled generic number was reported: %v", rep.Matches)
	}
	// The same number next to a card label is a finding.
	if rep := Scan([]byte("card_number=" + generic)); !rep.Has(KindPAN) {
		t.Fatal("a labelled Luhn-valid number was not reported")
	}
}

func TestScanPANInsideLongerNumberIgnored(t *testing.T) {
	// The PAN is glued to two more digits: it is not a card number.
	if rep := Scan([]byte("ref 99" + uzcPAN + "77")); rep.Has(KindPAN) {
		t.Fatalf("a PAN embedded in a longer digit run was reported: %v", rep.Matches)
	}
}

func TestScanCVVAndTrack(t *testing.T) {
	rep := Scan([]byte(`{"cvv": "123"}`))
	if !rep.Has(KindCVV) {
		t.Fatalf("CVV not detected: %v", rep.Matches)
	}
	track := `%B` + visaPAN + `^DOE/JOHN^2512101100000000000000?`
	rep = Scan([]byte(track))
	if !rep.Has(KindTrack) {
		t.Fatalf("track data not detected: %v", rep.Matches)
	}
	// A bare three-digit number is not a CVV.
	if rep := Scan([]byte("status 200, count 123")); rep.Has(KindCVV) {
		t.Fatalf("a bare number was reported as a CVV: %v", rep.Matches)
	}
}

func TestScanPINFL(t *testing.T) {
	// Labelled: always reported.
	if rep := Scan([]byte(`"pinfl": "12345678901234"`)); !rep.Has(KindPINFL) {
		t.Fatal("a labelled PINFL was not detected")
	}
	// Unlabelled but structurally plausible: starts 3-6 and embeds DDMMYY.
	plausible := "53012345123456" // 5 | 30 12 34 | ...
	if rep := Scan([]byte("subject " + plausible)); !rep.Has(KindPINFL) {
		t.Fatal("a structurally valid PINFL was not detected")
	}
	// Unlabelled and impossible: bad date and an impossible first digit.
	for _, body := range []string{"counter 12345678901234", "id 59999999999999"} {
		if rep := Scan([]byte(body)); rep.Has(KindPINFL) {
			t.Fatalf("%q: false PINFL positive", body)
		}
	}
}

func TestScanIBAN(t *testing.T) {
	const valid = "UZ08010011234567890123456"
	if rep := Scan([]byte("iban: " + valid)); !rep.Has(KindIBAN) {
		t.Fatal("a check-valid IBAN was not detected")
	}
	bad := "UZ09010011234567890123456" // wrong check digits
	if rep := Scan([]byte("iban: " + bad)); rep.Has(KindIBAN) {
		t.Fatal("an IBAN with bad check digits was reported")
	}
}

func TestRedactRemovesRawValues(t *testing.T) {
	body := []byte(`{"card":"` + visaFmt + `","pinfl":"51234567890123","iban":"UZ08010011234567890123456","cvv":"123"}`)
	clean, rep := Redact(body)
	if rep.Empty() {
		t.Fatal("nothing was detected in the fixture")
	}
	out := string(clean)
	for _, raw := range []string{visaPAN, "51234567890123", "UZ08010011234567890123456", `"123"`} {
		if strings.Contains(out, raw) {
			t.Fatalf("redacted output still contains %q: %s", raw, out)
		}
	}
	for _, marker := range []string{"****", "[PINFL REDACTED]", "[IBAN REDACTED]", "[CVV REDACTED]"} {
		if !strings.Contains(out, marker) {
			t.Fatalf("redacted output is missing %q: %s", marker, out)
		}
	}
}

func TestRedactKeepsCleanInputByteIdentical(t *testing.T) {
	in := []byte("nothing sensitive here: order 42, status 200")
	out, rep := Redact(in)
	if !rep.Empty() {
		t.Fatal("clean input produced matches")
	}
	if string(out) != string(in) {
		t.Fatalf("clean input was rewritten: %q", out)
	}
}

func TestReportJSONNeverCarriesRawValues(t *testing.T) {
	rep := Scan([]byte("card " + visaFmt + " pinfl 51234567890123"))
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), visaPAN) || strings.Contains(string(raw), "51234567890123") {
		t.Fatalf("serialized report leaked the raw value: %s", raw)
	}
	var back Report
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Matches) != len(rep.Matches) {
		t.Fatal("report did not round-trip")
	}
}

func TestComplianceMapping(t *testing.T) {
	rep := Scan([]byte("uzcard " + uzcPAN))
	if len(rep.Matches) == 0 {
		t.Fatal("no match")
	}
	refs := strings.Join(rep.Matches[0].Compliance, ",")
	if !strings.Contains(refs, RefPCI34) || !strings.Contains(refs, RefORQ) {
		t.Fatalf("compliance refs = %v", rep.Matches[0].Compliance)
	}
}
