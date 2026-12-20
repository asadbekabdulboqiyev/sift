package bankdlp

import "testing"

// benchPayload is a realistic 64 KB banking JSON response: mostly benign
// identifiers, timestamps and amounts, with a few card-context fields whose
// digit runs are not Luhn-valid, so the scan exercises the full matcher on a
// large input without being dominated by matches.
var benchPayload = func() []byte {
	row := `{"id":"acct_0001","iban":"UZ08010011234567890123456","balance":"1250000.50","currency":"UZS",` +
		`"updated_at":"2026-12-20T08:50:00Z","request_id":"7f9d2c1e-4b3a-4c5d-8e9f-0123456789ab",` +
		`"card_last4":"1111","status":"posted","amount":"100.00"},`
	var b []byte
	b = append(b, `{"transactions":[`...)
	for i := 0; i < 600; i++ {
		b = append(b, row...)
	}
	b = append(b, `{"pinfl":"51234567890123","card":"4111111111111111"}]}`...)
	return b
}()

// BenchmarkBankDLPScan measures one full DLP scan of a 64 KB banking response.
func BenchmarkBankDLPScan(b *testing.B) {
	b.SetBytes(int64(len(benchPayload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep := Scan(benchPayload)
		if len(rep.Matches) == 0 {
			b.Fatal("the planted PINFL/card was not detected")
		}
	}
}

// BenchmarkBankDLPRedact measures the redaction path (scan + rewrite).
func BenchmarkBankDLPRedact(b *testing.B) {
	b.SetBytes(int64(len(benchPayload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, rep := Redact(benchPayload); len(rep.Matches) == 0 {
			b.Fatal("the planted PINFL/card was not detected")
		}
	}
}
