package finding

import "testing"

func TestBucketConfidences(t *testing.T) {
	v, h, u := BucketConfidences([]string{
		"confirmed", "high", "verified", // verified bucket (canonical name included)
		"heuristic",                                            // heuristic
		"probable", "possible", "informational", "", "garbage", // unchecked
	})
	if v != 3 || h != 1 || u != 5 {
		t.Fatalf("buckets = %d/%d/%d, want 3/1/5", v, h, u)
	}
	// Case/whitespaceinsensitive via ParseConfidence.
	v, h, u = BucketConfidences([]string{" HIGH ", "Heuristic"})
	if v != 1 || h != 1 || u != 0 {
		t.Fatalf("buckets = %d/%d/%d, want 1/1/0", v, h, u)
	}
}
