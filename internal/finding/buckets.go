package finding

// BucketConfidences regroups raw confidence values into the three report
// buckets using ParseConfidence semantics — the single definition shared
// by the dashboard and CLI pentest summaries (previously two mirrored
// switches that had already drifted on the canonical "verified" value:
// the copies bucketed it as unchecked, ParseConfidence as verified).
// Every input lands in exactly one bucket; nothing is invented.
func BucketConfidences(values []string) (verified, heuristic, unchecked int) {
	for _, v := range values {
		switch ParseConfidence(v) {
		case ConfidenceVerified:
			verified++
		case ConfidenceHeuristic:
			heuristic++
		default:
			unchecked++
		}
	}
	return verified, heuristic, unchecked
}
