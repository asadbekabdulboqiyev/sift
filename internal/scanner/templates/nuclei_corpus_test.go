package templates

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestNucleiCorpusCompatRate measures how much of a real Nuclei template
// checkout the compat layer parses. Gated on SIFT_NUCLEI_CORPUS (a path to
// a nuclei-templates checkout); skipped everywhere else, including CI.
// It is a measuring instrument, not a gate: failures are logged by bucket.
func TestNucleiCorpusCompatRate(t *testing.T) {
	root := os.Getenv("SIFT_NUCLEI_CORPUS")
	if root == "" {
		t.Skip("SIFT_NUCLEI_CORPUS not set")
	}
	buckets := map[string]int{}
	reasons := map[string]int{}
	var examples []string
	ok := 0
	total := 0
	errWalk := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		lower := strings.ToLower(d.Name())
		if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
			return nil
		}
		data, rerr := os.ReadFile(p) // test-only corpus path from env
		if rerr != nil {
			return nil
		}
		total++
		if _, perr := Parse(data); perr != nil {
			bucket := "other"
			msg := perr.Error()
			switch {
			case strings.Contains(msg, "dsl"):
				bucket = "dsl"
			case strings.Contains(msg, "unknown type"):
				bucket = "unknown-matcher/extractor-type"
			case strings.Contains(msg, "parse"):
				bucket = "yaml-parse"
			case strings.Contains(msg, "severity"):
				bucket = "severity"
			case strings.Contains(msg, "id is required"):
				bucket = "missing-id"
			}
			buckets[bucket]++
			// Normalized reason: drop the template id and numeric
			// indices so identical causes aggregate.
			reason := msg
			if i := strings.Index(reason, ": "); i >= 0 && strings.HasPrefix(reason, "templates: ") {
				reason = reason[i+2:]
			}
			reason = strings.NewReplacer("request 0", "request N", "request 1", "request N", "request 2", "request N", "request 3", "request N", "request 4", "request N", "extractor 0", "extractor N", "extractor 1", "extractor N", "extractor 2", "extractor N", "matcher 0", "matcher N", "matcher 1", "matcher N", "matcher 2", "matcher N").Replace(reason)
			if len(reason) > 110 {
				reason = reason[:110]
			}
			reasons[reason]++
			if (bucket == "other" || bucket == "dsl") && len(examples) < 10 {
				examples = append(examples, bucket+": "+p+": "+msg)
			}
			return nil
		}
		ok++
		return nil
	})
	if errWalk != nil {
		t.Fatal(errWalk)
	}
	t.Logf("nuclei corpus: %d/%d parse (%.1f%%); failure buckets: %v", ok, total, 100*float64(ok)/float64(max(total, 1)), buckets)
	type rc struct {
		reason string
		count  int
	}
	var rcs []rc
	for r, c := range reasons {
		rcs = append(rcs, rc{r, c})
	}
	sort.Slice(rcs, func(i, j int) bool { return rcs[i].count > rcs[j].count })
	for i, r := range rcs {
		if i >= 15 {
			break
		}
		t.Logf("reason %4d × %s", r.count, r.reason)
	}
	for _, ex := range examples {
		t.Logf("other-example: %s", ex)
	}
}
