package bankdlp

import (
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestWatchCleanSample(t *testing.T) {
	w := &Watch{}
	w.Inspect([]byte(`{"note":"nothing sensitive","order":"12345"}`))
	if w.HasLeaks() {
		t.Fatal("a clean sample was reported as a leak")
	}
	if w.Samples() != 1 {
		t.Fatalf("samples = %d", w.Samples())
	}
	if s := w.Summary(); s != "no cardholder/PII data" {
		t.Fatalf("summary = %q", s)
	}
	if ev := w.Evidence(); len(ev) != 0 {
		t.Fatalf("evidence = %v", ev)
	}
}

func TestWatchKeepsMaskedEvidenceOnly(t *testing.T) {
	w := &Watch{}
	w.Inspect([]byte(`{"card":"4111 1111 1111 1111","pinfl":"51234567890123"}`))
	if !w.HasLeaks() {
		t.Fatal("a leaking sample was not reported")
	}
	summary := w.Summary()
	for _, raw := range []string{"4111111111111111", "4111 1111 1111 1111", "51234567890123"} {
		if strings.Contains(summary, raw) {
			t.Fatalf("summary carries a raw value %q: %s", raw, summary)
		}
	}
	if !strings.Contains(summary, "pan x1") || !strings.Contains(summary, "pinfl x1") {
		t.Fatalf("summary = %q", summary)
	}
	ev := w.Evidence()
	if len(ev) == 0 {
		t.Fatal("no evidence retained")
	}
	joined := strings.Join(ev, "\n")
	for _, raw := range []string{"4111111111111111", "4111 1111 1111 1111", "51234567890123"} {
		if strings.Contains(joined, raw) {
			t.Fatalf("evidence carries a raw value %q:\n%s", raw, joined)
		}
	}
	if !strings.Contains(joined, "4111 **** **** 1111") {
		t.Fatalf("evidence lost the masked form:\n%s", joined)
	}
}

func TestWatchEvidenceIsBounded(t *testing.T) {
	w := &Watch{}
	for i := 0; i < watchMaxEvidence+20; i++ {
		w.Inspect([]byte(`card 4111 1111 1111 1111`))
	}
	if got := len(w.Evidence()); got != watchMaxEvidence {
		t.Fatalf("evidence = %d entries, want the cap %d", got, watchMaxEvidence)
	}
	// The counts stay exact even though the retained evidence is capped.
	if !strings.Contains(w.Summary(), "pan x"+strconv.Itoa(watchMaxEvidence+20)) {
		t.Fatalf("summary lost the exact count: %q", w.Summary())
	}
	if !strings.Contains(w.Summary(), "in "+strconv.Itoa(watchMaxEvidence+20)+" sampled response(s)") {
		t.Fatalf("summary lost the sample count: %q", w.Summary())
	}
}

func TestWatchConcurrent(t *testing.T) {
	w := &Watch{}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if (i+j)%3 == 0 {
					w.Inspect([]byte(`card 4111 1111 1111 1111`))
				} else {
					w.Inspect([]byte(`clean body`))
				}
				_ = w.Summary()
				_ = w.Evidence()
				_ = w.HasLeaks()
			}
		}(i)
	}
	wg.Wait()
	if w.Samples() != 400 {
		t.Fatalf("samples = %d, want 400", w.Samples())
	}
	if !w.HasLeaks() {
		t.Fatal("concurrent leaking samples were lost")
	}
}
