package racespend

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// analyze fills report aggregates and findings based on observed attempts.
// It is deterministic and only uses data present in the report.
func analyze(r *Report, cfg Config) {
	if r == nil {
		return
	}
	same := make([]Attempt, 0, len(r.Attempts))
	distinct := make([]Attempt, 0, len(r.Attempts))
	for _, a := range r.Attempts {
		if a.Burst == "distinct-key" || strings.HasPrefix(a.Burst, "distinct-key-") {
			distinct = append(distinct, a)
		} else {
			// "same-key" and "same-key-N"
			same = append(same, a)
		}
	}

	sameSuccess := successfulAttempts(same)
	distinctSuccess := successfulAttempts(distinct)
	r.Successes = len(sameSuccess)
	r.DistinctSuccessBodies = distinctBodyHashes(sameSuccess)

	// Detection rule: double spend / idempotency violation on same key.
	// A correct idempotent transfer endpoint must produce at most one
	// successful side effect for the same idempotency key.
	//
	// Evidence of distinct side effects:
	// - distinct transaction ids (strongest signal), OR
	// - distinct response bodies when no transaction ids are present.
	// If transaction ids are present and all identical, multiple 2xx
	// responses are treated as idempotent replays (not a double spend),
	// even if incidental body fields (timestamps, replay flags) differ.
	if len(sameSuccess) > 1 {
		ids := distinctTxnIDs(sameSuccess)
		hasTxnIDs := ids > 0
		distinctEffects := false
		switch {
		case hasTxnIDs:
			distinctEffects = ids > 1
		default:
			distinctEffects = r.DistinctSuccessBodies > 1
		}
		if distinctEffects {
			msg := fmt.Sprintf("same idempotency key accepted %d times with distinct side effects (distinct_bodies=%d distinct_txn_ids=%d)", len(sameSuccess), r.DistinctSuccessBodies, ids)
			r.DoubleSpend = true
			r.IdempotencyMissing = cfg.IdempotencyHeader != ""
			r.Findings = append(r.Findings, Finding{
				Kind:     "double_spend",
				Severity: "high",
				Message:  msg,
				Evidence: attemptIndexes(sameSuccess),
			})
			if cfg.IdempotencyHeader != "" {
				r.Findings = append(r.Findings, Finding{
					Kind:     "idempotency_missing",
					Severity: "high",
					Message:  "idempotency key was reused but the server committed the transfer more than once (distinct transaction ids/bodies observed)",
					Evidence: attemptIndexes(sameSuccess),
				})
			}
		}
	}

	// Detection rule: missing idempotency support signal.
	// If we ran a distinct-key burst and got multiple distinct successes,
	// and the same-key burst also produced multiple successes, the server
	// is not deduplicating by idempotency key. (Distinct-key successes are
	// expected when the endpoint is racy; the key observation is same-key
	// multiplicity.)
	if cfg.IdempotencyHeader != "" && len(sameSuccess) > 1 && len(distinctSuccess) > 1 {
		// Avoid duplicate finding when already reported above.
		if !hasFindingKind(r.Findings, "idempotency_missing") {
			r.IdempotencyMissing = true
			r.Findings = append(r.Findings, Finding{
				Kind:     "idempotency_missing",
				Severity: "high",
				Message:  fmt.Sprintf("distinct idempotency keys produced %d successes and reused key produced %d successes; server does not enforce idempotency", len(distinctSuccess), len(sameSuccess)),
				Evidence: attemptIndexes(sameSuccess),
			})
		}
	}

	// Detection rule: missing idempotency key accepted/possible.
	// If no idempotency header was configured at all and the same burst
	// produced multiple successful side effects, the caller has no
	// deduplication contract to evaluate and the endpoint accepted
	// concurrent transfers. Flag as missing idempotency; mark double
	// spend when effects are distinct.
	if cfg.IdempotencyHeader == "" && len(sameSuccess) > 1 {
		ids := distinctTxnIDs(sameSuccess)
		hasTxnIDs := ids > 0
		distinctEffects := (hasTxnIDs && ids > 1) || (!hasTxnIDs && r.DistinctSuccessBodies > 1)
		msg := "no idempotency header configured and multiple concurrent transfers succeeded; server cannot deduplicate retries"
		if !distinctEffects {
			msg = "no idempotency header configured; multiple identical successes observed (cannot prove distinct side effects without transaction ids)"
		}
		r.Findings = append(r.Findings, Finding{
			Kind:     "idempotency_missing",
			Severity: "medium",
			Message:  msg,
			Evidence: attemptIndexes(sameSuccess),
		})
		r.IdempotencyMissing = true
		if distinctEffects {
			r.DoubleSpend = true
		}
	}

	// Detection rule: overdraft.
	// Only when response bodies expose balance/amount data.
	if msg, evidence, ok := detectOverdraft(same); ok {
		r.Overdraft = true
		r.Findings = append(r.Findings, Finding{
			Kind:     "overdraft",
			Severity: "high",
			Message:  msg,
			Evidence: evidence,
		})
	}
}

func successfulAttempts(attempts []Attempt) []Attempt {
	out := make([]Attempt, 0, len(attempts))
	for _, a := range attempts {
		if a.Err == "" && a.Status >= 200 && a.Status <= 299 {
			out = append(out, a)
		}
	}
	return out
}

func distinctBodyHashes(attempts []Attempt) int {
	seen := map[string]struct{}{}
	for _, a := range attempts {
		if a.BodyHash == "" {
			continue
		}
		seen[a.BodyHash] = struct{}{}
	}
	return len(seen)
}

func distinctTxnIDs(attempts []Attempt) int {
	seen := map[string]struct{}{}
	for _, a := range attempts {
		if a.TxnID == "" {
			continue
		}
		seen[a.TxnID] = struct{}{}
	}
	return len(seen)
}

func attemptIndexes(attempts []Attempt) []int {
	out := make([]int, 0, len(attempts))
	for _, a := range attempts {
		out = append(out, a.Index)
	}
	sort.Ints(out)
	return out
}

func hasFindingKind(findings []Finding, kind string) bool {
	for _, f := range findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

func detectOverdraft(attempts []Attempt) (string, []int, bool) {
	var (
		negEvidence []int
		negBalance  *float64
	)
	balancesSeen := 0
	amountsSeen := 0
	successes := make([]Attempt, 0, len(attempts))
	minNonNegBalance := math.Inf(1)
	maxBalance := math.Inf(-1)

	for _, a := range attempts {
		if a.Balance != nil {
			balancesSeen++
			b := *a.Balance
			if b < minNonNegBalance {
				minNonNegBalance = b
			}
			if b > maxBalance {
				maxBalance = b
			}
			if b < 0 {
				negEvidence = append(negEvidence, a.Index)
				if negBalance == nil || b < *negBalance {
					v := b
					negBalance = &v
				}
			}
		}
		if a.Amount != nil {
			amountsSeen++
		}
		if a.Err == "" && a.Status >= 200 && a.Status <= 299 {
			successes = append(successes, a)
		}
	}

	if len(negEvidence) > 0 {
		sort.Ints(negEvidence)
		return fmt.Sprintf("response reported negative balance %.2f (overdraft)", *negBalance), negEvidence, true
	}

	// If balances/amounts are not exposed, do not invent an overdraft.
	if balancesSeen == 0 || amountsSeen == 0 {
		return "", nil, false
	}

	// Only count distinct successful side effects. Identical transaction IDs
	// (or identical bodies when no IDs exist) indicate idempotent replays,
	// not multiple debits.
	ids := distinctTxnIDs(successes)
	distinctEffects := 0
	switch {
	case ids > 0:
		distinctEffects = ids
	case distinctBodyHashes(successes) > 0:
		distinctEffects = distinctBodyHashes(successes)
	default:
		distinctEffects = len(successes)
	}
	if distinctEffects <= 1 {
		return "", nil, false
	}

	amount, ok := consistentAmount(attempts)
	if !ok || amount <= 0 || math.IsInf(maxBalance, -1) {
		return "", nil, false
	}
	// Starting balance upper bound inferred conservatively: max observed
	// balance plus one amount (a balance may be reported post-debit).
	upperStart := maxBalance + amount
	if float64(distinctEffects)*amount > upperStart+0.0001 && minNonNegBalance < amount {
		evidence := make([]int, 0, len(successes))
		for _, a := range successes {
			evidence = append(evidence, a.Index)
		}
		sort.Ints(evidence)
		return fmt.Sprintf("%d distinct successful debits of %.2f exceed inferred starting balance %.2f (min observed balance %.2f)", distinctEffects, amount, upperStart, minNonNegBalance), evidence, true
	}

	return "", nil, false
}

func consistentAmount(attempts []Attempt) (float64, bool) {
	var (
		amount float64
		set    bool
	)
	for _, a := range attempts {
		if a.Amount == nil {
			continue
		}
		v := *a.Amount
		if v < 0 {
			v = -v
		}
		if !set {
			amount = v
			set = true
			continue
		}
		if math.Abs(amount-v) > 0.0001 {
			return 0, false
		}
	}
	return amount, set
}

// extractFinancialFields defensively parses common balance/amount/txn id
// fields from a JSON response body. It never panics on malformed input and
// never invents values: absence returns nil/empty.
func extractFinancialFields(body []byte) (balance *float64, amount *float64, txnID string) {
	if len(body) == 0 {
		return nil, nil, ""
	}
	// Quick reject: must look like JSON object/array.
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, nil, ""
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, nil, ""
	}
	bal, amt, id := walkFinancialFields(v)
	if bal != nil {
		balance = bal
	}
	if amt != nil {
		amount = amt
	}
	txnID = id
	return balance, amount, txnID
}

func walkFinancialFields(v any) (*float64, *float64, string) {
	var balance, amount *float64
	var txnID string

	switch t := v.(type) {
	case map[string]any:
		// Prefer explicit keys at this level.
		for k, val := range t {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch lk {
			case "balance", "available_balance", "new_balance", "remaining_balance":
				if f, ok := toFloat(val); ok {
					vv := f
					balance = &vv
				}
			case "amount", "debit", "debited_amount", "transfer_amount":
				if f, ok := toFloat(val); ok {
					vv := f
					amount = &vv
				}
			case "transaction_id", "transactionid", "txn_id", "txnid", "id", "transfer_id":
				if txnID == "" {
					if s, ok := val.(string); ok && looksLikeTxnID(lk, s) {
						txnID = s
					} else if n, ok := toFloat(val); ok && lk != "id" {
						// numeric txn ids (not generic "id" which can be user id)
						txnID = strings.TrimSpace(fmt.Sprintf("%.0f", n))
					}
				}
			}
		}
		// Recurse into nested objects to find missing fields.
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := t[k]
			b, a, id := walkFinancialFields(child)
			if balance == nil && b != nil {
				balance = b
			}
			if amount == nil && a != nil {
				amount = a
			}
			if txnID == "" && id != "" {
				txnID = id
			}
		}
	case []any:
		for _, it := range t {
			b, a, id := walkFinancialFields(it)
			if balance == nil && b != nil {
				balance = b
			}
			if amount == nil && a != nil {
				amount = a
			}
			if txnID == "" && id != "" {
				txnID = id
			}
		}
	}
	return balance, amount, txnID
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case float32:
		f := float64(n)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		if err != nil {
			return 0, false
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case string:
		// Avoid parsing arbitrary strings as numbers; only accept plain decimals.
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		var f float64
		_, err := fmt.Sscanf(s, "%f", &f)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		// Ensure the whole string was numeric-ish.
		if !isNumericString(s) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func isNumericString(s string) bool {
	dot := false
	digits := 0
	for i, r := range s {
		switch {
		case r == '-' || r == '+':
			if i != 0 {
				return false
			}
		case r == '.':
			if dot {
				return false
			}
			dot = true
		case r >= '0' && r <= '9':
			digits++
		default:
			return false
		}
	}
	return digits > 0
}

func looksLikeTxnID(key, val string) bool {
	if strings.TrimSpace(val) == "" {
		return false
	}
	// For generic "id", only accept values that look like transaction ids.
	if strings.ToLower(key) == "id" {
		lv := strings.ToLower(val)
		return strings.Contains(lv, "txn") || strings.Contains(lv, "tx") || strings.Contains(lv, "transfer")
	}
	return true
}

func computeSkew(attempts []Attempt) Stats {
	// Skew is measured as completion-time deltas relative to the earliest
	// completion in the burst. This captures how spread out the actual
	// request completions were (a proxy for how synchronized the burst
	// was). Uses monotonic clock readings from time.Now().
	type sample struct {
		end time.Time
		ok  bool
	}
	samples := make([]sample, 0, len(attempts))
	for _, a := range attempts {
		if a.StartedAt.IsZero() {
			continue
		}
		// A zero latency is a real measurement on a coarse clock (Windows
		// runners can complete a loopback burst inside one tick); dropping it
		// reported an empty sample set for a burst that did run.
		latency := a.Latency
		if latency < 0 {
			latency = 0
		}
		samples = append(samples, sample{end: a.StartedAt.Add(latency), ok: true})
	}
	if len(samples) == 0 {
		return Stats{}
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i].end.Before(samples[j].end) })
	base := samples[0].end
	values := make([]float64, 0, len(samples))
	for _, s := range samples {
		d := s.end.Sub(base)
		if d < 0 {
			d = 0
		}
		values = append(values, float64(d.Microseconds()))
	}
	return statsFromUS(values)
}

func statsFromUS(values []float64) Stats {
	if len(values) == 0 {
		return Stats{}
	}
	minV := values[0]
	maxV := values[0]
	sum := 0.0
	for _, v := range values {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
	}
	mean := sum / float64(len(values))
	variance := 0.0
	for _, v := range values {
		d := v - mean
		variance += d * d
	}
	variance /= float64(len(values))
	return Stats{
		Count:    len(values),
		MinUS:    minV,
		MaxUS:    maxV,
		MeanUS:   mean,
		StddevUS: math.Sqrt(variance),
	}
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func mergeSkew(a, b Stats) Stats {
	if a.Count == 0 {
		return b
	}
	if b.Count == 0 {
		return a
	}
	// Combine using aggregate formula.
	total := a.Count + b.Count
	mean := (a.MeanUS*float64(a.Count) + b.MeanUS*float64(b.Count)) / float64(total)
	// Variance combine (parallel algorithm)
	va := a.StddevUS * a.StddevUS
	vb := b.StddevUS * b.StddevUS
	delta := b.MeanUS - a.MeanUS
	variance := (float64(a.Count)*va + float64(b.Count)*vb + float64(a.Count)*float64(b.Count)*delta*delta/float64(total)) / float64(total)
	minV := a.MinUS
	if b.MinUS < minV {
		minV = b.MinUS
	}
	maxV := a.MaxUS
	if b.MaxUS > maxV {
		maxV = b.MaxUS
	}
	return Stats{Count: total, MinUS: minV, MaxUS: maxV, MeanUS: mean, StddevUS: math.Sqrt(variance)}
}
