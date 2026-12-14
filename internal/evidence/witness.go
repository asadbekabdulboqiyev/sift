package evidence

// witness.go - the producer half of the vpmp/v2 target witness.
//
// The target echoes a signed per-epoch code in every response and publishes
// the whole signed list at /__sift/epochs. The engine records each code in its
// sample; after the run this helper fetches the list that the verifier will
// check the samples against.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// WitnessEndpoint is the path where a Sift witness target publishes its
// signed epoch list.
const WitnessEndpoint = "/__sift/epochs"

// FetchTargetWitness returns the target's signed epoch list when any record
// carries a witness code, and nil otherwise. A target that issues codes but
// cannot publish the list is an error: an unverifiable witness is worse than
// none. client may be nil (a five second default is used).
func FetchTargetWitness(target string, recs []attest.Record, client *http.Client) (*attest.Witness, error) {
	hasNonce := false
	for i := range recs {
		if recs[i].Nonce != "" {
			hasNonce = true
			break
		}
	}
	if !hasNonce {
		return nil, nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("evidence: samples carry target nonces but the target URL %q is unusable", target)
	}
	endpoint := u.Scheme + "://" + u.Host + WitnessEndpoint
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Get(endpoint) // #nosec G107 -- the operator chose the target
	if err != nil {
		return nil, fmt.Errorf("evidence: samples carry target nonces but %s could not be read: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("evidence: target witness endpoint %s returned %s", endpoint, resp.Status)
	}
	var w attest.Witness
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&w); err != nil {
		return nil, fmt.Errorf("evidence: target witness is not readable: %w", err)
	}
	if err := w.VerifySig(); err != nil {
		return nil, fmt.Errorf("evidence: target witness: %w", err)
	}
	return &w, nil
}
