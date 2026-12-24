package audit360

import (
	"context"
	"net/http"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// baselineNoisyForURL fetches the target twice with no payload and reports
// whether the response is too unstable for differential vuln/logic checks.
// The check uses status + body entropy + structural diff (response
// fingerprinting) to suppress false positives on noisy endpoints.
func baselineNoisyForURL(ctx context.Context, targetURL string, control func(network, address string, c syscall.RawConn) error) (bool, string) {
	client := core.NewHTTPClientWithControl(core.DefaultFingerprint, 5*time.Second, false, control)
	fetch := func() (scanner.ResponseFingerprint, bool) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return scanner.ResponseFingerprint{}, false
		}
		resp, err := client.Do(req)
		if err != nil {
			return scanner.ResponseFingerprint{}, false
		}
		body, _ := core.ReadBody(resp, 64*1024)
		return scanner.FingerprintResponse(resp.StatusCode, body), true
	}
	a, ok1 := fetch()
	b, ok2 := fetch()
	if !ok1 || !ok2 {
		return true, "baseline unavailable"
	}
	n := scanner.EvaluateBaseline(a, b)
	return n.Noisy, n.Reason
}
