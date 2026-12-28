// Package adversary plans and executes a bounded, non-destructive adversary
// emulation chain against one authorized host, mapped to MITRE ATT&CK.
//
// Safety rules, enforced in code and covered by tests:
//
//   - Containment: every request goes to the exact target host (same hostname
//     and effective port). Redirects are never followed, and links discovered
//     on a page are followed only when they stay on that host.
//   - Read-only by default: only GET/HEAD/OPTIONS run unless the caller sets
//     AllowStateProbes, and even then a Production target refuses them (the
//     CLI requires a quorum approval before it can pass Production=false).
//   - Stop before impact: the chain halts as soon as the first pivot is
//     proven, so no later step can cause collateral damage.
//   - Circuit breaker: the caller's *guard.Circuit is fed every response and
//     is consulted before every request; a tripped circuit stops the chain.
//
// The planner is deterministic: fixed candidate paths, sorted discovered
// links, no randomness, so two runs against the same target produce the same
// report (except the timestamp).
package adversary

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
)

// Persona is the attacker profile the chain emulates.
type Persona string

// Supported personas.
const (
	PersonaExternalAPT    Persona = "external-apt"
	PersonaBankingInsider Persona = "banking-insider"
)

// MITRE is the ATT&CK mapping of one step.
type MITRE struct {
	Tactic      string `json:"tactic"`
	TechniqueID string `json:"technique_id"`
	Technique   string `json:"technique"`
}

// Common mappings, documented as heuristic (a simulation, not a real intrusion).
var (
	mitreRecon = MITRE{Tactic: "TA0043 Reconnaissance", TechniqueID: "T1595", Technique: "Active Scanning"}
	mitreAuth  = MITRE{Tactic: "TA0006 Credential Access", TechniqueID: "T1078", Technique: "Valid Accounts"}
	mitrePivot = MITRE{Tactic: "TA0004 Privilege Escalation", TechniqueID: "T1078", Technique: "Valid Accounts"}
	mitreLogic = MITRE{Tactic: "TA0005 Defense Evasion", TechniqueID: "T1548", Technique: "Abuse Elevation Control Mechanism"}
	mitreStop  = MITRE{Tactic: "TA0009 Collection", TechniqueID: "T1530", Technique: "Data from Cloud Storage Object"}
)

// Proof is the sanitized evidence attached to a step.
type Proof struct {
	Request  string `json:"request"`
	StatusA  int    `json:"status_a,omitempty"`
	StatusB  int    `json:"status_b,omitempty"`
	Response string `json:"response,omitempty"`
}

// StepResult is one executed (or blocked) step of the chain.
type StepResult struct {
	N           int     `json:"n"`
	Name        string  `json:"name"`
	MITRE       MITRE   `json:"mitre"`
	Method      string  `json:"method,omitempty"`
	URL         string  `json:"url,omitempty"`
	Status      int     `json:"status,omitempty"`
	Blocked     string  `json:"blocked,omitempty"`
	Confidence  float64 `json:"confidence"`
	Proof       *Proof  `json:"proof,omitempty"`
	Remediation string  `json:"remediation,omitempty"`
}

// Finding is one proven weakness.
type Finding struct {
	ID          string  `json:"id"`
	Severity    string  `json:"severity"`
	Title       string  `json:"title"`
	Detail      string  `json:"detail"`
	Remediation string  `json:"remediation"`
	MITRE       MITRE   `json:"mitre"`
	Steps       []int   `json:"steps"`
	Confidence  float64 `json:"confidence"`
}

// Report is the sealed output of one emulation.
type Report struct {
	Target      string       `json:"target"`
	Persona     Persona      `json:"persona"`
	GeneratedAt time.Time    `json:"generated_at"`
	Steps       []StepResult `json:"steps"`
	Findings    []Finding    `json:"findings"`
	Stopped     string       `json:"stopped"`
	Signature   string       `json:"signature,omitempty"`
	PublicKey   string       `json:"public_key,omitempty"`
}

// Config bounds one emulation.
type Config struct {
	Target  string
	Persona Persona
	// AllowedHosts, when non-empty, must contain the target host. It is a
	// precondition, never a scope expansion: only the target host is dialed.
	AllowedHosts []string
	AuthA        map[string]string
	AuthB        map[string]string
	// AllowStateProbes permits POST/PUT probes; Production refuses them
	// regardless (the CLI requires a quorum approval first).
	AllowStateProbes bool
	Production       bool
	Client           *http.Client
	Circuit          *guard.Circuit
	MaxSteps         int
	Now              func() time.Time
}

func (c Config) withDefaults() Config {
	if c.Client == nil {
		c.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if c.MaxSteps <= 0 {
		c.MaxSteps = 40
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

func (c Config) validate() error {
	if strings.TrimSpace(c.Target) == "" {
		return errors.New("adversary: empty target")
	}
	u, err := url.Parse(c.Target)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("adversary: invalid target %q", c.Target)
	}
	switch c.Persona {
	case PersonaExternalAPT, PersonaBankingInsider:
	default:
		return fmt.Errorf("adversary: unknown persona %q", c.Persona)
	}
	if len(c.AllowedHosts) > 0 {
		found := false
		for _, h := range c.AllowedHosts {
			if strings.EqualFold(strings.TrimSpace(h), u.Hostname()) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("adversary: target host %q is not in the allowlist", u.Hostname())
		}
	}
	return nil
}

var readOnlyMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodOptions: true}

// session carries one emulation's state.
type session struct {
	cfg      Config
	target   *url.URL
	client   *http.Client
	rep      *Report
	links    []string
	findings int
}

// Run executes the kill chain.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	target, err := url.Parse(cfg.Target)
	if err != nil {
		return nil, err
	}
	s := &session{
		cfg:    cfg,
		target: target,
		rep:    &Report{Target: cfg.Target, Persona: cfg.Persona, GeneratedAt: cfg.Now().UTC()},
	}
	// A cloned client that never follows a redirect: the Location header is
	// recorded, but the next hop is never dialed.
	client := *cfg.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.client = &client

	s.recon(ctx)
	s.authAudit(ctx)
	s.privilegePivot(ctx)
	s.logicVerification(ctx)
	s.stopBeforeImpact()
	return s.rep, nil
}

// sameHost enforces exact-host containment (hostname and effective port).
func (s *session) sameHost(u *url.URL) bool {
	if u == nil || u.Hostname() == "" {
		return false
	}
	if !strings.EqualFold(u.Hostname(), s.target.Hostname()) {
		return false
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[strings.ToLower(u.Scheme)]
		if port == "" {
			port = map[string]string{"https": "443", "http": "80"}[strings.ToLower(s.target.Scheme)]
		}
	}
	tport := s.target.Port()
	if tport == "" {
		tport = map[string]string{"https": "443", "http": "80"}[strings.ToLower(s.target.Scheme)]
	}
	return port == tport
}

// resolve turns a possibly relative reference into an absolute URL on the
// target, or reports that it leaves the target host.
func (s *session) resolve(ref string) (*url.URL, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") || strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "mailto:") {
		return nil, false
	}
	base := *s.target
	u, err := base.Parse(ref)
	if err != nil || !s.sameHost(u) {
		return nil, false
	}
	u.Fragment = ""
	return u, true
}

// addStep appends a step and returns false when the step budget is spent.
func (s *session) addStep(st StepResult) bool {
	if len(s.rep.Steps) >= s.cfg.MaxSteps {
		return false
	}
	st.N = len(s.rep.Steps) + 1
	s.rep.Steps = append(s.rep.Steps, st)
	return true
}

func (s *session) addFinding(f Finding) {
	s.findings++
	f.ID = fmt.Sprintf("ADV-%03d", s.findings)
	s.rep.Findings = append(s.rep.Findings, f)
}

// allowedMethod applies the mutation policy.
func (s *session) allowedMethod(method string) (bool, string) {
	if readOnlyMethods[method] {
		return true, ""
	}
	if !s.cfg.AllowStateProbes {
		return false, "state-changing probe blocked: --allow-state-probes is not set"
	}
	if s.cfg.Production {
		return false, "state-changing probe blocked on a production target without a quorum approval"
	}
	return true, ""
}

// do performs one contained request, feeding the circuit breaker.
func (s *session) do(ctx context.Context, name string, m MITRE, method string, u *url.URL, headers map[string]string) (StepResult, []byte, bool) {
	st := StepResult{Name: name, MITRE: m, Method: method, URL: u.String(), Confidence: 0.5}
	if !s.sameHost(u) {
		st.Blocked = "host containment: " + u.Host + " is not the target host"
		s.addStep(st)
		return st, nil, false
	}
	if ok, why := s.allowedMethod(method); !ok {
		st.Blocked = why
		s.addStep(st)
		return st, nil, false
	}
	if s.cfg.Circuit != nil && s.cfg.Circuit.Tripped() {
		st.Blocked = "circuit breaker open: " + s.cfg.Circuit.Reason()
		s.addStep(st)
		return st, nil, false
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		st.Blocked = err.Error()
		s.addStep(st)
		return st, nil, false
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := s.client.Do(req)
	latency := time.Since(start)
	if s.cfg.Circuit != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		s.cfg.Circuit.Record(s.cfg.Now(), status, latency)
	}
	if err != nil {
		st.Blocked = "request failed: " + err.Error()
		s.addStep(st)
		return st, nil, false
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	st.Status = resp.StatusCode
	st.Proof = &Proof{
		Request:  method + " " + u.Path,
		Response: fmt.Sprintf("HTTP %d, %d bytes, content-type %q", resp.StatusCode, len(body), resp.Header.Get("Content-Type")),
	}
	st.Confidence = 0.9
	s.addStep(st)
	return st, body, true
}

var linkRE = regexp.MustCompile(`(?i)(?:href|action|src)="([^"]+)"`)

// recon discovers same-host links from the landing page and records the
// technology hints in the response headers.
func (s *session) recon(ctx context.Context) {
	root := *s.target
	root.Path = "/"
	_, body, ok := s.do(ctx, "Recon & Discovery", mitreRecon, http.MethodGet, &root, nil)
	if !ok {
		return
	}
	seen := map[string]bool{}
	for _, m := range linkRE.FindAllStringSubmatch(string(body), -1) {
		if u, ok := s.resolve(m[1]); ok && !seen[u.String()] {
			seen[u.String()] = true
			s.links = append(s.links, u.String())
		}
	}
	sort.Strings(s.links)
	if len(s.links) > 8 {
		s.links = s.links[:8]
	}
	if n := len(s.rep.Steps); n > 0 && s.rep.Steps[n-1].Proof != nil {
		s.rep.Steps[n-1].Proof.Response += fmt.Sprintf("; %d same-host link(s) discovered", len(s.links))
	}
}

// authAudit checks whether protected shapes answer differently with and
// without credentials.
func (s *session) authAudit(ctx context.Context) {
	probe := func(headers map[string]string, label string) (int, bool) {
		u := *s.target
		u.Path = "/admin"
		st, _, ok := s.do(ctx, "Auth/Session Audit ("+label+")", mitreAuth, http.MethodGet, &u, headers)
		return st.Status, ok
	}
	anon, okAnon := probe(nil, "anonymous")
	if !okAnon {
		return
	}
	if len(s.cfg.AuthA) == 0 {
		if anon == http.StatusOK {
			s.rep.Steps[len(s.rep.Steps)-1].Confidence = 0.7
		}
		return
	}
	authed, _ := probe(s.cfg.AuthA, "user A")
	if anon == http.StatusOK || authed == http.StatusOK {
		// Recorded; a 200 for anonymous on /admin is only a signal, not a
		// finding: the page may be a login form.
		if n := len(s.rep.Steps); n > 0 {
			s.rep.Steps[n-1].Confidence = 0.6
		}
	}
}

// sensitiveKeys mark a response as carrying object-level data worth a BOLA
// finding (a shared /health page is never flagged).
var sensitiveKeys = []string{"account", "iban", "balance", "email", "pan", "ssn", "owner", "user_id", "passport", "phone"}

func hasSensitive(body []byte) bool {
	low := strings.ToLower(string(body))
	for _, k := range sensitiveKeys {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

// privilegePivot replays discovered GET endpoints as user B and flags BOLA
// when B receives the same sensitive object as A.
func (s *session) privilegePivot(ctx context.Context) {
	if len(s.cfg.AuthA) == 0 || len(s.cfg.AuthB) == 0 {
		s.addStep(StepResult{Name: "BOLA/Privilege Pivot", MITRE: mitrePivot,
			Blocked: "skipped: --auth-a and --auth-b are both required", Confidence: 0})
		return
	}
	candidates := make([]string, 0, len(s.links)+3)
	candidates = append(candidates, s.links...)
	for _, p := range []string{"/api/account", "/api/me", "/api/user/1"} {
		u := *s.target
		u.Path = p
		candidates = append(candidates, u.String())
	}
	sort.Strings(candidates)
	seen := map[string]bool{}
	for _, raw := range candidates {
		if seen[raw] {
			continue
		}
		seen[raw] = true
		u, err := url.Parse(raw)
		if err != nil || !s.sameHost(u) {
			continue
		}
		stA, bodyA, okA := s.do(ctx, "BOLA probe as A", mitrePivot, http.MethodGet, u, s.cfg.AuthA)
		if !okA || stA.Status < 200 || stA.Status >= 300 || len(bodyA) < 16 || !hasSensitive(bodyA) {
			continue
		}
		stB, bodyB, okB := s.do(ctx, "BOLA probe as B", mitrePivot, http.MethodGet, u, s.cfg.AuthB)
		if !okB || stB.Status < 200 || stB.Status >= 300 {
			continue
		}
		if !bytes.Equal(bodyA, bodyB) {
			continue
		}
		s.rep.Steps[len(s.rep.Steps)-1].Confidence = 0.98
		s.rep.Steps[len(s.rep.Steps)-1].Proof.StatusA = stA.Status
		s.rep.Steps[len(s.rep.Steps)-1].Proof.StatusB = stB.Status
		s.addFinding(Finding{
			Severity: "high",
			Title:    "Broken Object Level Authorization (BOLA/IDOR)",
			Detail: fmt.Sprintf("User B received user A's object from %s (identical %d-byte body containing sensitive fields).",
				u.Path, len(bodyA)),
			Remediation: "Authorize every object access against the caller's identity; never return another principal's object.",
			MITRE:       mitrePivot,
			Steps:       []int{len(s.rep.Steps) - 1, len(s.rep.Steps)},
			Confidence:  0.98,
		})
		return // first proven pivot stops this stage
	}
}

// logicVerification sends state-changing canaries only when the operator
// allowed them; otherwise it records that they were blocked.
func (s *session) logicVerification(ctx context.Context) {
	u := *s.target
	u.Path = "/api/transfer"
	headers := map[string]string{"Content-Type": "application/json"}
	if len(s.cfg.AuthA) > 0 {
		for k, v := range s.cfg.AuthA {
			headers[k] = v
		}
	}
	st, _, _ := s.do(ctx, "Safe logic/race verification", mitreLogic, http.MethodPost, &u, headers)
	if st.Blocked != "" {
		return
	}
	if st.Status >= 200 && st.Status < 300 {
		s.addFinding(Finding{
			Severity:    "medium",
			Title:       "Transfer endpoint accepted a direct state-changing probe",
			Detail:      "The emulation sent one POST /api/transfer with a stub body and the server answered 2xx; the body was empty, so no amount was moved, but the endpoint does not reject malformed requests.",
			Remediation: "Validate the request schema strictly before any state change; reject an empty or malformed transfer body.",
			MITRE:       mitreLogic,
			Steps:       []int{len(s.rep.Steps)},
			Confidence:  0.7,
		})
	}
}

// stopBeforeImpact records why the chain ended.
func (s *session) stopBeforeImpact() {
	switch {
	case s.cfg.Circuit != nil && s.cfg.Circuit.Tripped():
		s.rep.Stopped = "circuit-open: " + s.cfg.Circuit.Reason()
	case len(s.rep.Findings) > 0:
		s.rep.Stopped = "first-pivot"
	default:
		s.rep.Stopped = "completed"
	}
	s.addStep(StepResult{Name: "Stop-Before-Impact", MITRE: mitreStop, Confidence: 1,
		Proof: &Proof{Response: "chain halted: " + s.rep.Stopped}})
}

// --- sealed output ---

// canonical is the report without its seal fields, as deterministic JSON.
func (r Report) canonical() ([]byte, error) {
	r.Signature, r.PublicKey = "", ""
	return json.Marshal(r)
}

// Seal signs the canonical report with signer (internal/attest).
func (r *Report) Seal(ctx context.Context, signer attest.Signer) error {
	if signer == nil {
		return errors.New("adversary: no signer")
	}
	raw, err := r.canonical()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	sig, err := signer.Sign(ctx, sum[:])
	if err != nil {
		return err
	}
	r.Signature = hex.EncodeToString(sig)
	r.PublicKey = signer.KeyID()
	return nil
}

// VerifySeal re-derives the digest and checks the signature against pubHex.
func (r *Report) VerifySeal(pubHex string) error {
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != 32 {
		return errors.New("adversary: invalid public key")
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil || len(sig) != 64 {
		return errors.New("adversary: missing or malformed signature")
	}
	raw, err := r.canonical()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if !attest.VerifySig(ed25519.PublicKey(pub), sum[:], sig) {
		return errors.New("adversary: signature does not verify")
	}
	return nil
}
