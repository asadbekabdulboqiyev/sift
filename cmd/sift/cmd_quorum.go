package main

// cmd_quorum.go implements `sift quorum`:
//
//	request  open an M-of-N approval request for a high-impact action
//	approve  record one officer's cryptographic approval
//	status   show one request (state, approvals, digest)
//	list     show the tenant's requests
//
// The officer registry is a JSON file ({"threshold":2,"officers":[...]}); its
// public keys are the only identities whose approvals count. The request
// store holds one signed JSON document per request.
//
// Enforcement points call requireQuorum: a production-tagged load test always
// needs an approved request, and issuer-key revocation needs one whenever an
// officer registry is configured.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/alertwire"
	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/memguard"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum/shamir"
)

func cmdQuorum() {
	args := os.Args[2:]
	if len(args) == 0 {
		printQuorumGuide()
		return
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "help", "-h", "--help":
		printQuorumGuide()
	case "request":
		quorumRequest(rest)
	case "approve":
		quorumApprove(rest)
	case "status":
		quorumStatus(rest)
	case "list":
		quorumList(rest)
	case "split-recovery":
		quorumSplitRecovery(rest)
	case "recover":
		quorumRecover(rest)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown quorum subcommand %q (use: request|approve|status|list|split-recovery|recover)\n", sub)
		exitProcess(2)
	}
}

func printQuorumGuide() {
	fmt.Print(`sift quorum -- M-of-N cryptographic approval for high-impact actions

  sift quorum request --action pentest.production --target https://api.example.com
  sift quorum approve --id <request> --officer alice --key alice.pem
  sift quorum status  --id <request>
  sift quorum list

  sift quorum split-recovery --secret master.key --shares 2 --officers 3 --out shares/
  sift quorum recover --share shares/share-01-of-03.json --share shares/share-03-of-03.json --out master.key

  --tenant <id>          workspace (default: $SIFT_TENANT or "default")
  --store <dir>          request store (default: $SIFT_QUORUM_DIR or <SIFT_HOME>/quorum)
  --officers-file <f>    officer registry (default: $SIFT_QUORUM_OFFICERS or <SIFT_HOME>/quorum-officers.json)
  --threshold <n>        approvals required (default: the registry's threshold)
  --expires <duration>   request lifetime (default: 24h)

The officer registry is JSON:

  {"threshold": 2, "officers": [{"id": "alice", "public_key": "<ed25519 hex>"}]}

Each approval is an Ed25519 signature over the request digest, verified
against the officer's registered key before it counts. Production-tagged load
tests require an approved request; issuer-key revocation requires one whenever
the registry is configured.
`)
}

// quorumTenant is the workspace used by the CLI.
func quorumTenant() string {
	if t := strings.TrimSpace(os.Getenv("SIFT_TENANT")); t != "" {
		return t
	}
	return "default"
}

func quorumStoreDir() string {
	d, _ := quorum.Paths(authz.ConfigHome())
	return d
}

func quorumOfficersFile() string {
	_, f := quorum.Paths(authz.ConfigHome())
	return f
}

// openQuorum loads the service. configured is false when no officer registry
// exists: quorum is then simply not in force (backward-compatible local use).
func openQuorum(storeDir, officersFile string) (*quorum.Service, bool, error) {
	svc, configured, err := quorum.Open(storeDir, officersFile)
	if err == nil && configured {
		// SOC alerting: every request and approval is enqueued for the
		// configured transports (non-blocking; a no-op without alerting).
		alertwire.InstallQuorumHooks(svc)
	}
	return svc, configured, err
}

// quorumResource returns the identity an approval covers for a target: the
// lowercased scheme and host, without path or query, so one approval covers
// every path on that host. Unparseable input is used verbatim (trimmed).
func quorumResource(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// requireQuorum enforces an approved request for (action, resource). It is a
// no-op only when no officer registry is configured. When one is configured,
// a missing approval is fatal: the action does not proceed.
func requireQuorum(action, resource string) {
	svc, configured, err := openQuorum(quorumStoreDir(), quorumOfficersFile())
	if err != nil {
		fatal(fmt.Errorf("quorum: %w", err))
	}
	if !configured {
		return
	}
	req, err := svc.Require(context.Background(), quorumTenant(), action, resource)
	if err != nil {
		fatal(fmt.Errorf("%w (open one with `sift quorum request --action %s --resource %q`, then collect approvals)", err, action, resource))
	}
	fmt.Fprintf(os.Stderr, "quorum: request %s approved by %d officer(s)\n", firstN(req.ID, 16), len(req.Approvals))
}

// requireQuorumStrict is the production variant: quorum must be configured and
// approved. It is for actions that are never allowed unilaterally, so a
// missing registry is an error, not a bypass.
func requireQuorumStrict(action, resource string) {
	svc, configured, err := openQuorum(quorumStoreDir(), quorumOfficersFile())
	if err != nil {
		fatal(fmt.Errorf("quorum: %w", err))
	}
	if !configured {
		fatal(fmt.Errorf("quorum: %s on %q requires an officer registry (create %s, see `sift quorum --help`)", action, resource, quorumOfficersFile()))
	}
	req, err := svc.Require(context.Background(), quorumTenant(), action, resource)
	if err != nil {
		fatal(fmt.Errorf("%w (open one with `sift quorum request --action %s --resource %q`, then collect approvals)", err, action, resource))
	}
	fmt.Fprintf(os.Stderr, "quorum: request %s approved by %d officer(s)\n", firstN(req.ID, 16), len(req.Approvals))
}

// quorumFlags are the flags shared by every subcommand.
type quorumFlags struct {
	tenant   string
	store    string
	officers string
	asJSON   bool
}

func addQuorumFlags(fs *flag.FlagSet, q *quorumFlags) {
	fs.StringVar(&q.tenant, "tenant", "", "workspace id (default: $SIFT_TENANT or \"default\")")
	fs.StringVar(&q.store, "store", "", "request store directory (default: $SIFT_QUORUM_DIR or <SIFT_HOME>/quorum)")
	fs.StringVar(&q.officers, "officers-file", "", "officer registry (default: $SIFT_QUORUM_OFFICERS or <SIFT_HOME>/quorum-officers.json)")
	fs.BoolVar(&q.asJSON, "json", false, "machine-readable output")
}

func (q quorumFlags) resolve() (tenant, store, officers string) {
	tenant, store, officers = q.tenant, q.store, q.officers
	if tenant == "" {
		tenant = quorumTenant()
	}
	if store == "" {
		store = quorumStoreDir()
	}
	if officers == "" {
		officers = quorumOfficersFile()
	}
	return tenant, store, officers
}

func quorumRequest(args []string) {
	fs := flag.NewFlagSet("quorum request", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		q           quorumFlags
		action      string
		resource    string
		target      string
		threshold   int
		officerList string
		requestedBy string
		expires     time.Duration
	)
	addQuorumFlags(fs, &q)
	fs.StringVar(&action, "action", "", "action to approve ("+quorum.ActionProductionPentest+" or "+quorum.ActionIssuerRevoke+", free-form allowed)")
	fs.StringVar(&resource, "resource", "", "resource the approval covers")
	fs.StringVar(&target, "target", "", "target URL; sets --resource to its scheme://host")
	fs.IntVar(&threshold, "threshold", 0, "approvals required (default: the registry's threshold)")
	fs.StringVar(&officerList, "officers", "", "comma-separated officer ids allowed to approve (default: all)")
	fs.StringVar(&requestedBy, "requested-by", "", "who asks for the approval")
	fs.DurationVar(&expires, "expires", 0, "request lifetime (default: 24h)")
	parseFlags(fs, args)

	tenant, storeDir, officersFile := q.resolve()
	if action == "" {
		fatal(fmt.Errorf("quorum request: --action is required"))
	}
	if resource == "" && target != "" {
		resource = quorumResource(target)
	}
	if resource == "" {
		fatal(fmt.Errorf("quorum request: --resource or --target is required"))
	}
	svc, configured, err := openQuorum(storeDir, officersFile)
	if err != nil {
		fatal(err)
	}
	if !configured {
		fatal(fmt.Errorf("quorum request: officer registry %s does not exist", officersFile))
	}
	if expires > 0 {
		svc.SetTTL(expires)
	}
	var ids []string
	if officerList != "" {
		for _, id := range strings.Split(officerList, ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
	}
	if requestedBy == "" {
		requestedBy = os.Getenv("USER")
	}
	req, err := svc.Request(context.Background(), tenant, action, resource, requestedBy, threshold, ids)
	if err != nil {
		fatal(err)
	}
	printQuorumRequest(req, q.asJSON)
}

func quorumApprove(args []string) {
	fs := flag.NewFlagSet("quorum approve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		q         quorumFlags
		id        string
		officer   string
		keyPath   string
		signerRef string
		signature string
	)
	addQuorumFlags(fs, &q)
	fs.StringVar(&id, "id", "", "request id (required)")
	fs.StringVar(&officer, "officer", "", "officer id (required)")
	fs.StringVar(&keyPath, "key", "", "officer Ed25519 keypair PEM")
	fs.StringVar(&signerRef, "signer", "", "officer signer ref (file://, vault://, awskms://, pkcs11://)")
	fs.StringVar(&signature, "signature", "", "pre-made hex Ed25519 signature over the request digest (for keys in an HSM)")
	parseFlags(fs, args)

	tenant, storeDir, officersFile := q.resolve()
	if id == "" || officer == "" {
		fatal(fmt.Errorf("quorum approve: --id and --officer are required"))
	}
	svc, configured, err := openQuorum(storeDir, officersFile)
	if err != nil {
		fatal(err)
	}
	if !configured {
		fatal(fmt.Errorf("quorum approve: officer registry %s does not exist", officersFile))
	}
	ctx := context.Background()
	var req quorum.Request
	switch {
	case signature != "":
		sig, err := hex.DecodeString(strings.TrimSpace(signature))
		if err != nil {
			fatal(fmt.Errorf("quorum approve: --signature is not hex: %w", err))
		}
		req, err = svc.ApproveSignature(ctx, tenant, id, officer, sig)
		if err != nil {
			fatal(err)
		}
	case keyPath != "" || signerRef != "":
		ref := signerRef
		if ref == "" {
			ref = keyPath
		}
		signer, err := attest.ResolveSigner(ctx, ref)
		if err != nil {
			fatal(err)
		}
		req, err = svc.Approve(ctx, tenant, id, officer, signer)
		if err != nil {
			fatal(err)
		}
	default:
		fatal(fmt.Errorf("quorum approve: one of --key, --signer or --signature is required"))
	}
	printQuorumRequest(req, q.asJSON)
}

func quorumStatus(args []string) {
	fs := flag.NewFlagSet("quorum status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		q  quorumFlags
		id string
	)
	addQuorumFlags(fs, &q)
	fs.StringVar(&id, "id", "", "request id")
	parseFlags(fs, args)

	tenant, storeDir, officersFile := q.resolve()
	svc, configured, err := openQuorum(storeDir, officersFile)
	if err != nil {
		fatal(err)
	}
	if !configured {
		fatal(fmt.Errorf("quorum status: officer registry %s does not exist", officersFile))
	}
	if id == "" {
		quorumListWith(svc, tenant, q.asJSON)
		return
	}
	req, err := svc.Status(context.Background(), tenant, id)
	if err != nil {
		fatal(err)
	}
	printQuorumRequest(req, q.asJSON)
}

func quorumList(args []string) {
	fs := flag.NewFlagSet("quorum list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var q quorumFlags
	addQuorumFlags(fs, &q)
	parseFlags(fs, args)
	tenant, storeDir, officersFile := q.resolve()
	svc, configured, err := openQuorum(storeDir, officersFile)
	if err != nil {
		fatal(err)
	}
	if !configured {
		fatal(fmt.Errorf("quorum list: officer registry %s does not exist", officersFile))
	}
	quorumListWith(svc, tenant, q.asJSON)
}

func quorumListWith(svc *quorum.Service, tenantID string, asJSON bool) {
	list, err := svc.List(context.Background(), tenantID, 0)
	if err != nil {
		fatal(err)
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return
	}
	if len(list) == 0 {
		fmt.Printf("No quorum requests for %s\n", tenantID)
		return
	}
	for _, req := range list {
		fmt.Printf("%s  %-10s  %-24s  %-40s  %d/%d approvals  expires %s\n",
			firstN(req.ID, 16), req.State, req.Action, firstN(req.Resource, 40),
			len(req.Approvals), req.Threshold, req.ExpiresAt.Format(time.RFC3339))
	}
}

func printQuorumRequest(req quorum.Request, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(req)
		return
	}
	fmt.Printf("Request:  %s\nState:    %s\nTenant:   %s\nAction:   %s\nResource: %s\nRequested %s by %s\nExpires:  %s\nDigest:   %s\nThreshold: %d of [%s]\n",
		req.ID, req.State, req.TenantID, req.Action, req.Resource,
		req.RequestedAt.Format(time.RFC3339), req.RequestedBy,
		req.ExpiresAt.Format(time.RFC3339), hex.EncodeToString(req.Digest()),
		req.Threshold, strings.Join(req.Officers, ", "))
	if len(req.Approvals) == 0 {
		fmt.Println("Approvals: none")
		return
	}
	fmt.Println("Approvals:")
	for _, ap := range req.Approvals {
		fmt.Printf("  %-16s %s  %s…\n", ap.Officer, ap.SignedAt.Format(time.RFC3339), firstN(ap.Signature, 16))
	}
}

// --- break-glass recovery (Shamir M-of-N over GF(256)) ---

// recoveryShareVersion guards the on-disk share envelope.
const recoveryShareVersion = 1

// recoveryShare is one share file. The threshold/shares fields are metadata
// for operators: recovery uses them only to fail early with a clear message,
// never as a security decision - the information-theoretic guarantee comes
// from the Shamir math over the share bytes.
type recoveryShare struct {
	Version   int    `json:"version"`
	Threshold int    `json:"threshold"`
	Shares    int    `json:"shares"`
	Index     int    `json:"index"`
	X         string `json:"x"`     // hex, the GF(256) evaluation point
	Share     string `json:"share"` // hex, x followed by the y bytes
}

func quorumSplitRecovery(args []string) {
	fs := flag.NewFlagSet("quorum split-recovery", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		secretPath string
		m, n       int
		outDir     string
		force      bool
	)
	fs.StringVar(&secretPath, "secret", "", "file with the master recovery key (raw bytes, required)")
	fs.IntVar(&m, "shares", 0, "approvals needed to reconstruct (M, required)")
	fs.IntVar(&n, "officers", 0, "total shares to create (N, required)")
	fs.StringVar(&outDir, "out", ".", "directory for the share files")
	fs.BoolVar(&force, "force", false, "overwrite existing share files")
	parseFlags(fs, args)

	if secretPath == "" || m < 2 || n < m {
		fatal(fmt.Errorf("quorum split-recovery: --secret, --shares M>=2 and --officers N>=M are required"))
	}
	secret, err := os.ReadFile(filepath.Clean(secretPath)) // #nosec G304 -- operator-selected secret file.
	if err != nil {
		fatal(fmt.Errorf("quorum split-recovery: %w", err))
	}
	defer memguard.Zero(secret)
	if len(secret) == 0 {
		fatal(fmt.Errorf("quorum split-recovery: %s is empty", secretPath))
	}
	shares, err := shamir.Split(secret, m, n, rand.Reader)
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		fatal(err)
	}
	for i, sh := range shares {
		env := recoveryShare{
			Version:   recoveryShareVersion,
			Threshold: m,
			Shares:    n,
			Index:     i + 1,
			X:         hex.EncodeToString(sh[:1]),
			Share:     hex.EncodeToString(sh),
		}
		raw, err := json.MarshalIndent(env, "", "  ")
		memguard.Zero(sh)
		if err != nil {
			fatal(err)
		}
		path := filepath.Join(outDir, fmt.Sprintf("share-%02d-of-%02d.json", i+1, n))
		if !force {
			if _, err := os.Stat(path); err == nil {
				fatal(fmt.Errorf("quorum split-recovery: %s exists (use --force)", path))
			}
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			fatal(err)
		}
		fmt.Printf("Share %d/%d written to %s\n", i+1, n, path)
	}
	fmt.Printf("Threshold: any %d of %d shares reconstruct the secret. Keep them apart.\n", m, n)
}

func quorumRecover(args []string) {
	fs := flag.NewFlagSet("quorum recover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		sharePaths stringListFlags
		out        string
		printHex   bool
		force      bool
	)
	fs.Var(&sharePaths, "share", "share file (repeatable; at least M)")
	fs.StringVar(&out, "out", "", "write the recovered secret here (mode 0600)")
	fs.BoolVar(&printHex, "print-hex", false, "print the recovered secret as hex to stdout")
	fs.BoolVar(&force, "force", false, "overwrite --out if it exists")
	parseFlags(fs, args)

	if len(sharePaths) < 2 {
		fatal(fmt.Errorf("quorum recover: at least 2 --share files are required"))
	}
	if out == "" && !printHex {
		fatal(fmt.Errorf("quorum recover: --out or --print-hex is required"))
	}
	var (
		shares    [][]byte
		threshold int
		total     int
	)
	for _, path := range sharePaths {
		raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected share file.
		if err != nil {
			fatal(fmt.Errorf("quorum recover: %w", err))
		}
		var env recoveryShare
		if err := json.Unmarshal(raw, &env); err != nil {
			fatal(fmt.Errorf("quorum recover: %s: not a share file: %w", path, err))
		}
		if env.Version != recoveryShareVersion || env.Threshold < 2 || env.Shares < env.Threshold || env.Index < 1 || env.Index > env.Shares {
			fatal(fmt.Errorf("quorum recover: %s: unsupported or inconsistent share metadata", path))
		}
		if threshold == 0 {
			threshold, total = env.Threshold, env.Shares
		} else if env.Threshold != threshold || env.Shares != total {
			fatal(fmt.Errorf("quorum recover: %s belongs to a different split (%d-of-%d, expected %d-of-%d)", path, env.Threshold, env.Shares, threshold, total))
		}
		sh, err := hex.DecodeString(env.Share)
		if err != nil || len(sh) < 2 || hex.EncodeToString(sh[:1]) != env.X {
			fatal(fmt.Errorf("quorum recover: %s: malformed share", path))
		}
		shares = append(shares, sh)
	}
	if len(shares) < threshold {
		fatal(fmt.Errorf("quorum recover: %d shares supplied, the split needs %d", len(shares), threshold))
	}
	secret, err := shamir.Combine(shares)
	for _, sh := range shares {
		memguard.Zero(sh)
	}
	if err != nil {
		fatal(err)
	}
	if out != "" {
		if !force {
			if _, err := os.Stat(out); err == nil {
				fatal(fmt.Errorf("quorum recover: %s exists (use --force)", out))
			}
		}
		if err := os.WriteFile(out, secret, 0o600); err != nil {
			fatal(err)
		}
		fmt.Printf("Recovered secret written to %s (%d bytes)\n", out, len(secret))
	}
	if printHex {
		fmt.Println(hex.EncodeToString(secret))
	}
	memguard.Zero(secret)
}
