package workercmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/dist/coordinator"
	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
	"github.com/asadbekabdulboqiyev/sift/internal/health"
	prom "github.com/asadbekabdulboqiyev/sift/internal/metrics/exporter"
	"github.com/asadbekabdulboqiyev/sift/internal/opsserver"
	"github.com/asadbekabdulboqiyev/sift/internal/probe"
	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

var (
	listenAddr   *string
	advertise    *string
	masterAddr   *string
	workerID     *string
	maxUsers     *int
	maxRuns      *int
	token        *string
	tlsCert      *string
	tlsKey       *string
	tlsCA        *string
	tlsSkip      *bool
	tlsRequire   *bool
	httpAddr     *string
	attestKey    *string
	authzTicketW *string
	allowPrivW   *bool
	policyPathW  *string
)

// bindFlags registers the worker flags on fs. It runs once per invocation so the
// embedded `Sift worker` never touches the process-wide flag set, and repeated runs
// in one process (tests) always start from fresh values.
func bindFlags(fs *flag.FlagSet) {
	listenAddr = fs.String("listen", ":0", "Worker listen address")
	advertise = fs.String("advertise", "", "Address advertised to the master (defaults to listen address)")
	masterAddr = fs.String("master", "", "Master address to self-register with (optional)")
	workerID = fs.String("id", "", "Worker ID (auto-generated)")
	maxUsers = fs.Int("max-users", 100000, "Max virtual users this worker will accept")
	maxRuns = fs.Int("max-runs", 4, "Max concurrent runs this worker will accept")
	token = fs.String("token", tokenDefault(), "Shared control-plane token (must match master; default: SIFT_WORKER_TOKEN env)")
	tlsCert = fs.String("tls-cert", "", "TLS server certificate (serve over TLS; pair with -tls-key)")
	tlsKey = fs.String("tls-key", "", "TLS server private key (pair with -tls-cert)")
	tlsCA = fs.String("tls-ca", "", "CA bundle used to verify the master this worker registers with")
	tlsSkip = fs.Bool("tls-skip-verify", false, "Disable master verification when self-registering (self-signed demo fleets only)")
	tlsRequire = fs.Bool("tls-require", false, "require TLS for outgoing fleet dials (fails if no CA or skip-verify)")
	httpAddr = fs.String("http-addr", "0.0.0.0:9091", "HTTP health/metrics listen address (/healthz /readyz /metrics); empty disables")
	attestKey = fs.String("attest-key", "", "Ed25519 keypair PEM (from `Sift keygen`); signs telemetry so an attested master accepts it")
	authzTicketW = fs.String("authorized", "", "authorization ticket id granted by an approver (required for non-public targets)")
	allowPrivW = fs.Bool("allow-private", false, "allow RFC1918/private (and loopback) targets without an explicit authorization entry")
	policyPathW = fs.String("policy", "", "authorization policy file (default: Sift home policy)")
}

// workerFS holds the package-level defaults so helpers that read a flag
// value work before Run is ever called.
var workerFS = flag.NewFlagSet("Sift-worker", flag.ContinueOnError)

func init() { bindFlags(workerFS) }

// tokenDefault resolves the -token default from the environment. systemd loads
// /etc/Sift/worker.env into the service environment, so the secret never has to
// appear in the process argv. An explicit -token flag still overrides it.
func tokenDefault() string {
	return os.Getenv("SIFT_WORKER_TOKEN")
}

// Run executes the worker CLI with args being the command line after the
// command name. The standalone sift-worker binary and `Sift worker` share it.
func Run(args []string) {
	// Container HEALTHCHECK / Kubernetes exec probe entry point. Handled before
	// flag parsing so distroless images (no shell) can probe this binary.
	if len(args) > 0 && args[0] == "healthcheck" {
		os.Exit(probe.Run(args[1:], "http://127.0.0.1:9091/healthz"))
	}
	// `--version` is how the image build proves the binary it is about to ship
	// is not a dev build; without it Dockerfile.worker logs "Unknown flag".
	if len(args) > 0 && isVersionArg(args[0]) {
		fmt.Printf("Sift-worker v%s\n", version.Full())
		return
	}

	// Friendly flag errors + consistent help (exit 2 on usage errors).
	fs := flag.NewFlagSet("Sift-worker", flag.ContinueOnError)
	bindFlags(fs)
	fs.SetOutput(io.Discard)
	// cliux.PrintFlagList prints non-zero defaults in --help (and on flag
	// errors). The env-sourced token default is a secret: hide the value while
	// leaving the registered default intact so -token omitted still falls back
	// to SIFT_WORKER_TOKEN.
	if f := fs.Lookup("token"); f != nil {
		f.DefValue = ""
	}
	workerHelp := func() {
		cliux.BoxHelp(os.Stderr,
			"Sift worker — distributed load-test worker node",
			[]string{
				"Sift worker --listen :50052",
				"Sift worker --listen :50052 --master coordinator:50051",
			},
			[]string{
				"# Start a worker on the default ephemeral port",
				"Sift worker",
				"",
				"# Fixed port, self-register with a master",
				"Sift worker --listen :50052 --master coordinator:50051",
				"",
				"# Shared control-plane token (must match master)",
				"Sift worker --listen :50052 --token secret",
			},
			fs)
	}
	cliux.Parse(fs, args, workerHelp, cliux.Options{
		Command: "worker",
		FlagSet: fs,
		Examples: []string{
			"Sift worker --listen :50052",
		},
	})
	coordinator.Version = version.Version

	if *workerID == "" {
		hostname, _ := os.Hostname()
		*workerID = defaultWorkerID(hostname, os.Getpid())
	}

	lis, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	*listenAddr = lis.Addr().String()
	advertised := resolveAdvertise(*advertise, lis)
	log.Printf("Starting worker %s on %s (advertised as %s)", *workerID, *listenAddr, advertised)

	// Optional telemetry signing identity. Without it the worker streams
	// unsigned telemetry, which an attested master rejects; carrying the key
	// here is what lets the coordinator verify the signature half.
	var keypair *attest.Keypair
	if *attestKey != "" {
		keypair, err = attest.LoadKeypairPEM(*attestKey)
		if err != nil {
			log.Fatalf("Failed to load attestation key %s: %v", *attestKey, err)
		}
	}

	worker := coordinator.NewWorker(coordinator.WorkerConfig{
		ID:                *workerID,
		MaxUsers:          *maxUsers,
		MaxConcurrentRuns: *maxRuns,
		Token:             *token,
		Keypair:           keypair,
		PolicyPath:        *policyPathW,
		AllowPrivate:      *allowPrivW,
		Authorized:        *authzTicketW,
	})

	// Optional TLS: serve over TLS when a cert/key pair is supplied, and dial
	// the master over TLS when -tls-ca or -tls-skip-verify is supplied.
	tlsOpts := coordinator.TLSOptions{
		CertFile:           *tlsCert,
		KeyFile:            *tlsKey,
		CAFile:             *tlsCA,
		InsecureSkipVerify: *tlsSkip,
		RequireTLS:         *tlsRequire,
	}
	serverCreds, err := tlsOpts.ServerCreds()
	if err != nil {
		log.Fatal(err)
	}
	clientCreds, err := tlsOpts.ClientCreds()
	if err != nil {
		log.Fatal(err)
	}
	if tlsOpts.Enabled() && clientCreds == nil {
		log.Printf("WARNING: -tls-cert/-tls-key enable incoming TLS only; registration dials to the master stay plaintext unless -tls-ca or -tls-skip-verify is passed")
	}

	serverOpts := coordinator.ServerOptions(*token)
	if serverCreds != nil {
		serverOpts = append(serverOpts, grpc.Creds(serverCreds))
		log.Printf("Worker gRPC serving with TLS (cert=%s)", *tlsCert)
	}
	grpcServer := grpc.NewServer(serverOpts...)
	distproto.RegisterMasterWorkerServer(grpcServer, worker)
	var serving atomic.Bool
	go func() {
		log.Printf("Worker gRPC listening on %s", lis.Addr())
		serving.Store(true)
		if err := grpcServer.Serve(lis); err != nil {
			log.Printf("Worker gRPC server error: %v", err)
		}
	}()

	// Operations endpoints (/healthz /readyz /metrics) for orchestrators.
	opsSrv := startOpsServer(*httpAddr, &serving)
	if opsSrv != nil {
		log.Printf("Worker ops server listening on %s (/healthz /readyz /metrics)", opsSrv.Addr())
	}
	defer func() {
		if opsSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = opsSrv.Shutdown(ctx)
		}
	}()

	stop := make(chan struct{})
	if *masterAddr != "" {
		go registrationLoop(*masterAddr, *workerID, advertised, *token, clientCreds, worker.Capabilities(), keypair, stop)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	close(stop)

	log.Println("Shutting down worker...")
	grpcServer.GracefulStop()
}

// resolveAdvertise decides which address to tell the master about. When the
// worker binds to a wildcard address, the hostname is substituted so the master
// can reach it.
func resolveAdvertise(explicit string, lis net.Listener) string {
	if explicit != "" {
		return explicit
	}
	tcp, ok := lis.Addr().(*net.TCPAddr)
	if !ok {
		return lis.Addr().String()
	}
	host := tcp.IP.String()
	if tcp.IP.IsUnspecified() {
		hostname, err := os.Hostname()
		if err != nil {
			host = "127.0.0.1"
		} else {
			host = hostname
		}
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", tcp.Port))
}

// defaultWorkerID builds the ID used when -id is not given. Hostname and PID
// are enough to tell workers apart in a fleet's registration table, and stable
// across a restart of the same container only by accident — which is the point:
// a restarted worker should not inherit a stale registration.
func defaultWorkerID(hostname string, pid int) string {
	if hostname == "" {
		hostname = "worker"
	}
	return fmt.Sprintf("%s-%d", hostname, pid)
}

// startOpsServer brings up /healthz, /readyz and /metrics for the orchestrator.
//
// A failure to bind is a warning, not a fatal error: the worker's real job is
// the gRPC data plane, and refusing to start because the metrics port is taken
// would take a healthy worker out of the fleet. The returned server is nil in
// that case, and the caller simply skips the shutdown.
func startOpsServer(addr string, serving *atomic.Bool) *opsserver.Server {
	if addr == "" {
		return nil
	}

	checker := health.NewChecker()
	checker.Register("grpc-serving", func(context.Context) error {
		if serving == nil || !serving.Load() {
			return errors.New("gRPC server not serving yet")
		}
		return nil
	})

	ops := prom.NewMetrics()
	srv := opsserver.New(opsserver.Options{
		Addr:      addr,
		Readiness: checker,
		Metrics:   ops.Handler(),
	})
	if err := srv.Start(); err != nil {
		log.Printf("WARNING: ops server on %s disabled: %v", addr, err)
		return nil
	}
	return srv
}

// Registration retry policy. The worker re-registers every regSteadyInterval
// so a restarted master re-discovers it quickly, but after a failure it backs
// off through a fixed sequence (1s, 2s, 5s, 10s, 20s, then 30s forever) so a
// down master is not hammered from a large fleet.
const (
	regSteadyInterval = 10 * time.Second
	regBackoffMax     = 30 * time.Second
	// regChallengeWait is the pause between receiving an attested master's
	// one-time challenge and sending the signed proof. It is short so the
	// handshake completes quickly, but non-zero so a hostile/buggy master that
	// issues challenges forever cannot spin the loop at full speed.
	regChallengeWait = 250 * time.Millisecond
)

var regBackoffSeq = [...]time.Duration{1 * time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second}

// nextRegBackoff returns the wait for the given attempt index and the index
// for the following attempt (clamped at the maximum backoff).
func nextRegBackoff(i int) (time.Duration, int) {
	if i >= len(regBackoffSeq)-1 {
		return regBackoffSeq[len(regBackoffSeq)-1], len(regBackoffSeq) - 1
	}
	return regBackoffSeq[i], i + 1
}

// registrationLoop keeps this worker visible to the master via the Register
// RPC. The dial is deliberately re-created when the backoff saturates so a
// master that moved addresses (or a stale connection) is retried from a clean
// state, not just retried over a dead pipe.
func registrationLoop(masterAddr, id, advertised, token string, clientCreds credentials.TransportCredentials, caps *distproto.CapabilitiesResponse, keypair *attest.Keypair, stop <-chan struct{}) {
	creds := insecure.NewCredentials()
	if clientCreds != nil {
		creds = clientCreds
	}
	dial := func() *grpc.ClientConn {
		conn, err := grpc.NewClient(masterAddr, append([]grpc.DialOption{
			grpc.WithTransportCredentials(creds),
		}, coordinator.ClientOptions(token)...)...)
		if err != nil {
			return nil
		}
		return conn
	}
	conn := dial()
	if conn == nil {
		log.Printf("Failed to create client for master %s", masterAddr)
		return
	}
	defer func(c *grpc.ClientConn) { _ = c.Close() }(conn)

	client := distproto.NewMasterWorkerClient(conn)
	lastErr := ""
	var wait time.Duration
	backoffIdx := 0
	// pendingChallenge is the one-time nonce an attested master issued on the
	// previous call. It is signed and returned on the next call to prove this
	// worker holds the private key pinned by the coordinator.
	var pendingChallenge []byte
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req := &distproto.RegisterRequest{
			WorkerId:     id,
			Address:      advertised,
			Capabilities: caps,
		}
		if len(pendingChallenge) > 0 {
			sig, err := coordinator.SignRegistration(keypair, id, advertised, pendingChallenge)
			if err != nil {
				log.Printf("Could not sign registration challenge for master %s: %v", masterAddr, err)
				pendingChallenge = nil
				wait, backoffIdx = nextRegBackoff(backoffIdx)
				cancel()
				select {
				case <-stop:
					return
				case <-time.After(wait):
				}
				continue
			}
			req.Signature = sig
		}
		resp, err := client.Register(ctx, req)
		cancel()
		switch {
		case err != nil:
			if err.Error() != lastErr {
				log.Printf("Registration with master %s failed: %v", masterAddr, err)
				lastErr = err.Error()
			}
			wait, backoffIdx = nextRegBackoff(backoffIdx)
			if wait >= regBackoffMax {
				// Clean-slate re-dial: close the stale connection and open a
				// fresh one so a restarted/moved master is picked up.
				_ = conn.Close()
				conn = dial()
				if conn == nil {
					log.Printf("Failed to re-dial master %s; will retry", masterAddr)
					wait = regBackoffMax
				} else {
					client = distproto.NewMasterWorkerClient(conn)
					pendingChallenge = nil // a new master has no memory of our nonce
				}
			}
		case len(resp.GetChallenge()) > 0:
			// The master requires proof of key possession. Keep the nonce and
			// answer it promptly on the next iteration. Without a keypair we
			// can never satisfy it, so fall back to the normal rejection path.
			if keypair == nil {
				log.Printf("Master %s requires worker attestation but no -attest-key was configured", masterAddr)
				pendingChallenge = nil
				wait, backoffIdx = nextRegBackoff(backoffIdx)
				break
			}
			pendingChallenge = append([]byte(nil), resp.GetChallenge()...)
			wait = regChallengeWait
			backoffIdx = 0
		case resp.GetAccepted():
			pendingChallenge = nil
			if lastErr != "" {
				log.Printf("Re-registered with master %s", masterAddr)
				lastErr = ""
			}
			wait = regSteadyInterval
			backoffIdx = 0
		default:
			pendingChallenge = nil
			log.Printf("Master %s rejected registration: %s", masterAddr, resp.GetMessage())
			wait, backoffIdx = nextRegBackoff(backoffIdx)
		}

		select {
		case <-stop:
			return
		case <-time.After(wait):
		}
	}
}

// isVersionArg reports whether the first CLI argument asks for the version.
// Dockerfile.worker runs `--version` to prove the shipped binary is not a dev
// build, and the flag package would otherwise reject it as unknown.
func isVersionArg(arg string) bool {
	switch arg {
	case "version", "--version", "-version", "-v":
		return true
	}
	return false
}
