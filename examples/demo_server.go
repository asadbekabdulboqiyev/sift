package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

var (
	requestCount atomic.Int64
	slowEndpoint = os.Getenv("DEMO_SLOW") != ""
	// slow makes every successful response take this long. It exists so
	// that a demo can saturate a *client* (few workers, slow service) and show
	// the coordinated-omission correction doing its actual job: the raw p99
	// measures service time, while the corrected p99 measures how long a user
	// who arrived on schedule had to wait behind the client's own backlog.
	slow = envMillis("DEMO_SLOW_MS")
)

// witnessState is the target half of the vpmp/v2 witness protocol: one random
// code per epoch (a second), the arrivals it saw in each, and an Ed25519
// signature over the whole list. Every response echoes the current code, so a
// verifier can bound a generator's samples by what this target observed.
type witnessState struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey

	mu     sync.Mutex
	epoch  int64
	nonces map[int64]string
	counts map[int64]uint64
}

func newWitnessState() *witnessState {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return &witnessState{pub: pub, priv: priv, epoch: -1, nonces: map[int64]string{}, counts: map[int64]uint64{}}
}

// observe counts one arrival and returns the code of its epoch.
func (w *witnessState) observe() string {
	now := time.Now().Unix()
	w.mu.Lock()
	if now != w.epoch {
		w.epoch = now
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			w.mu.Unlock()
			log.Fatal(err)
		}
		w.nonces[now] = hex.EncodeToString(b[:])
	}
	w.counts[now]++
	nonce := w.nonces[now]
	w.mu.Unlock()
	return nonce
}

// document snapshots and signs the epoch list.
func (w *witnessState) document() attest.Witness {
	w.mu.Lock()
	epochs := make([]attest.WitnessEpoch, 0, len(w.counts))
	for e, n := range w.counts {
		epochs = append(epochs, attest.WitnessEpoch{Epoch: e, Nonce: w.nonces[e], Count: n})
	}
	w.mu.Unlock()
	sort.Slice(epochs, func(i, j int) bool { return epochs[i].Epoch < epochs[j].Epoch })
	doc := attest.Witness{Key: hex.EncodeToString(w.pub), Epochs: epochs}
	doc.Sig = hex.EncodeToString(ed25519.Sign(w.priv, doc.SignedBytes()))
	return doc
}

// envMillis parses a non-negative millisecond count from the environment,
// returning 0 for anything unset or unparseable so the default stays fast.
func envMillis(name string) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0
	}
	ms, err := time.ParseDuration(raw + "ms")
	if err != nil || ms < 0 {
		log.Printf("ignoring %s=%q: not a millisecond count", name, strings.ReplaceAll(raw, "\n", ""))
		return 0
	}
	return ms
}

func main() {
	addr := "127.0.0.1:8080"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}

	witness := newWitnessState()
	log.Printf("target witness key: %s", hex.EncodeToString(witness.pub))

	port := http.NewServeMux()
	port.HandleFunc("/__sift/epochs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(witness.document()); err != nil {
			log.Printf("epochs: %v", err)
		}
	})
	port.HandleFunc("/health", handleHealth)
	port.HandleFunc("/api/login", handleLogin)
	port.HandleFunc("/api/profile", handleProfile)
	port.HandleFunc("/api/cart", handleCart)
	port.HandleFunc("/api/checkout", handleCheckout)
	port.HandleFunc("/fail", handleFail)

	safeAddr := strings.NewReplacer("\n", "\\n", "\r", "\\r").Replace(addr)
	log.Printf("demo target listening on %q (slow=%v)", safeAddr, slowEndpoint) // #nosec G706 -- demo logs sanitized operator-provided address
	// Every request echoes the epoch code and counts as an arrival.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The headers that are honest for a plain-HTTP demo: no HSTS and no
		// HTTPS redirect (there is no TLS here), and no rate limiting (this
		// target exists to be loaded).
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if r.Method == http.MethodTrace {
			w.Header().Set("Allow", "GET, HEAD, POST, OPTIONS")
			http.Error(w, "TRACE is not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/__sift/") {
			w.Header().Set("X-Sift-Nonce", witness.observe())
		}
		port.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	if slow > 0 {
		time.Sleep(slow)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "ok")
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Tenant   string `json:"tenant"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == "" || req.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if req.Password != "pass"+strings.TrimPrefix(req.Username, "user") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": map[string]interface{}{
			"token": fmt.Sprintf("tok-%s", req.Username),
		},
	})
}

func handleProfile(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	if !validToken(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": map[string]interface{}{"name": "test", "plan": "pro"},
	})
}

func handleCart(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	if !validToken(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": map[string]interface{}{"cart_id": fmt.Sprintf("cart-%d", time.Now().UnixNano())},
	})
}

func handleCheckout(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	if !validToken(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleFail(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	if slowEndpoint {
		time.Sleep(3 * time.Second)
	}
	w.WriteHeader(http.StatusInternalServerError)
}

func validToken(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok-user")
}

func writeJSON(w http.ResponseWriter, code int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
