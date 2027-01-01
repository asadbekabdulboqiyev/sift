package race

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Config describes a race probe.
type Config struct {
	URL      string
	Method   string
	Headers  []string // "Name: Value"
	Body     []byte
	Streams  int
	Timeout  time.Duration
	Insecure bool
}

// Response captures one stream result.
type Response struct {
	StreamID         uint32    `json:"stream_id"`
	StatusCode       int       `json:"status_code"`
	DurationMS       float64   `json:"duration_ms"`
	Body             string    `json:"body,omitempty"`
	BodySHA256       string    `json:"body_sha256,omitempty"`
	Error            string    `json:"error,omitempty"`
	ReceivedAt       time.Time `json:"received_at"`
	ReceivedUnixNano int64     `json:"received_unix_nano"`
}

// Result is the full race report.
type Result struct {
	Target            string         `json:"target"`
	Method            string         `json:"method"`
	Streams           int            `json:"streams"`
	Protocol          string         `json:"protocol"` // h2 or http/1.1
	StartedAt         time.Time      `json:"started_at"`
	FinishedAt        time.Time      `json:"finished_at"`
	DurationMS        float64        `json:"duration_ms"`
	MicrosecondSpread int64          `json:"microsecond_spread"`
	FirstResponseNS   int64          `json:"first_response_unix_nano,omitempty"`
	LastResponseNS    int64          `json:"last_response_unix_nano,omitempty"`
	Confidence        string         `json:"confidence"`
	Verdict           string         `json:"verdict"`
	SuccessCount      int            `json:"success_count"`
	FailureCount      int            `json:"failure_count"`
	StatusCounts      map[string]int `json:"status_counts"`
	Responses         []Response     `json:"responses"`
	Notes             []string       `json:"notes,omitempty"`
	CoalescedBytes    int            `json:"coalesced_bytes,omitempty"`
	SingleWriteFrames int            `json:"single_write_frames,omitempty"`
	WarmupRTTMS       float64        `json:"warmup_rtt_ms,omitempty"`
}

// Normalize applies defaults and caps.
func (c *Config) Normalize() error {
	c.URL = strings.TrimSpace(c.URL)
	if c.URL == "" {
		return errors.New("race: --url is required")
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("race: invalid --url %q", c.URL)
	}
	c.Method = strings.ToUpper(strings.TrimSpace(c.Method))
	if c.Method == "" {
		c.Method = http.MethodPost
	}
	if c.Streams <= 0 {
		c.Streams = 20
	}
	if c.Streams > 50 {
		c.Streams = 50
	}
	if c.Timeout <= 0 {
		c.Timeout = 15 * time.Second
	}
	return nil
}

// Run executes the race probe.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{Timeout: cfg.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("race: dial %s: %w", addr, err)
	}
	setTCPNoDelay(conn)

	var transport net.Conn = conn
	if u.Scheme == "https" {
		tlsCfg := &tls.Config{
			ServerName:         host,
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: cfg.Insecure, // #nosec G402 -- opt-in for lab targets
			MinVersion:         tls.VersionTLS12,
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("race: tls handshake: %w", err)
		}
		transport = tlsConn
		proto := tlsConn.ConnectionState().NegotiatedProtocol
		if proto == "h2" {
			res, err := runH2(ctx, transport, u, cfg)
			_ = transport.Close()
			return res, err
		}
		// TLS negotiated http/1.1 -> h1 barrier fallback.
		_ = transport.Close()
		return runH1Barrier(ctx, u, cfg)
	}

	// Plain HTTP: try h2c (prior knowledge) for max power; fallback to h1 barrier.
	res, err := runH2(ctx, transport, u, cfg)
	_ = transport.Close()
	if err == nil {
		res.Notes = append([]string{"h2c prior-knowledge HTTP/2 used over cleartext"}, res.Notes...)
		return res, nil
	}
	return runH1Barrier(ctx, u, cfg)
}

func setTCPNoDelay(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
}

func headerMap(headers []string) []string {
	out := make([]string, 0, len(headers))
	for _, h := range headers {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		out = append(out, h)
	}
	return out
}

func runH2(ctx context.Context, conn net.Conn, u *url.URL, cfg Config) (*Result, error) {
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	fr := http2.NewFramer(conn, conn)
	// Client preface.
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		return nil, fmt.Errorf("race: h2 preface: %w", err)
	}
	if err := fr.WriteSettings(); err != nil {
		return nil, fmt.Errorf("race: h2 settings: %w", err)
	}

	// Read server preface frames (SETTINGS, maybe WINDOW_UPDATE) until we've acked.
	if err := readServerPreface(fr, conn); err != nil {
		return nil, fmt.Errorf("race: h2 server preface: %w", err)
	}
	if err := fr.WriteSettingsAck(); err != nil {
		return nil, fmt.Errorf("race: h2 settings ack: %w", err)
	}

	res := &Result{
		Target:    cfg.URL,
		Method:    cfg.Method,
		Streams:   cfg.Streams,
		Protocol:  "h2",
		StartedAt: time.Now().UTC(),
		StatusCounts: map[string]int{},
	}
	res.Notes = append(res.Notes, "HTTP/2 last-byte sync: final END_STREAM DATA frames flushed in one write")

	// Warm-up: pre-fire PING to initialize TLS cipher state/cwnd path (best-effort, non-blocking).
	warmStart := time.Now()
	var pingData [8]byte
	copy(pingData[:], []byte("siftrace"))
	if err := fr.WritePing(false, pingData); err == nil {
		res.WarmupRTTMS = float64(time.Since(warmStart).Microseconds()) / 1000.0
		res.Notes = append(res.Notes, "warmup PING pre-fired (cipher/cwnd warmup)")
	}

	// Prepare HPACK header blocks per stream (independent encoder to avoid table side effects).
	type streamPlan struct {
		id uint32
	}
	plans := make([]streamPlan, 0, cfg.Streams)
	for i := 0; i < cfg.Streams; i++ {
		plans = append(plans, streamPlan{id: uint32(1 + 2*i)})
	}

	// Prime: HEADERS + body(without END_STREAM) for all streams.
	for _, p := range plans {
		hblock, err := encodeHeaders(u, cfg.Method, cfg.Headers, len(cfg.Body))
		if err != nil {
			return nil, fmt.Errorf("race: encode headers: %w", err)
		}
		// Headers: no END_STREAM (we will send final DATA frame later).
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: p.id, BlockFragment: hblock, EndStream: false, EndHeaders: true}); err != nil {
			return nil, fmt.Errorf("race: write headers: %w", err)
		}
		if len(cfg.Body) > 0 {
			if err := fr.WriteData(p.id, false, cfg.Body); err != nil {
				return nil, fmt.Errorf("race: write body: %w", err)
			}
		}
	}

	// Build final END_STREAM DATA frames into a single buffer and flush once.
	var finalBuf bytes.Buffer
	finalFr := http2.NewFramer(&finalBuf, bytes.NewReader(nil))
	for _, p := range plans {
		if err := finalFr.WriteData(p.id, true, nil); err != nil {
			return nil, fmt.Errorf("race: build final frame: %w", err)
		}
	}
	res.CoalescedBytes = finalBuf.Len()
	res.SingleWriteFrames = len(plans)
	res.Notes = append(res.Notes, fmt.Sprintf("primed %d streams; flushing %d bytes of final END_STREAM frames in one write (single TLS record target)", len(plans), finalBuf.Len()))

	syncTime := time.Now()
	setTCPQuickAck(conn)
	if _, err := conn.Write(finalBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("race: flush final frames: %w", err)
	}
	_ = syncTime

	// Read responses.
	idsList := make([]uint32, 0, len(plans))
	for _, p := range plans { idsList = append(idsList, p.id) }
	responses := collectH2Responses(conn, fr, idsList, cfg.Timeout)
	res.Responses = responses
	res.FinishedAt = time.Now().UTC()
	res.DurationMS = float64(res.FinishedAt.Sub(res.StartedAt).Microseconds()) / 1000.0
	analyzeResult(res)
	return res, nil
}


func readServerPreface(fr *http2.Framer, conn net.Conn) error {
	// Expect server SETTINGS; may also receive WINDOW_UPDATE.
	sawSettings := false
	deadline := time.Now().Add(5 * time.Second)
	for !sawSettings {
		_ = conn.SetReadDeadline(deadline)
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			sawSettings = true
		case *http2.WindowUpdateFrame:
			// ignore
		case *http2.GoAwayFrame:
			return fmt.Errorf("server sent GOAWAY: %v", f.ErrCode)
		default:
			// ignore other preface frames
		}
	}
	return nil
}

func encodeHeaders(u *url.URL, method string, headers []string, contentLength int) ([]byte, error) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	write := func(name, value string) error {
		return enc.WriteField(hpack.HeaderField{Name: strings.ToLower(name), Value: value})
	}
	if err := write(":method", method); err != nil { return nil, err }
	scheme := u.Scheme
	if scheme == "" { scheme = "https" }
	if err := write(":scheme", scheme); err != nil { return nil, err }
	if err := write(":authority", u.Host); err != nil { return nil, err }
	if err := write(":path", path); err != nil { return nil, err }
	hasContentType := false
	for _, h := range headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 { continue }
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		if k == "" { continue }
		if strings.EqualFold(k, "Content-Type") { hasContentType = true }
		if strings.HasPrefix(k, ":") { continue }
		if err := write(k, v); err != nil { return nil, err }
	}
	if contentLength > 0 && !hasContentType {
		if err := write("content-type", "application/json"); err != nil { return nil, err }
	}
	if contentLength > 0 {
		if err := write("content-length", strconv.Itoa(contentLength)); err != nil { return nil, err }
	}
	_ = write("user-agent", "sift-race/1.0")
	return buf.Bytes(), nil
}

func collectH2Responses(conn net.Conn, fr *http2.Framer, idsList []uint32, timeout time.Duration) []Response {
	ids := make(map[uint32]bool, len(idsList))
	for _, id := range idsList {
		ids[id] = true
	}
	type st struct {
		status  int
		body    bytes.Buffer
		ended   bool
		err     string
		gotAt   time.Time
		started time.Time
	}
	states := map[uint32]*st{}
	for id := range ids {
		states[id] = &st{started: time.Now()}
	}
	deadline := time.Now().Add(timeout)
	dec := hpack.NewDecoder(4096, nil)
	// Read frames until all ended or timeout.
	for {
		allDone := true
		for _, s := range states {
			if !s.ended {
				allDone = false
				break
			}
		}
		if allDone {
			break
		}
		_ = conn.SetReadDeadline(deadline)
		f, err := fr.ReadFrame()
		if err != nil {
			// timeout or connection close: mark remaining as errors
			for _, s := range states {
				if !s.ended {
					s.ended = true
					if s.err == "" {
						s.err = err.Error()
					}
					if s.gotAt.IsZero() {
						s.gotAt = time.Now()
					}
				}
			}
			break
		}
		switch f := f.(type) {
		case *http2.HeadersFrame:
			s, ok := states[f.StreamID]
			if !ok {
				continue
			}
			fields, err := dec.DecodeFull(f.HeaderBlockFragment())
			if err == nil {
				for _, hf := range fields {
					if hf.Name == ":status" {
						if code, e := strconv.Atoi(hf.Value); e == nil {
							s.status = code
						}
					}
				}
			}
			if f.StreamEnded() {
				s.ended = true
				s.gotAt = time.Now()
			}
		case *http2.DataFrame:
			s, ok := states[f.StreamID]
			if !ok {
				continue
			}
			_, _ = s.body.Write(f.Data())
			if f.StreamEnded() {
				s.ended = true
				s.gotAt = time.Now()
			}
		case *http2.RSTStreamFrame:
			s, ok := states[f.StreamID]
			if !ok {
				continue
			}
			s.ended = true
			s.err = "rst_stream: " + f.ErrCode.String()
			s.gotAt = time.Now()
		case *http2.GoAwayFrame:
			for _, s := range states {
				if !s.ended {
					s.ended = true
					s.err = "goaway: " + f.ErrCode.String()
					s.gotAt = time.Now()
				}
			}
		case *http2.SettingsFrame:
			// ACK if needed
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		default:
			// ignore
		}
	}

	out := make([]Response, 0, len(states))
	for id, s := range states {
		body := s.body.Bytes()
		if len(body) > 4096 {
			body = body[:4096]
		}
		sum := sha256.Sum256(s.body.Bytes())
		r := Response{
			StreamID:         id,
			StatusCode:       s.status,
			DurationMS:       float64(s.gotAt.Sub(s.started).Microseconds()) / 1000.0,
			Body:             string(body),
			BodySHA256:       hex.EncodeToString(sum[:]),
			Error:            s.err,
			ReceivedAt:       s.gotAt.UTC(),
			ReceivedUnixNano: s.gotAt.UnixNano(),
		}
		if s.gotAt.IsZero() {
			r.DurationMS = 0
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StreamID < out[j].StreamID })
	return out
}

func decodeHpack(block []byte) ([]hpack.HeaderField, error) {
	dec := hpack.NewDecoder(4096, nil)
	return dec.DecodeFull(block)
}

func runH1Barrier(ctx context.Context, u *url.URL, cfg Config) (*Result, error) {
	res := &Result{
		Target:       cfg.URL,
		Method:       cfg.Method,
		Streams:      cfg.Streams,
		Protocol:     "http/1.1",
		StartedAt:    time.Now().UTC(),
		StatusCounts: map[string]int{},
		Notes:        []string{"HTTP/1.1 barrier-synchronized fallback (target did not negotiate h2)"},
	}

	type slot struct {
		resp Response
	}
	slots := make([]slot, cfg.Streams)
	var readyWG sync.WaitGroup
	var release sync.WaitGroup
	readyWG.Add(cfg.Streams)
	release.Add(1)

	client := &http.Client{Timeout: cfg.Timeout, Transport: &http.Transport{
		DisableKeepAlives:   true,
		MaxConnsPerHost:     cfg.Streams,
		ForceAttemptHTTP2:   false,
		TLSHandshakeTimeout: cfg.Timeout,
		DialContext: (&net.Dialer{Timeout: cfg.Timeout}).DialContext,
	}}

	for i := 0; i < cfg.Streams; i++ {
		i := i
		go func() {
			id := uint32(i + 1)
			reqBody := bytes.NewReader(cfg.Body)
			req, err := http.NewRequestWithContext(ctx, cfg.Method, cfg.URL, reqBody)
			if err != nil {
				slots[i].resp = Response{StreamID: id, Error: err.Error(), ReceivedAt: time.Now().UTC(), ReceivedUnixNano: time.Now().UnixNano()}
				readyWG.Done()
				return
			}
			for _, h := range cfg.Headers {
				parts := strings.SplitN(h, ":", 2)
				if len(parts) != 2 { continue }
				req.Header.Add(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
			if len(cfg.Body) > 0 && req.Header.Get("Content-Type") == "" {
				req.Header.Set("Content-Type", "application/json")
			}
			// Ready, then wait for barrier release.
			readyWG.Done()
			release.Wait()
			start := time.Now()
			resp, err := client.Do(req)
			got := time.Now()
			r := Response{StreamID: id, ReceivedAt: got.UTC(), ReceivedUnixNano: got.UnixNano(), DurationMS: float64(got.Sub(start).Microseconds()) / 1000.0}
			if err != nil {
				r.Error = err.Error()
				slots[i].resp = r
				return
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			sum := sha256.Sum256(b)
			r.StatusCode = resp.StatusCode
			r.Body = string(b)
			r.BodySHA256 = hex.EncodeToString(sum[:])
			slots[i].resp = r
		}()
	}

	readyWG.Wait()
	// spin barrier: release all at once
	release.Done()

	// wait by polling timeout (simple)
	deadline := time.Now().Add(cfg.Timeout)
	for time.Now().Before(deadline) {
		all := true
		for i := range slots {
			if slots[i].resp.ReceivedAt.IsZero() && slots[i].resp.Error == "" && slots[i].resp.StatusCode == 0 {
				all = false
				break
			}
		}
		if all { break }
		time.Sleep(10 * time.Millisecond)
	}

	res.Responses = make([]Response, 0, len(slots))
	for i := range slots {
		r := slots[i].resp
		if r.ReceivedAt.IsZero() {
			r.ReceivedAt = time.Now().UTC()
			r.ReceivedUnixNano = r.ReceivedAt.UnixNano()
			if r.Error == "" { r.Error = "timeout" }
		}
		res.Responses = append(res.Responses, r)
	}
	res.FinishedAt = time.Now().UTC()
	res.DurationMS = float64(res.FinishedAt.Sub(res.StartedAt).Microseconds()) / 1000.0
	analyzeResult(res)
	return res, nil
}

func analyzeResult(res *Result) {
	res.StatusCounts = map[string]int{}
	var success, failure int
	var times []int64
	var bodies []string
	conflict := 0
	serverErr := 0
	for _, r := range res.Responses {
		code := "ERR"
		if r.StatusCode > 0 {
			code = strconv.Itoa(r.StatusCode)
		}
		res.StatusCounts[code]++
		if r.StatusCode >= 200 && r.StatusCode < 300 {
			success++
		} else {
			failure++
		}
		if r.StatusCode == http.StatusConflict {
			conflict++
		}
		if r.StatusCode >= 500 {
			serverErr++
		}
		if r.ReceivedUnixNano > 0 {
			times = append(times, r.ReceivedUnixNano)
		}
		if r.Error == "" && r.StatusCode > 0 {
			bodies = append(bodies, r.BodySHA256)
		}
	}
	res.SuccessCount = success
	res.FailureCount = failure
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	if len(times) >= 2 {
		res.FirstResponseNS = times[0]
		res.LastResponseNS = times[len(times)-1]
		res.MicrosecondSpread = (res.LastResponseNS - res.FirstResponseNS) / 1000
	}

	uniqueBodies := map[string]bool{}
	for _, b := range bodies { uniqueBodies[b] = true }

	switch {
	case success > 1:
		res.Confidence = "CONFIRMED_RACE"
		res.Verdict = fmt.Sprintf("RACE CONDITION: %d/%d requests succeeded (expected at most 1 for a single-use/state transition)", success, len(res.Responses))
	case serverErr > 0 && conflict == 0:
		res.Confidence = "LIKELY_CONTENTION"
		res.Verdict = fmt.Sprintf("Likely contention: %d server error(s) observed under concurrent load (%d success, %d failure)", serverErr, success, failure)
	case conflict > 0 && success <= 1:
		res.Confidence = "SAFE_SERIALIZED"
		res.Verdict = fmt.Sprintf("Serialized/conflict-handled: %d success, %d conflict responses, no double-success", success, conflict)
	case len(uniqueBodies) > 1 && success > 0:
		res.Confidence = "LIKELY_CONTENTION"
		res.Verdict = fmt.Sprintf("State divergence observed: %d distinct response bodies across successful/concurrent responses", len(uniqueBodies))
	default:
		res.Confidence = "SAFE_SERIALIZED"
		res.Verdict = fmt.Sprintf("No race signal: %d success, %d failure across %d concurrent requests", success, failure, len(res.Responses))
	}
}
