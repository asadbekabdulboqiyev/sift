// Package fastclient is a minimal HTTP/1.1 client transport for plaintext
// http:// targets.
//
// # Why
//
// net/http allocates a rewritten Request, a context, a timer and a response
// header map for every exchange. At 100k+ RPS that bookkeeping is most of a
// load generator's own CPU. This package keeps only what a load engine needs:
// one pooled TCP connection per virtual user, a request serialized into a
// reused buffer, and a response parsed into a reused arena - zero
// allocations on the steady-state path.
//
// # What it deliberately does not do
//
// It speaks HTTP/1.1 over plaintext TCP only. TLS, HTTP/2, HTTP/3, proxies,
// redirects and connection upgrades stay on net/http; callers fall back to it
// for those. The parser is bounded in every dimension (status line, header
// count, header bytes, body bytes) and the caller supplies the method, the
// URL and the header values, so there is no request-smuggling surface: a
// caller-supplied Content-Length or Transfer-Encoding is rejected, and CR/LF
// in a header name or value is an error.
package fastclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Defaults applied by Transport when a field is zero.
const (
	DefaultMaxIdlePerHost  = 256
	DefaultMaxConnsPerHost = 4096
	DefaultIdleTimeout     = 90 * time.Second
	DefaultTimeout         = 30 * time.Second

	// maxLineBytes caps one status/header/chunk-size line.
	maxLineBytes = 8 << 10
	// maxHeaderCount caps the number of response headers kept.
	maxHeaderCount = 128
	// maxHeaderBytes caps the header arena of one response.
	maxHeaderBytes = 64 << 10
	// drainLimit is how much of an oversized body is drained to keep the
	// connection reusable; past it the connection is closed instead.
	drainLimit = 64 << 10
)

// ErrBodyTooLarge is reported through the truncated flag, never as an error:
// see Exchange.

// Field is one header pair. Name and Value alias the Response's arena and
// stay valid until the next Exchange on the same Response.
type Field struct {
	Name  []byte
	Value []byte
}

// Response is a reusable response head. Keep one per worker and pass it to
// every Exchange; it is reset at the start of each.
type Response struct {
	StatusCode    int
	HTTP10        bool
	Header        []Field
	ContentLength int64 // -1 when the response declares no length
	Close         bool  // the connection cannot be reused

	arena []byte
}

// Reset drops the previous response but keeps the arena.
func (r *Response) Reset() {
	r.StatusCode = 0
	r.HTTP10 = false
	r.Header = r.Header[:0]
	r.ContentLength = -1
	r.Close = false
	r.arena = r.arena[:0]
}

// Get returns the first value for key (case-insensitive), or "". It allocates
// only when a value is actually read.
func (r *Response) Get(key string) string {
	if b := r.bytesOf(key); b != nil {
		return string(b)
	}
	return ""
}

// Values returns every value for key (case-insensitive).
func (r *Response) Values(key string) []string {
	var out []string
	for _, f := range r.Header {
		if equalFoldBytes(f.Name, key) {
			out = append(out, string(f.Value))
		}
	}
	return out
}

func (r *Response) bytesOf(key string) []byte {
	for _, f := range r.Header {
		if equalFoldBytes(f.Name, key) {
			return f.Value
		}
	}
	return nil
}

func equalFoldBytes(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c, d := b[i], s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if 'A' <= d && d <= 'Z' {
			d += 'a' - 'A'
		}
		if c != d {
			return false
		}
	}
	return true
}

// containsFold reports whether b contains the ASCII-lowercase needle.
func containsFold(b []byte, needle string) bool {
	if len(needle) == 0 || len(b) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(b); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			c := b[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// RequestField is one request header.
type RequestField struct {
	Name  string
	Value string
}

// Request is one exchange. Reuse the same value to reuse its serialization
// buffer.
type Request struct {
	Method  string
	URL     *url.URL
	Header  []RequestField
	Body    []byte
	Timeout time.Duration
	// MaxBody caps how much of the response body is read (default 1 MiB).
	// dst may be smaller: it is grown (reallocated) as the body arrives, so a
	// caller can start from a pooled tier and only pay for a larger body
	// when the response really is larger.
	MaxBody int

	scratch []byte
}

// Transport pools keep-alive connections per host.
type Transport struct {
	// DialContext dials the target and must apply the caller's authorization
	// control (the engine passes its guarded dialer). Required.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// MaxIdlePerHost bounds idle connections kept per host.
	MaxIdlePerHost int
	// MaxConnsPerHost bounds live connections per host.
	MaxConnsPerHost int
	// IdleTimeout closes a connection idle for longer than this.
	IdleTimeout time.Duration
	// TLSConfig enables https:// requests. The caller supplies it with ALPN
	// pinned to HTTP/1.1 (the engine passes its own transport config, so
	// mTLS material and verification settings are honoured). Plain http
	// never uses it.
	TLSConfig *tls.Config

	mu    sync.Mutex
	hosts map[string]*hostPool
}

type hostPool struct {
	idle chan *persistConn
	sem  chan struct{}
}

type persistConn struct {
	conn     net.Conn
	br       *bufio.Reader
	host     string
	lastUsed time.Time
	tls      bool
}

func (t *Transport) host(host string) *hostPool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hosts == nil {
		t.hosts = make(map[string]*hostPool)
	}
	hp := t.hosts[host]
	if hp == nil {
		maxIdle := t.MaxIdlePerHost
		if maxIdle <= 0 {
			maxIdle = DefaultMaxIdlePerHost
		}
		maxConns := t.MaxConnsPerHost
		if maxConns <= 0 {
			maxConns = DefaultMaxConnsPerHost
		}
		hp = &hostPool{idle: make(chan *persistConn, maxIdle), sem: make(chan struct{}, maxConns)}
		t.hosts[host] = hp
	}
	return hp
}

func (t *Transport) idleTimeout() time.Duration {
	if t.IdleTimeout > 0 {
		return t.IdleTimeout
	}
	return DefaultIdleTimeout
}

// getConn returns a connection: an idle pooled one (reused = true), or a
// fresh dial while the per-host budget allows, or the next idle one when it
// does not.
func (t *Transport) getConn(ctx context.Context, host string, useTLS bool) (pc *persistConn, hp *hostPool, reused bool, err error) {
	hp = t.host(host)
	for {
		select {
		case pc = <-hp.idle:
			if pc.tls == useTLS && time.Since(pc.lastUsed) <= t.idleTimeout() {
				return pc, hp, true, nil
			}
			t.discard(hp, pc)
			continue
		default:
		}
		select {
		case hp.sem <- struct{}{}:
			dialAddr := host
			if _, _, err := net.SplitHostPort(host); err != nil {
				if useTLS {
					dialAddr = net.JoinHostPort(host, "443")
				} else {
					dialAddr = net.JoinHostPort(host, "80")
				}
			}
			conn, derr := t.DialContext(ctx, "tcp", dialAddr)
			if derr != nil {
				<-hp.sem
				return nil, hp, false, derr
			}
			if useTLS {
				// The handshake must be bounded even when the caller's
				// context has no deadline; Exchange sets the request
				// deadline right after.
				if dl, ok := ctx.Deadline(); ok {
					_ = conn.SetDeadline(dl)
				} else {
					_ = conn.SetDeadline(time.Now().Add(DefaultTimeout))
				}
				cfg := t.TLSConfig
				if cfg.ServerName == "" {
					// Like net/http: the URL authority names the server.
					clone := cfg.Clone()
					if h, _, err := net.SplitHostPort(host); err == nil {
						clone.ServerName = h
					} else {
						clone.ServerName = host
					}
					cfg = clone
				}
				tlsConn := tls.Client(conn, cfg)
				if herr := tlsConn.HandshakeContext(ctx); herr != nil {
					_ = conn.Close()
					<-hp.sem
					return nil, hp, false, herr
				}
				conn = tlsConn
			}
			return &persistConn{conn: conn, br: bufio.NewReaderSize(conn, 4<<10), host: host, tls: useTLS}, hp, false, nil
		default:
			select {
			case pc = <-hp.idle:
				if pc.tls == useTLS && time.Since(pc.lastUsed) <= t.idleTimeout() {
					return pc, hp, true, nil
				}
				t.discard(hp, pc)
			case <-ctx.Done():
				return nil, hp, false, ctx.Err()
			}
		}
	}
}

// putConn returns a connection to the pool, or closes it when the pool is
// full. The next Exchange sets a fresh deadline, so none is cleared here
// (that would cost a syscall per request).
func (t *Transport) putConn(hp *hostPool, pc *persistConn) {
	pc.lastUsed = time.Now()
	select {
	case hp.idle <- pc:
	default:
		t.discard(hp, pc)
	}
}

func (t *Transport) discard(hp *hostPool, pc *persistConn) {
	_ = pc.conn.Close()
	select {
	case <-hp.sem:
	default:
	}
}

// CloseIdle closes every idle pooled connection.
func (t *Transport) CloseIdle() {
	t.mu.Lock()
	hosts := make([]*hostPool, 0, len(t.hosts))
	for _, hp := range t.hosts {
		hosts = append(hosts, hp)
	}
	t.mu.Unlock()
	for _, hp := range hosts {
		for drained := false; !drained; {
			select {
			case pc := <-hp.idle:
				t.discard(hp, pc)
			default:
				drained = true
			}
		}
	}
}

// Exchange performs one request/response: it writes the request (head and
// body) and reads the response head plus at most len(dst) body bytes into
// dst, returning the body slice and whether it was truncated. A truncated
// body is not an error - the caller decides what to do with it - but the
// connection is only reused when the whole body was consumed.
//
// resp is reset and filled. The connection is reused only after a clean,
// fully-read exchange that the response allows.
func (t *Transport) Exchange(ctx context.Context, req *Request, resp *Response, dst []byte) (body []byte, truncated bool, err error) {
	if req == nil || req.URL == nil {
		return nil, false, errors.New("fastclient: request with no URL")
	}
	useTLS := req.URL.Scheme == "https"
	if req.URL.Scheme != "http" && !useTLS {
		return nil, false, fmt.Errorf("fastclient: unsupported scheme %q", req.URL.Scheme)
	}
	if useTLS && t.TLSConfig == nil {
		return nil, false, errors.New("fastclient: https requires a TLS config")
	}
	if t.DialContext == nil {
		return nil, false, errors.New("fastclient: DialContext is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if err := validateRequest(req); err != nil {
		return nil, false, err
	}
	resp.Reset()
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	deadline := time.Now().Add(timeout)
	maxBody := req.MaxBody
	if maxBody <= 0 {
		maxBody = 1 << 20
	}

	pc, hp, reused, err := t.getConn(ctx, req.URL.Host, useTLS)
	if err != nil {
		return nil, false, err
	}
	for attempt := 0; ; attempt++ {
		if err := pc.conn.SetDeadline(deadline); err != nil {
			t.discard(hp, pc)
			return nil, false, err
		}
		req.scratch = req.appendTo(req.scratch[:0])
		if _, err = pc.conn.Write(req.scratch); err != nil {
			t.discard(hp, pc)
			if attempt == 0 && reused && replayable(req) {
				if pc, hp, _, err = t.getConn(ctx, req.URL.Host, useTLS); err != nil {
					return nil, false, err
				}
				continue
			}
			return nil, false, err
		}
		var reusable bool
		body, truncated, reusable, err = readResponse(pc.br, resp, dst, maxBody, strings.EqualFold(req.Method, "HEAD"))
		if err != nil {
			t.discard(hp, pc)
			// A reused keep-alive connection the server closed under us:
			// nothing was parsed, so replaying is safe for idempotent work.
			if attempt == 0 && reused && replayable(req) && resp.StatusCode == 0 && deadConnErr(err) {
				if pc, hp, _, err = t.getConn(ctx, req.URL.Host, useTLS); err != nil {
					return nil, false, err
				}
				continue
			}
			return body, truncated, err
		}
		if reusable {
			t.putConn(hp, pc)
		} else {
			t.discard(hp, pc)
		}
		return body, truncated, nil
	}
}

// validateRequest rejects anything that could split or smuggle the request.
func validateRequest(req *Request) error {
	for _, h := range req.Header {
		if h.Name == "" {
			continue
		}
		if strings.ContainsAny(h.Name, "\r\n:") {
			return fmt.Errorf("fastclient: invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n") {
			return fmt.Errorf("fastclient: header %q has a line break", h.Name)
		}
		switch strings.ToLower(h.Name) {
		case "content-length", "transfer-encoding":
			return fmt.Errorf("fastclient: %q is set by the client, not the caller", h.Name)
		}
	}
	if strings.ContainsAny(req.Method, " \r\n") {
		return fmt.Errorf("fastclient: invalid method %q", req.Method)
	}
	return nil
}

func replayable(req *Request) bool {
	if len(req.Body) == 0 {
		return true
	}
	switch req.Method {
	case "GET", "HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

// appendTo serializes the request (line, Host, headers, Content-Length, body)
// so one Write sends everything.
func (r *Request) appendTo(b []byte) []byte {
	method := r.Method
	if method == "" {
		method = "GET"
	}
	target := r.URL.RequestURI()
	if target == "" {
		target = "/"
	}
	b = append(b, method...)
	b = append(b, ' ')
	b = append(b, target...)
	b = append(b, " HTTP/1.1\r\nHost: "...)
	b = append(b, r.URL.Host...)
	b = append(b, "\r\n"...)
	hasUA := false
	for _, h := range r.Header {
		if h.Name == "" || strings.EqualFold(h.Name, "Host") {
			continue
		}
		if strings.EqualFold(h.Name, "User-Agent") {
			hasUA = true
		}
		b = append(b, h.Name...)
		b = append(b, ": "...)
		b = append(b, h.Value...)
		b = append(b, "\r\n"...)
	}
	if !hasUA {
		b = append(b, "User-Agent: Sift-fastclient/1.0\r\n"...)
	}
	if len(r.Body) > 0 {
		b = append(b, "Content-Length: "...)
		b = strconv.AppendInt(b, int64(len(r.Body)), 10)
		b = append(b, "\r\n"...)
	}
	b = append(b, "\r\n"...)
	return append(b, r.Body...)
}

// readResponse parses one response head (skipping interim 1xx heads) and reads
// its body into dst. reusable reports whether the connection may be kept.
func readResponse(br *bufio.Reader, resp *Response, dst []byte, maxBody int, head bool) (body []byte, truncated, reusable bool, err error) {
	for {
		line, err := readLine(br)
		if err != nil {
			return nil, false, false, err
		}
		code, http10, ok := parseStatusLine(line)
		if !ok {
			return nil, false, false, fmt.Errorf("fastclient: malformed status line %q", clip(line))
		}
		resp.StatusCode = code
		resp.HTTP10 = http10
		if err := readHeader(br, resp); err != nil {
			return nil, false, false, err
		}
		if code >= 100 && code < 200 && code != 101 {
			resp.Header = resp.Header[:0]
			resp.arena = resp.arena[:0]
			continue
		}
		break
	}

	noBody := head || resp.StatusCode == 204 || resp.StatusCode == 304 || (resp.StatusCode >= 100 && resp.StatusCode < 200)
	chunked := false
	for _, f := range resp.Header {
		switch {
		case equalFoldBytes(f.Name, "Transfer-Encoding"):
			if containsFold(f.Value, "chunked") {
				chunked = true
			}
		case equalFoldBytes(f.Name, "Connection"):
			if containsFold(f.Value, "close") {
				resp.Close = true
			}
		}
	}
	if resp.HTTP10 {
		resp.Close = true
	}
	if cl := resp.bytesOf("Content-Length"); cl != nil && !chunked {
		if n, ok := atoiBytes(cl); ok {
			resp.ContentLength = n
		}
	}
	if noBody {
		resp.ContentLength = 0
		return dst[:0], false, true, nil
	}
	if chunked {
		// A truncated chunked body is still drained to the last chunk, so
		// the connection stays reusable.
		body, truncated, err = readChunked(br, dst, maxBody)
		return body, truncated, err == nil && !resp.Close, err
	}
	if resp.ContentLength >= 0 {
		var drained bool
		body, truncated, drained, err = readN(br, dst, resp.ContentLength, maxBody)
		return body, truncated, drained && !resp.Close, err
	}
	// No length: the body runs until the connection closes.
	resp.Close = true
	body, truncated, err = readUntilClose(br, dst, maxBody)
	return body, truncated, false, err
}

// parseStatusLine parses "HTTP/1.x NNN [reason]" from bytes: no allocation.
func parseStatusLine(line []byte) (code int, http10 bool, ok bool) {
	const prefix = "HTTP/1."
	if len(line) < len(prefix)+4 || !bytes.HasPrefix(line, []byte(prefix)) {
		return 0, false, false
	}
	http10 = line[len(prefix)] == '0'
	rest := line[len(prefix)+1:]
	if rest[0] != ' ' {
		return 0, false, false
	}
	rest = rest[1:]
	if len(rest) < 3 || rest[0] < '0' || rest[0] > '9' || rest[1] < '0' || rest[1] > '9' || rest[2] < '0' || rest[2] > '9' {
		return 0, false, false
	}
	code = int(rest[0]-'0')*100 + int(rest[1]-'0')*10 + int(rest[2]-'0')
	if code < 100 {
		return 0, false, false
	}
	return code, http10, true
}

func readHeader(br *bufio.Reader, resp *Response) error {
	for {
		line, err := readLine(br)
		if err != nil {
			return err
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return nil
		}
		if len(resp.Header) >= maxHeaderCount {
			return errors.New("fastclient: too many response headers")
		}
		line = bytes.TrimRight(line, "\r\n")
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue // tolerate a malformed line rather than failing the head
		}
		name := bytes.TrimSpace(line[:colon])
		value := bytes.TrimSpace(line[colon+1:])
		if len(resp.arena)+len(name)+len(value) > maxHeaderBytes {
			return errors.New("fastclient: response headers too large")
		}
		nameOff := len(resp.arena)
		resp.arena = append(resp.arena, name...)
		valueOff := len(resp.arena)
		resp.arena = append(resp.arena, value...)
		resp.Header = append(resp.Header, Field{
			Name:  resp.arena[nameOff : nameOff+len(name)],
			Value: resp.arena[valueOff:],
		})
	}
}

// readLine reads one line, bounded.
func readLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if err == bufio.ErrBufferFull || len(line) > maxLineBytes {
		return nil, errors.New("fastclient: response line too long")
	}
	if err != nil {
		return nil, err
	}
	return line, nil
}

// grow returns b extended to hold want more bytes (bounded by max), reallocating
// only when the current backing is full. The caller keeps the returned slice.
func grow(b []byte, want, max int) []byte {
	if len(b)+want <= cap(b) || len(b) >= max {
		return b
	}
	n := len(b) + want
	if n > max {
		n = max
	}
	nb := make([]byte, len(b), n)
	copy(nb, b)
	return nb
}

// fill reads until dst[:n] is full or an error occurs.
func fill(br *bufio.Reader, dst []byte, n int) (int, error) {
	got := 0
	for got < n {
		m, err := br.Read(dst[got:n])
		got += m
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// readN reads a Content-Length body. Beyond dst it drains (bounded) so the
// connection can be reused; past drainLimit it gives up on reuse.
func readN(br *bufio.Reader, dst []byte, n int64, maxBody int) (body []byte, truncated, drained bool, err error) {
	body = dst[:0]
	for int64(len(body)) < n {
		body = grow(body, 512, maxBody)
		room := cap(body) - len(body)
		if room == 0 {
			// The body is past maxBody: stop storing and drain (bounded) so
			// the connection can stay reusable.
			rest := n - int64(len(body))
			if rest > drainLimit {
				return body, true, false, nil
			}
			if err := discardN(br, rest); err != nil {
				return body, true, false, err
			}
			return body, true, true, nil
		}
		if int64(room) > n-int64(len(body)) {
			room = int(n - int64(len(body)))
		}
		m, rerr := br.Read(body[len(body) : len(body)+room])
		body = body[:len(body)+m]
		if rerr != nil {
			return body, truncated, false, rerr
		}
	}
	return body, truncated, true, nil
}

// readChunked decodes a chunked body into dst.
func readChunked(br *bufio.Reader, dst []byte, maxBody int) ([]byte, bool, error) {
	body := dst[:0]
	truncated := false
	for {
		line, err := readLine(br)
		if err != nil {
			return body, truncated, err
		}
		sizeStr := bytes.TrimRight(line, "\r\n")
		if i := bytes.IndexByte(sizeStr, ';'); i >= 0 {
			sizeStr = sizeStr[:i]
		}
		size, ok := hexBytes(bytes.TrimSpace(sizeStr))
		if !ok {
			return body, truncated, fmt.Errorf("fastclient: malformed chunk size %q", clip(line))
		}
		if size == 0 {
			for { // trailers until the blank line
				trailer, err := readLine(br)
				if err != nil {
					return body, truncated, err
				}
				if len(bytes.TrimRight(trailer, "\r\n")) == 0 {
					return body, truncated, nil
				}
			}
		}
		room := maxBody - len(body)
		if room <= 0 {
			truncated = true
			if err := discardN(br, size); err != nil {
				return body, truncated, err
			}
		} else {
			take := size
			if take > int64(room) {
				take = int64(room)
				truncated = true
			}
			body = grow(body, int(take), maxBody)
			have := len(body)
			got, err := fill(br, body[have:], int(take))
			body = body[:have+got]
			if err != nil {
				return body, truncated, err
			}
			if take < size {
				if err := discardN(br, size-take); err != nil {
					return body, truncated, err
				}
			}
		}
		// The CRLF that ends the chunk.
		if _, err := readLine(br); err != nil {
			return body, truncated, err
		}
	}
}

// deadConnErr reports whether a read error on a reused keep-alive connection
// means the server closed it under us and the request can safely be replayed.
// Unix reports EOF or ECONNRESET; Windows reports WSAECONNABORTED instead of
// EOF, which is why io.EOF alone was a Windows-only test failure.
func deadConnErr(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, connResetErrno) ||
		errors.Is(err, connAbortedErrno)
}

// readUntilClose reads until EOF, bounded by dst.
func readUntilClose(br *bufio.Reader, dst []byte, maxBody int) ([]byte, bool, error) {
	body := dst[:0]
	truncated := false
	var tmp [1024]byte
	for {
		if len(body) >= maxBody {
			n, err := br.Read(tmp[:])
			if n > 0 {
				truncated = true
			}
			if err != nil {
				if err == io.EOF {
					return body, truncated, nil
				}
				return body, truncated, err
			}
			continue
		}
		body = grow(body, 512, maxBody)
		n, err := br.Read(body[len(body):cap(body)])
		body = body[:len(body)+n]
		if err != nil {
			if err == io.EOF {
				return body, truncated, nil
			}
			return body, truncated, err
		}
	}
}

func discardN(br *bufio.Reader, n int64) error {
	_, err := io.CopyN(io.Discard, br, n)
	return err
}

// atoiBytes parses a non-negative decimal integer.
func atoiBytes(b []byte) (int64, bool) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || len(b) > 18 {
		return 0, false
	}
	var n int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// hexBytes parses a non-negative hexadecimal integer.
func hexBytes(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 15 {
		return 0, false
	}
	var n int64
	for _, c := range b {
		var d int64
		switch {
		case '0' <= c && c <= '9':
			d = int64(c - '0')
		case 'a' <= c && c <= 'f':
			d = int64(c-'a') + 10
		case 'A' <= c && c <= 'F':
			d = int64(c-'A') + 10
		default:
			return 0, false
		}
		n = n*16 + d
	}
	return n, true
}

func clip(b []byte) string {
	const max = 60
	if len(b) > max {
		return string(b[:max]) + "..."
	}
	return string(b)
}
