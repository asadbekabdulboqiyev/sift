package siem

// syslog.go — RFC 5424 syslog delivery over TCP or TLS.
//
// Format:
//
//	<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
//
// TIMESTAMP is RFC 3339 in UTC, SD is `[sift@32473 src="..." sev="..."]` with
// RFC 5424 escaping, and MSG is the CEF rendering of the event (so a SOC parser
// can read either layer). Messages are framed with octet counting (RFC 6587,
// `LEN SP MSG`), the standard framing for syslog over TCP.
//
// SyslogSink is asynchronous and reconnecting: Emit never blocks on the
// network, one worker writes in order, a broken connection is retried with
// backoff, and a full queue is reported (and counted), never silently lost.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Syslog facilities (RFC 5424 §6.2.1).
const (
	FacilityKern   = 0
	FacilityUser   = 1
	FacilityDaemon = 3
	FacilityAuth   = 4
	FacilitySyslog = 5
	FacilityLocal0 = 16
	FacilityLocal1 = 17
	FacilityLocal2 = 18
	FacilityLocal3 = 19
	FacilityLocal4 = 20
	FacilityLocal5 = 21
	FacilityLocal6 = 22
	FacilityLocal7 = 23
)

// SyslogSeverity maps a Sift severity name to the RFC 5424 severity.
func SyslogSeverity(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 2 // crit
	case "high":
		return 3 // err
	case "medium", "warning", "warn":
		return 4 // warning
	case "low":
		return 6 // info
	}
	return 5 // notice
}

// SyslogOptions configures the RFC 5424 header.
type SyslogOptions struct {
	Facility int
	Hostname string
	AppName  string
	ProcID   string
	// EnterpriseID is the SD-ID number: [sift@<id> ...].
	EnterpriseID int
}

// DefaultSyslogOptions returns the header Sift uses.
func DefaultSyslogOptions() SyslogOptions {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "-"
	}
	return SyslogOptions{
		Facility:     FacilityLocal0,
		Hostname:     host,
		AppName:      "sift",
		ProcID:       strconv.Itoa(os.Getpid()),
		EnterpriseID: 32473, // IANA private enterprise number placeholder
	}
}

// sdEscape escapes a structured-data param value (RFC 5424 §6.3.3).
func sdEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "]", `\]`)
	return s
}

// rfc5424HeaderField sanitizes a header field: printable US-ASCII without
// spaces, max 32 characters (RFC 5424 §6.2). An empty field is "-".
func rfc5424HeaderField(s string) string {
	if s == "" {
		return "-"
	}
	var b strings.Builder
	for _, r := range s {
		if r > 32 && r < 127 && b.Len() < 32 {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// RFC5424 renders ev as one RFC 5424 message (no framing).
func RFC5424(ev Event, opts SyslogOptions) string {
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	pri := opts.Facility*8 + SyslogSeverity(ev.Severity)
	msgID := ev.Source
	if v := ev.Fields["event"]; v != "" {
		msgID = v
	}
	sd := fmt.Sprintf("[sift@%d src=\"%s\" sev=\"%s\"]", opts.EnterpriseID, sdEscape(ev.Source), sdEscape(ev.Severity))
	return fmt.Sprintf("<%d>1 %s %s %s %s %s %s %s",
		pri,
		ts.UTC().Format(time.RFC3339Nano),
		rfc5424HeaderField(opts.Hostname),
		rfc5424HeaderField(opts.AppName),
		rfc5424HeaderField(opts.ProcID),
		rfc5424HeaderField(msgID),
		sd,
		CEF(ev),
	)
}

// frameOctetCount frames msg with the RFC 6587 octet-counting prefix.
func frameOctetCount(msg string) []byte {
	return []byte(strconv.Itoa(len(msg)) + " " + msg)
}

// SyslogConfig configures a SyslogSink.
type SyslogConfig struct {
	// Address is host:port of the syslog collector.
	Address string
	// TLS, when non-nil, dials TLS instead of plain TCP.
	TLS *tls.Config
	// Options is the RFC 5424 header configuration.
	Options SyslogOptions
	// Queue bounds pending events. Defaults to 1024.
	Queue int
	// DialTimeout bounds one connection attempt. Defaults to 5s.
	DialTimeout time.Duration
	// WriteTimeout bounds one write. Defaults to 5s.
	WriteTimeout time.Duration
	// MaxRetries is the number of retries per event before it is counted
	// Failed. Defaults to 3.
	MaxRetries int
	// BaseBackoff is the first reconnect delay. Defaults to 100ms.
	BaseBackoff time.Duration
	// Dial overrides the connection function in tests.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// SyslogSink delivers events to a syslog collector asynchronously.
type SyslogSink struct {
	cfg SyslogConfig

	ch     chan Event
	quit   chan struct{}
	done   chan struct{}
	wg     sync.WaitGroup
	once   sync.Once
	closed atomic.Bool

	enqueued uint64
	sent     uint64
	failed   uint64
	dropped  uint64
	retried  uint64
}

// NewSyslogSink validates cfg and starts the delivery worker.
func NewSyslogSink(cfg SyslogConfig) (*SyslogSink, error) {
	if strings.TrimSpace(cfg.Address) == "" {
		return nil, errors.New("siem: syslog sink requires an address")
	}
	if cfg.Queue <= 0 {
		cfg.Queue = 1024
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 5 * time.Second
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 100 * time.Millisecond
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: cfg.DialTimeout}
		cfg.Dial = d.DialContext
	}
	s := &SyslogSink{cfg: cfg, ch: make(chan Event, cfg.Queue), quit: make(chan struct{}), done: make(chan struct{})}
	s.wg.Add(1)
	go s.worker()
	return s, nil
}

// Emit enqueues ev without blocking on the network. A full queue returns
// ErrBufferFull and the event is counted Dropped.
func (s *SyslogSink) Emit(ctx context.Context, ev Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrClosed
	}
	select {
	case s.ch <- ev:
		atomic.AddUint64(&s.enqueued, 1)
		return nil
	default:
		atomic.AddUint64(&s.dropped, 1)
		return ErrBufferFull
	}
}

// Stats returns a snapshot of the counters.
func (s *SyslogSink) Stats() Stats {
	return Stats{
		Emitted:   atomic.LoadUint64(&s.enqueued),
		Delivered: atomic.LoadUint64(&s.sent),
		Failed:    atomic.LoadUint64(&s.failed),
		Dropped:   atomic.LoadUint64(&s.dropped),
		Retried:   atomic.LoadUint64(&s.retried),
	}
}

// Close stops the worker after draining the queue or when ctx is done.
func (s *SyslogSink) Close(ctx context.Context) error {
	var err error
	s.once.Do(func() {
		s.closed.Store(true)
		close(s.quit)
		select {
		case <-s.done:
		case <-ctx.Done():
			err = ctx.Err()
		}
	})
	s.wg.Wait()
	return err
}

func (s *SyslogSink) worker() {
	defer s.wg.Done()
	defer close(s.done)
	var conn net.Conn
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	for {
		select {
		case <-s.quit:
			// Drain what is already queued, then stop.
			for {
				select {
				case ev := <-s.ch:
					s.deliver(&conn, ev)
				default:
					return
				}
			}
		case ev := <-s.ch:
			s.deliver(&conn, ev)
		}
	}
}

func (s *SyslogSink) deliver(conn *net.Conn, ev Event) {
	msg := frameOctetCount(RFC5424(ev, s.cfg.Options))
	for attempt := 0; attempt <= s.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			atomic.AddUint64(&s.retried, 1)
			time.Sleep(s.cfg.BaseBackoff << (attempt - 1))
		}
		if *conn == nil {
			ctx, cancel := context.WithTimeout(context.Background(), s.cfg.DialTimeout)
			c, err := s.cfg.Dial(ctx, "tcp", s.cfg.Address)
			cancel()
			if err != nil {
				continue
			}
			if s.cfg.TLS != nil {
				tc := tls.Client(c, s.cfg.TLS)
				if err := tc.Handshake(); err != nil {
					_ = c.Close()
					continue
				}
				c = tc
			}
			*conn = c
		}
		_ = (*conn).SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
		if _, err := (*conn).Write(msg); err != nil {
			_ = (*conn).Close()
			*conn = nil
			continue
		}
		atomic.AddUint64(&s.sent, 1)
		return
	}
	atomic.AddUint64(&s.failed, 1)
}
