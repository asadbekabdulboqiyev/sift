package siem

import (
	"context"
	"errors"
	"testing"
)

type recordingSink struct {
	events []Event
	err    error
	closed bool
}

func (r *recordingSink) Emit(_ context.Context, ev Event) error {
	if r.err != nil {
		return r.err
	}
	r.events = append(r.events, ev)
	return nil
}

func (r *recordingSink) Close(context.Context) error {
	r.closed = true
	return nil
}

func TestDispatcherFansOutAndJoinsErrors(t *testing.T) {
	ok1 := &recordingSink{}
	ok2 := &recordingSink{}
	broken := &recordingSink{err: ErrBufferFull}

	d, err := NewDispatcher(NamedSink{Name: "webhook", Sink: ok1}, NamedSink{Name: "syslog", Sink: broken}, NamedSink{Name: "backup", Sink: ok2})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	ev := Event{Source: "sift", Severity: "high", Message: "m"}
	err = d.Emit(context.Background(), ev)
	if !errors.Is(err, ErrBufferFull) {
		t.Fatalf("Emit error = %v, want ErrBufferFull", err)
	}
	if len(ok1.events) != 1 || len(ok2.events) != 1 {
		t.Fatalf("healthy sinks received %d/%d events, want 1/1", len(ok1.events), len(ok2.events))
	}
	if err == nil || !contains(err.Error(), `sink "syslog"`) {
		t.Fatalf("error does not name the failing sink: %v", err)
	}

	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !ok1.closed || !ok2.closed || !broken.closed {
		t.Fatal("not every sink was closed")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestNewDispatcherValidation(t *testing.T) {
	if _, err := NewDispatcher(); err == nil {
		t.Fatal("empty dispatcher accepted")
	}
	if _, err := NewDispatcher(NamedSink{Name: "nil", Sink: nil}); err == nil {
		t.Fatal("nil sink accepted")
	}
}
