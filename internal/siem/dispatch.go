package siem

// dispatch.go — fan-out of security events to several SIEM destinations.
//
// A bank SOC usually wants the same event in more than one place (webhook to
// Splunk, syslog to QRadar). The Dispatcher delivers one Event to every sink,
// names which sink failed, and never lets one broken destination stop the
// others. Delivery itself stays asynchronous inside each sink; the dispatcher
// only fans out.

import (
	"context"
	"errors"
	"fmt"
)

// EventSink is the delivery surface of one SIEM destination. *Sink and
// *SyslogSink both implement it.
type EventSink interface {
	Emit(ctx context.Context, ev Event) error
	Close(ctx context.Context) error
}

// NamedSink pairs a sink with the name used in errors and logs.
type NamedSink struct {
	Name string
	Sink EventSink
}

// Dispatcher fans events out to a fixed set of sinks.
type Dispatcher struct {
	sinks []NamedSink
}

// NewDispatcher returns a dispatcher over sinks. Nil sinks are rejected so a
// typo in the deployment config cannot silently drop a destination.
func NewDispatcher(sinks ...NamedSink) (*Dispatcher, error) {
	if len(sinks) == 0 {
		return nil, errors.New("siem: dispatcher requires at least one sink")
	}
	for i, s := range sinks {
		if s.Sink == nil {
			return nil, fmt.Errorf("siem: dispatcher sink %d (%s) is nil", i, s.Name)
		}
	}
	return &Dispatcher{sinks: sinks}, nil
}

// Emit delivers ev to every sink. It returns the joined errors of the sinks
// that refused the event (for example a full queue), so the caller can log a
// partial delivery without losing the successful ones.
func (d *Dispatcher) Emit(ctx context.Context, ev Event) error {
	var errs []error
	for _, s := range d.sinks {
		if err := s.Sink.Emit(ctx, ev); err != nil {
			errs = append(errs, fmt.Errorf("siem: sink %q: %w", s.Name, err))
		}
	}
	return errors.Join(errs...)
}

// Close closes every sink, waiting for each up to ctx. All sinks are attempted
// even when an earlier one fails.
func (d *Dispatcher) Close(ctx context.Context) error {
	var errs []error
	for _, s := range d.sinks {
		if err := s.Sink.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("siem: sink %q: %w", s.Name, err))
		}
	}
	return errors.Join(errs...)
}
