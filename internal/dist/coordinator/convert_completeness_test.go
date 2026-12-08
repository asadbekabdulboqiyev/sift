package coordinator

// convert_completeness_test.go — the wire-completeness ratchet (audit W4).
//
// The distributed proto is a hand-maintained mirror of internal/config.
// Before 2026-12-08 it silently dropped Step control-flow fields, so a
// fleet run executed a different scenario than the operator wrote. This
// test makes that class of bug a CI failure: every serialized
// config.Step field must have a proto counterpart (by snake_case name),
// and a fully populated step (including nested type:if steps) must
// survive a Scenario round-trip byte-for-field.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
)

// intentionallyUnserialized are config.Step fields re-derived by
// Normalize() on the worker and therefore correctly absent from the wire.
var intentionallyUnserialized = map[string]bool{
	"Cond":            true,
	"StopStatusLower": true,
	"StopStatusUpper": true,
}

func protoFieldNames(t *testing.T, msg any) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	typ := reflect.TypeOf(msg)
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		tag := f.Tag.Get("protobuf")
		// protobuf:"bytes,1,opt,name=think_time,..."
		for _, part := range strings.Split(tag, ",") {
			if strings.HasPrefix(part, "name=") {
				names[strings.TrimPrefix(part, "name=")] = true
			}
		}
	}
	return names
}

func serializedConfigFieldNames(t *testing.T, sample any) []string {
	t.Helper()
	var out []string
	typ := reflect.TypeOf(sample)
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		if intentionallyUnserialized[f.Name] {
			continue
		}
		jsonTag := f.Tag.Get("json")
		if jsonTag == "-" || jsonTag == "" {
			t.Fatalf("field %s has no json name; add one or list it as intentionally unserialized", f.Name)
		}
		out = append(out, strings.Split(jsonTag, ",")[0])
	}
	return out
}

func TestScenarioWireCompleteness(t *testing.T) {
	configFields := serializedConfigFieldNames(t, config.Step{})
	protoFields := protoFieldNames(t, distproto.Step{})
	for _, name := range configFields {
		if !protoFields[name] {
			t.Errorf("config.Step field %q has no proto counterpart — fleet runs would drop it silently; add it to coordinator.proto + converters", name)
		}
	}
	// And the reverse: proto fields with no config source are drift too.
	for name := range protoFields {
		found := false
		for _, cf := range configFields {
			if cf == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("proto Step field %q has no config.Step source", name)
		}
	}
}

func TestScenarioStepRoundTripPreservesControlFlow(t *testing.T) {
	orig := &config.Scenario{
		Name:    "fleet",
		BaseURL: "https://example.test",
		Steps: []config.Step{
			{
				Name: "login", Type: "http", Method: "POST", URL: "/login",
				Headers:      map[string]string{"X-Test": "1"},
				Body:         "{}",
				Timeout:      7,
				Extract:      []config.Extract{{Name: "tok", From: "body", Path: "token"}},
				Assertions:   []config.Assertion{{Type: "status", Value: "200"}},
				ThinkTime:    0.25,
				SkipOnError:  true,
				OnError:      "continue",
				Retries:      3,
				RetryBackoff: 0.5,
				StopOnStatus: "5xx",
			},
			{
				Name:      "maybe",
				Type:      "if",
				Condition: "${tok} == abc",
				Steps: []config.Step{
					{Name: "nested", Type: "grpc-stream", GrpcMethod: "/pkg.Svc/M", GrpcStream: true, Session: true},
				},
			},
		},
	}
	wire := ScenarioToProto(orig)
	back, ok := ScenarioFromProto(wire)
	if !ok {
		t.Fatal("ScenarioFromProto rejected its own output")
	}
	if !reflect.DeepEqual(orig.Steps, back.Steps) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", back.Steps, orig.Steps)
	}
}
