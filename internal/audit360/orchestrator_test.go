package audit360

import "testing"

type fakeTel struct {
	errors map[string]uint64
	codes  map[int]uint64
	total  uint64
}

func (f fakeTel) Errors() map[string]uint64   { return f.errors }
func (f fakeTel) StatusCodes() map[int]uint64 { return f.codes }
func (f fakeTel) TotalErrors() uint64         { return f.total }

func TestDetectClientLimited_SmallSampleTransportStorm(t *testing.T) {
	tel := fakeTel{errors: map[string]uint64{"timeout": 10}, codes: map[int]uint64{}, total: 10}
	limited, share := detectClientLimited(tel, 10, 100)
	if !limited || share < 99 {
		t.Fatalf("expected client-limited small sample, got limited=%v share=%v", limited, share)
	}
}

func TestDetectClientLimited_Target5xxNotClientLimited(t *testing.T) {
	tel := fakeTel{errors: map[string]uint64{"timeout": 8}, codes: map[int]uint64{500: 30, 200: 70}, total: 8}
	limited, _ := detectClientLimited(tel, 100, 8)
	if limited {
		t.Fatal("5xx-dominant responses should not be classified as client-limited")
	}
}

func TestDetectClientLimited_ConnectionErrorsAreNotClientLimited(t *testing.T) {
	// Connection refused/reset under load is often target overload, not a runner/network limit.
	tel := fakeTel{errors: map[string]uint64{"connection_error": 90, "timeout": 10}, codes: map[int]uint64{200: 10}, total: 100}
	limited, _ := detectClientLimited(tel, 110, 90)
	if limited {
		t.Fatal("connection-error-dominant failures should not be classified as client-limited")
	}
}
