//go:build windows

package shared

import (
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestIsTransientRenameError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "link error access denied",
			err:  &os.LinkError{Op: "rename", Old: "tmp", New: "dest", Err: windows.ERROR_ACCESS_DENIED},
			want: true,
		},
		{
			name: "link error sharing violation",
			err:  &os.LinkError{Op: "rename", Old: "tmp", New: "dest", Err: windows.ERROR_SHARING_VIOLATION},
			want: true,
		},
		{
			name: "path error access denied",
			err:  &os.PathError{Op: "rename", Path: "dest", Err: windows.ERROR_ACCESS_DENIED},
			want: true,
		},
		{
			name: "genuine error is not retried",
			err:  &os.LinkError{Op: "rename", Old: "tmp", New: "dest", Err: windows.ERROR_FILE_EXISTS},
			want: false,
		},
		{name: "nil", err: nil, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientRenameError(tc.err); got != tc.want {
				t.Errorf("isTransientRenameError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestRenameWithBackoffRetriesTransientErrorsThenSucceeds(t *testing.T) {
	sequence := []error{
		&os.LinkError{Op: "rename", Err: windows.ERROR_ACCESS_DENIED},
		&os.LinkError{Op: "rename", Err: windows.ERROR_SHARING_VIOLATION},
		nil,
	}
	calls := 0
	err := renameWithBackoff(func() error {
		if calls >= len(sequence) {
			t.Fatalf("rename called more than %d times", len(sequence))
		}
		next := sequence[calls]
		calls++
		return next
	}, make([]time.Duration, len(sequence)-1)) // zero delays keep the test fast
	if err != nil {
		t.Fatalf("renameWithBackoff = %v, want nil after transient errors", err)
	}
	if calls != len(sequence) {
		t.Errorf("rename calls = %d, want %d", calls, len(sequence))
	}
}

func TestRenameWithBackoffIsBoundedAndDoesNotSwallowError(t *testing.T) {
	delays := renameRetryDelays()
	calls := 0
	err := renameWithBackoff(func() error {
		calls++
		return &os.LinkError{Op: "rename", Err: windows.ERROR_ACCESS_DENIED}
	}, delays)
	if err == nil {
		t.Fatal("renameWithBackoff = nil, want the original error after retries")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("error %v does not wrap ERROR_ACCESS_DENIED", err)
	}
	if calls != len(delays)+1 {
		t.Errorf("rename calls = %d, want %d (initial attempt + bounded retries)", calls, len(delays)+1)
	}
}

func TestRenameWithBackoffDoesNotRetryGenuineErrors(t *testing.T) {
	calls := 0
	err := renameWithBackoff(func() error {
		calls++
		return &os.LinkError{Op: "rename", Err: windows.ERROR_FILE_EXISTS}
	}, renameRetryDelays())
	if !errors.Is(err, windows.ERROR_FILE_EXISTS) {
		t.Errorf("error %v does not wrap ERROR_FILE_EXISTS", err)
	}
	if calls != 1 {
		t.Errorf("rename calls = %d, want 1 for a non-transient error", calls)
	}
}
