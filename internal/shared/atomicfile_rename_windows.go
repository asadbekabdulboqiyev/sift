//go:build windows

package shared

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// renamePublishedFile performs the atomic replace on Windows.
//
// Write closes the temp descriptor before calling this function. Windows opens
// files without FILE_SHARE_DELETE, so a still-open source (or a destination
// held by another writer/scanner) makes MoveFileEx fail with ACCESS_DENIED.
// Only the two known transient sharing codes are retried; all other errors are
// returned immediately. The final error is never swallowed.
func renamePublishedFile(tmpName, dest string) error {
	return renameWithBackoff(func() error { return os.Rename(tmpName, dest) }, renameRetryDelays())
}

// renameRetryDelays is an exponential backoff capped at 200ms (~605ms total).
// It covers brief external holds (e.g. an antivirus scan) while a fixed bound
// keeps a hostile or broken filesystem from stalling a writer. In-process
// contention is removed by the stripe locks in Write, not by longer retries.
func renameRetryDelays() []time.Duration {
	return []time.Duration{
		5 * time.Millisecond,
		10 * time.Millisecond,
		20 * time.Millisecond,
		40 * time.Millisecond,
		80 * time.Millisecond,
		100 * time.Millisecond,
		150 * time.Millisecond,
		200 * time.Millisecond,
	}
}

func renameWithBackoff(rename func() error, delays []time.Duration) error {
	err := rename()
	for i := 0; i < len(delays) && isTransientRenameError(err); i++ {
		time.Sleep(delays[i])
		err = rename()
	}
	return err
}

func isTransientRenameError(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
