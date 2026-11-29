//go:build !windows

package shared

import "os"

// renamePublishedFile is a single atomic replace on platforms with Unix
// rename semantics. Retrying there would only hide genuine I/O errors and
// change behaviour for existing callers.
func renamePublishedFile(tmpName, dest string) error {
	return os.Rename(tmpName, dest)
}
