//go:build unix

package fastclient

import "syscall"

// connResetErrno and connAbortedErrno are the platform's socket errnos for a
// connection the peer closed under us.
var (
	connResetErrno   = syscall.ECONNRESET
	connAbortedErrno = syscall.ECONNABORTED
)
