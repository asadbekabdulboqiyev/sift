//go:build windows

package fastclient

import "syscall"

// On Windows the generic ECONNRESET/ECONNABORTED constants are application
// error codes, not socket ones: the socket layer reports WSAECONNRESET
// (10054) and WSAECONNABORTED (10053), which is what a server-closed
// keep-alive connection surfaces as.
var (
	connResetErrno   = syscall.WSAECONNRESET
	connAbortedErrno = syscall.WSAECONNABORTED
)
