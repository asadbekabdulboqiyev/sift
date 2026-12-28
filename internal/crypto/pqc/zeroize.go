package pqc

import (
	"runtime"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// zero overwrites b with zeros. It uses a simple loop and runtime.KeepAlive
// to reduce the chance of the compiler eliding the write; it is a best-effort
// defense-in-depth measure, not a formal constant-time guarantee.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func zeroMLDSA65Private(k *mldsa65.PrivateKey) {
	if k == nil {
		return
	}
	var z mldsa65.PrivateKey
	*k = z
	runtime.KeepAlive(k)
}

func zeroSLHDSAPrivate(k *slhdsa.PrivateKey) {
	if k == nil {
		return
	}
	var z slhdsa.PrivateKey
	*k = z
	runtime.KeepAlive(k)
}
