package load

import (
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/engine"
)

// BenchmarkLoadHotPath_ZeroAlloc verifies pooled buffer borrow/release stays
// allocation-free on the steady-state hot path (no per-op heap growth).
func BenchmarkLoadHotPath_ZeroAlloc(b *testing.B) {
	p := engine.NewBufferPool()
	// Warm pool.
	buf := p.GetMinSize(1024)
	buf.Reset()
	buf.Release()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := p.GetMinSize(1024)
		_ = buf.Bytes()
		buf.Reset()
		buf.Release()
	}
}

func BenchmarkSiftLoadHotPath_ZeroAlloc(b *testing.B) {
	BenchmarkLoadHotPath_ZeroAlloc(b)
}
