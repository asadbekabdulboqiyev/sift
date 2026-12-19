package engine

import (
	"sync"
	"sync/atomic"
)

const (
	bufSmall   = 4 << 10   // 4KB - headers, small bodies
	bufMedium  = 64 << 10  // 64KB - typical JSON responses
	bufLarge   = 256 << 10 // 256KB - large responses
	bufMaxTier = bufLarge
)

// ReusableBuffer is a byte buffer borrowed from a BufferPool; release it with Release when done.
type ReusableBuffer struct {
	buf  []byte
	pool *BufferPool
	// slot is the pooled *[]byte header. Keeping it separate from buf lets put
	// return a pointer-like value to sync.Pool (no boxing allocation) while
	// still clearing buf on the borrower before the buffer goes back to the pool.
	slot *[]byte
}

// Bytes returns the bytes currently written to the buffer.
func (b *ReusableBuffer) Bytes() []byte { return b.buf }

// Len returns the number of bytes currently written to the buffer.
func (b *ReusableBuffer) Len() int { return len(b.buf) }

// Cap returns the capacity of the buffer's underlying byte slice.
func (b *ReusableBuffer) Cap() int { return cap(b.buf) }

// Reset truncates the buffer to zero length while keeping its capacity.
func (b *ReusableBuffer) Reset() { b.buf = b.buf[:0] }

// Release returns the buffer to its originating pool; it is a no-op for a standalone buffer.
func (b *ReusableBuffer) Release() {
	if b.pool == nil {
		return
	}
	b.pool.put(b)
}

// BufferPool is a concurrency-safe tiered pool of byte buffers used on the hot request path.
type BufferPool struct {
	small  sync.Pool
	medium sync.Pool
	large  sync.Pool

	totalGets        atomic.Int64
	totalReleases    atomic.Int64
	totalAllocations atomic.Int64
	savedAllocations atomic.Int64
	upgradedBuffers  atomic.Int64
}

// PoolStats is a point-in-time snapshot of BufferPool usage counters.
type PoolStats struct {
	Gets        int64
	Releases    int64
	Allocations int64
	Saved       int64
	Upgrades    int64
}

// NewBufferPool creates a BufferPool with small, medium, and large size tiers.
func NewBufferPool() *BufferPool {
	p := &BufferPool{}
	p.small.New = func() any { b := make([]byte, 0, bufSmall); return &b }
	p.medium.New = func() any { b := make([]byte, 0, bufMedium); return &b }
	p.large.New = func() any { b := make([]byte, 0, bufLarge); return &b }
	return p
}

// Get borrows a buffer with no minimum size requirement.
func (p *BufferPool) Get() *ReusableBuffer {
	return p.GetMinSize(0)
}

// GetMinSize borrows a buffer of at least minSize bytes, allocating a one-off buffer above the largest tier.
func (p *BufferPool) GetMinSize(minSize int) *ReusableBuffer {
	p.totalGets.Add(1)

	rb := reusableBufferPool.Get().(*ReusableBuffer)
	rb.pool = p

	var slot *[]byte
	switch {
	case minSize <= bufSmall:
		slot = p.small.Get().(*[]byte)
	case minSize <= bufMedium:
		slot = p.medium.Get().(*[]byte)
	case minSize <= bufLarge:
		slot = p.large.Get().(*[]byte)
	default:
		p.totalAllocations.Add(1)
		rb.buf = make([]byte, 0, minSize)
		return rb
	}

	rb.buf = (*slot)[:0]
	rb.slot = slot
	return rb
}

// returnTo hands the buffer's slice header back to a tier. The pool stores a
// pointer so sync.Pool.Put needs no boxing allocation, and the borrower's own
// buf field is cleared separately by put.
func (rb *ReusableBuffer) returnTo(pool *sync.Pool) {
	if rb.slot == nil {
		slot := rb.buf
		rb.slot = &slot
	}
	*rb.slot = rb.buf
	pool.Put(rb.slot)
}

func (p *BufferPool) put(rb *ReusableBuffer) {
	if rb == nil {
		return
	}
	p.totalReleases.Add(1)

	cap := cap(rb.buf)
	switch {
	case cap <= bufSmall:
		rb.buf = rb.buf[:0]
		rb.returnTo(&p.small)
		p.savedAllocations.Add(1)
	case cap <= bufMedium:
		rb.buf = rb.buf[:0]
		rb.returnTo(&p.medium)
		p.savedAllocations.Add(1)
	case cap <= bufLarge:
		rb.buf = rb.buf[:0]
		rb.returnTo(&p.large)
		p.savedAllocations.Add(1)
	default:
		p.upgradedBuffers.Add(1)
	}
	rb.buf = nil
	rb.slot = nil
	rb.pool = nil
	reusableBufferPool.Put(rb)
}

// Stats returns a snapshot of the pool usage counters.
func (p *BufferPool) Stats() PoolStats {
	return PoolStats{
		Gets:        p.totalGets.Load(),
		Releases:    p.totalReleases.Load(),
		Allocations: p.totalAllocations.Load(),
		Saved:       p.savedAllocations.Load(),
		Upgrades:    p.upgradedBuffers.Load(),
	}
}

// Reset zeroes the pool usage counters without returning borrowed buffers.
func (p *BufferPool) Reset() {
	p.totalGets.Store(0)
	p.totalReleases.Store(0)
	p.totalAllocations.Store(0)
	p.savedAllocations.Store(0)
	p.upgradedBuffers.Store(0)
}

// reusableBufferPool recycles the ReusableBuffer wrappers themselves. The
// tier pools recycle the byte slices, but returning &ReusableBuffer{...} from
// GetMinSize was still one heap allocation per request; at 100k+ RPS that is
// exactly the kind of steady garbage the pools exist to remove.
var reusableBufferPool = sync.Pool{
	New: func() any { return &ReusableBuffer{} },
}

// DefaultPool is the package-level pool used by GetBuffer, GetBufferMin, and ReleaseBuffer.
var DefaultPool = NewBufferPool()

// GetBuffer borrows a buffer from DefaultPool.
func GetBuffer() *ReusableBuffer { return DefaultPool.Get() }

// GetBufferMin borrows a buffer of at least size bytes from DefaultPool.
func GetBufferMin(size int) *ReusableBuffer { return DefaultPool.GetMinSize(size) }

// ReleaseBuffer returns a buffer to DefaultPool.
func ReleaseBuffer(rb *ReusableBuffer) { rb.Release() }
