package translog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// TreeHead is a signed commitment to the log at a given size.
type TreeHead struct {
	TreeSize  int64  `json:"tree_size"`
	RootHash  string `json:"root_hash"`  // hex
	Timestamp string `json:"timestamp"`  // RFC3339Nano (UTC)
	PublicKey string `json:"public_key"` // hex, Ed25519
	Signature string `json:"signature"`  // hex, Ed25519 over signedBytes
}

// signedBytes is the canonical byte string a tree head signs. It binds the
// size, the root and the time so none of them can be swapped afterwards.
func (h TreeHead) signedBytes() []byte {
	return []byte("sift-translog/v1\n" + strconv.FormatInt(h.TreeSize, 10) + "\n" + h.RootHash + "\n" + h.Timestamp)
}

// SignTreeHead signs a tree head with priv and embeds pub for self-description.
func SignTreeHead(size int64, rootHash Hash, priv ed25519.PrivateKey, pub ed25519.PublicKey, now time.Time) TreeHead {
	h := TreeHead{
		TreeSize:  size,
		RootHash:  hex.EncodeToString(rootHash[:]),
		Timestamp: now.UTC().Format(time.RFC3339Nano),
		PublicKey: hex.EncodeToString(pub),
	}
	sig := ed25519.Sign(priv, h.signedBytes())
	h.Signature = hex.EncodeToString(sig)
	return h
}

// VerifyTreeHead checks a tree head's signature against the key it carries. It
// proves the head is internally consistent, not that the signer is trusted.
func VerifyTreeHead(h TreeHead) error {
	pub, err := hex.DecodeString(h.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("translog: bad public key in tree head")
	}
	return VerifyTreeHeadWithKey(h, ed25519.PublicKey(pub))
}

// VerifyTreeHeadWithKey checks a tree head's signature against a pinned key.
func VerifyTreeHeadWithKey(h TreeHead, pub ed25519.PublicKey) error {
	sig, err := hex.DecodeString(h.Signature)
	if err != nil {
		return fmt.Errorf("translog: bad signature encoding: %w", err)
	}
	if !ed25519.Verify(pub, h.signedBytes(), sig) {
		return fmt.Errorf("translog: tree head signature does not verify")
	}
	if hex.EncodeToString(pub) != h.PublicKey {
		return fmt.Errorf("translog: tree head public key does not match the pinned key")
	}
	return nil
}

// Proof is an inclusion proof for one leaf.
type Proof struct {
	LeafIndex int      `json:"leaf_index"`
	TreeSize  int      `json:"tree_size"`
	LeafHash  string   `json:"leaf_hash"` // hex
	AuditPath []string `json:"audit_path"`
	RootHash  string   `json:"root_hash"` // hex
}

// Consistency is a consistency proof between two tree sizes.
type Consistency struct {
	FirstSize  int      `json:"first_size"`
	SecondSize int      `json:"second_size"`
	FirstRoot  string   `json:"first_root"`
	SecondRoot string   `json:"second_root"`
	Proof      []string `json:"proof"`
}

// entry is one line of the on-disk log.
//
// V is the chain format version (audit P2-D): absent/0 is the legacy v1
// chain (prev||index||leaf — Time was NOT authenticated), 2 is the current
// format whose chain hash also covers Time. Mixed logs verify per entry.
type entry struct {
	V         int    `json:"v,omitempty"`
	Index     int64  `json:"index"`
	Data      string `json:"data"` // base64
	LeafHash  string `json:"leaf_hash"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
	Time      string `json:"time"`
}

// Log is an append-only, persistent transparency log.
type Log struct {
	path    string
	keyPath string

	mu     sync.Mutex
	leaves []Hash
	datas  [][]byte
	tip    string // hash of the last entry ("" when empty)
	off    int64  // bytes of the log file consumed into leaves

	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// DefaultDir is where the log lives when the caller does not say otherwise:
// $SIFT_HOME when set, else ~/.Sift.
func DefaultDir() string {
	if d := os.Getenv("SIFT_HOME"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".sift"
	}
	return filepath.Join(home, ".Sift")
}

// Open loads (or creates) the log stored under dir and its signing key.
func Open(dir string) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{
		path:    filepath.Join(dir, "translog.jsonl"),
		keyPath: filepath.Join(dir, "translog-key.pem"),
	}
	pub, priv, err := loadOrCreateKey(l.keyPath)
	if err != nil {
		return nil, err
	}
	l.pub, l.priv = pub, priv
	if err := l.load(); err != nil {
		return nil, err
	}
	return l, nil
}

// OpenExisting opens a log that already has entries on disk without creating a
// key or directory. It reports false when no log file exists yet, so a caller
// checking transparency never leaves an empty log behind as a side effect.
func OpenExisting(dir string) (*Log, bool, error) {
	if _, err := os.Stat(filepath.Join(dir, "translog.jsonl")); os.IsNotExist(err) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	l, err := Open(dir)
	if err != nil {
		return nil, false, err
	}
	return l, true, nil
}

// load replays the on-disk log and verifies its hash chain.
func (l *Log) load() error {
	raw, err := os.ReadFile(l.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	consumed, err := l.parseNew(raw)
	if err != nil {
		return err
	}
	if consumed < len(raw) {
		// A crash left a partial trailing line. Repair it under the lock so
		// the next append starts on a clean line boundary.
		return l.recoverTail(int64(consumed))
	}
	l.off = int64(consumed)
	return nil
}

// parseNew validates complete entries from the front of buf against the
// current in-memory state, appending each to it. It returns how many bytes it
// consumed (a trailing partial line is left unconsumed).
func (l *Log) parseNew(buf []byte) (int, error) {
	consumed := 0
	for {
		nl := bytes.IndexByte(buf[consumed:], '\n')
		if nl < 0 {
			return consumed, nil
		}
		line := buf[consumed : consumed+nl]
		consumed += nl + 1
		if len(line) == 0 {
			continue
		}
		idx := int64(len(l.leaves))
		var e entry
		if err := json.Unmarshal(line, &e); err != nil {
			return consumed, fmt.Errorf("translog: corrupt entry %d: %w", idx, err)
		}
		if e.Index != idx {
			return consumed, fmt.Errorf("translog: entry %d has index %d (log is not append-only)", idx, e.Index)
		}
		if e.PrevHash != l.tip {
			return consumed, fmt.Errorf("translog: entry %d breaks the hash chain", idx)
		}
		data, err := base64.StdEncoding.DecodeString(e.Data)
		if err != nil {
			return consumed, fmt.Errorf("translog: entry %d bad data: %w", idx, err)
		}
		leaf := LeafHash(data)
		if hex.EncodeToString(leaf[:]) != e.LeafHash {
			return consumed, fmt.Errorf("translog: entry %d leaf hash mismatch", idx)
		}
		if got := expectedEntryHash(e.V, l.tip, idx, leaf, e.Time); got == "" || got != e.EntryHash {
			return consumed, fmt.Errorf("translog: entry %d entry hash mismatch (tampered)", idx)
		}
		l.tip = e.EntryHash
		l.leaves = append(l.leaves, leaf)
		l.datas = append(l.datas, data)
	}
}

// recoverTail re-reads the file from off under the lock, consumes any complete
// entries another process wrote, and truncates only a genuinely partial line.
func (l *Log) recoverTail(off int64) error {
	f, err := os.OpenFile(l.path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := lockFile(f); err != nil {
		return err
	}
	defer func() { _ = unlockFile(f) }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() < off {
		return fmt.Errorf("translog: log shrank (truncated)")
	}
	rest := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(rest, off); err != nil {
		return err
	}
	n, err := l.parseNew(rest)
	if err != nil {
		return err
	}
	if int64(n) < int64(len(rest)) {
		if err := f.Truncate(off + int64(n)); err != nil {
			return err
		}
	}
	l.off = off + int64(n)
	return nil
}

// syncFromDisk consumes entries appended by other processes since the last
// sync. The caller must hold both the in-process mutex and the file lock.
func (l *Log) syncFromDisk(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() < l.off {
		return fmt.Errorf("translog: log shrank (truncated)")
	}
	if st.Size() == l.off {
		return nil
	}
	buf := make([]byte, st.Size()-l.off)
	if _, err := f.ReadAt(buf, l.off); err != nil {
		return err
	}
	n, err := l.parseNew(buf)
	if err != nil {
		return err
	}
	if int64(n) < int64(len(buf)) {
		return fmt.Errorf("translog: partial entry at end of log")
	}
	l.off += int64(n)
	return nil
}

// Refresh pulls in entries appended by other processes since this Log was
// opened or last refreshed. Reads reflect the log as of the last refresh.
func (l *Log) Refresh() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_RDWR, 0o600)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := lockFile(f); err != nil {
		return err
	}
	defer func() { _ = unlockFile(f) }()
	return l.syncFromDisk(f)
}

// chainHash is the legacy v1 entry hash: SHA256(prev || 0 || index || 0 || leaf).
// Time was not covered (audit P2-D) — kept solely to verify pre-v2 entries.
func chainHash(prev string, index int64, leaf Hash) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{0})
	h.Write([]byte(strconv.FormatInt(index, 10)))
	h.Write([]byte{0})
	h.Write(leaf[:])
	return hex.EncodeToString(h.Sum(nil))
}

// chainHashV2 is the current entry hash: same framing plus the entry
// timestamp, so rewriting an entry's Time is detectable at load.
func chainHashV2(prev string, index int64, leaf Hash, entryTime string) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{0})
	h.Write([]byte(strconv.FormatInt(index, 10)))
	h.Write([]byte{0})
	h.Write(leaf[:])
	h.Write([]byte{0})
	h.Write([]byte(entryTime))
	return hex.EncodeToString(h.Sum(nil))
}

// expectedEntryHash returns the chain hash for a stored entry version, or
// "" for an unsupported version (load fails closed on mismatch).
func expectedEntryHash(version int, prev string, index int64, leaf Hash, entryTime string) string {
	switch version {
	case 0:
		return chainHash(prev, index, leaf)
	case 2:
		return chainHashV2(prev, index, leaf, entryTime)
	default:
		return ""
	}
}

const entryVersionCurrent = 2

// Size returns the number of entries in the log.
func (l *Log) Size() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return int64(len(l.leaves))
}

// Append adds data to the log and returns its leaf index.
func (l *Log) Append(data []byte) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if err := lockFile(f); err != nil {
		return 0, err
	}
	defer func() { _ = unlockFile(f) }()

	// Another process (a CLI, or a second dashboard) may have appended since
	// we last looked. Pull those entries in first so our index, tip and chain
	// hash are computed on the true tail, not a stale snapshot.
	if err := l.syncFromDisk(f); err != nil {
		return 0, err
	}

	idx := int64(len(l.leaves))
	leaf := LeafHash(data)
	e := entry{
		V:        entryVersionCurrent,
		Index:    idx,
		Data:     base64.StdEncoding.EncodeToString(data),
		LeafHash: hex.EncodeToString(leaf[:]),
		PrevHash: l.tip,
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	e.EntryHash = chainHashV2(l.tip, idx, leaf, e.Time)
	b, err := json.Marshal(e)
	if err != nil {
		return 0, err
	}
	b = append(b, '\n')
	line := b
	if _, err := f.Write(line); err != nil {
		return 0, err
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}

	l.leaves = append(l.leaves, leaf)
	l.datas = append(l.datas, append([]byte(nil), data...))
	l.tip = e.EntryHash
	l.off += int64(len(line))
	return idx, nil
}

// Root returns the Merkle root of the current log.
func (l *Log) Root() Hash {
	l.mu.Lock()
	defer l.mu.Unlock()
	return root(l.leaves)
}

// TreeHead returns a freshly signed tree head for the current log.
func (l *Log) TreeHead() TreeHead {
	l.mu.Lock()
	defer l.mu.Unlock()
	return SignTreeHead(int64(len(l.leaves)), root(l.leaves), l.priv, l.pub, time.Now())
}

// PublicKey returns the log's Ed25519 public key.
func (l *Log) PublicKey() ed25519.PublicKey { return l.pub }

// InclusionProof returns a proof that the leaf at index is in the log.
func (l *Log) InclusionProof(index int64) (Proof, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.leaves)
	// Compare in int64: int(index) on a 32-bit platform truncates a large
	// index and could pass this check, then panic on the slice below.
	if index < 0 || index >= int64(n) {
		return Proof{}, ErrBadIndex
	}
	path := inclusionPath(int(index), n, l.leaves)
	rootHash := root(l.leaves)
	p := Proof{
		LeafIndex: int(index),
		TreeSize:  n,
		LeafHash:  hex.EncodeToString(l.leaves[index][:]),
		RootHash:  hex.EncodeToString(rootHash[:]),
	}
	for _, h := range path {
		p.AuditPath = append(p.AuditPath, hex.EncodeToString(h[:]))
	}
	return p, nil
}

// ConsistencyProof returns a proof that the tree of size oldSize is a prefix
// of the current tree.
func (l *Log) ConsistencyProof(oldSize int64) (Consistency, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.leaves)
	// Same int64 comparison as InclusionProof: int(oldSize) can truncate on a
	// 32-bit platform and let a huge size reach the slice below.
	if oldSize < 0 || oldSize > int64(n) {
		return Consistency{}, ErrBadSize
	}
	proof := consistencyPath(int(oldSize), n, l.leaves)
	firstRoot := root(l.leaves[:oldSize])
	secondRoot := root(l.leaves)
	c := Consistency{
		FirstSize:  int(oldSize),
		SecondSize: n,
		FirstRoot:  hex.EncodeToString(firstRoot[:]),
		SecondRoot: hex.EncodeToString(secondRoot[:]),
	}
	for _, h := range proof {
		c.Proof = append(c.Proof, hex.EncodeToString(h[:]))
	}
	return c, nil
}

// LoadOrCreateKey loads an Ed25519 keypair from path, creating one when absent.
func loadOrCreateKey(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- path is the operator's own key file
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, nil, fmt.Errorf("translog: %s is not a PEM file", path)
		}
		keyAny, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("translog: parse key: %w", err)
		}
		priv, ok := keyAny.(ed25519.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("translog: %s is not an Ed25519 key", path)
		}
		return priv.Public().(ed25519.PublicKey), priv, nil
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	blk := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, blk, 0o600); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}
