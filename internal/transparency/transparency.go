// Package transparency wires Sift's signed artifacts (certificates, sealed
// audit reports) to the transparency log. It is the single policy point for
// whether anchoring and witness cosigning are on, so the CLI and the dashboard
// cannot disagree about what "transparency enabled" means.
//
// Anchors commit to an artifact's canonical signed payload, not to file bytes:
// a re-indented certificate or a report wrapped for download still produces
// the same payload and therefore the same anchor.
package transparency

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

// Config is the transparency policy for one command or server.
type Config struct {
	Enabled    bool   // anchor newly produced artifacts
	Require    bool   // verification fails when an artifact is not anchored
	Witness    bool   // cosign the tree head after anchoring
	LogDir     string // transparency log directory
	WitnessDir string // witness key/state directory
}

// FromEnv reads the SIFT_TRANSPARENCY* environment variables. The log lives
// under the Sift home (SIFT_HOME aware) and the witness beside it.
func FromEnv() Config {
	dir := translog.DefaultDir()
	return Config{
		Enabled:    envBool("SIFT_TRANSPARENCY", false),
		Require:    envBool("SIFT_TRANSPARENCY_REQUIRE", false),
		Witness:    envBool("SIFT_TRANSPARENCY_WITNESS", false),
		LogDir:     dir,
		WitnessDir: filepath.Join(dir, "witness"),
	}
}

// Open opens (creating if needed) the transparency log.
func (c Config) Open() (*translog.Log, error) {
	return translog.Open(c.LogDir)
}

// Anchor appends an anchor for artifact. It is a no-op when anchoring is off.
func (c Config) Anchor(kind, id string, artifact []byte) (int64, translog.Anchor, bool, error) {
	if !c.Enabled || len(artifact) == 0 {
		return -1, translog.Anchor{}, false, nil
	}
	l, err := c.Open()
	if err != nil {
		return -1, translog.Anchor{}, false, err
	}
	idx, a, err := l.Anchor(kind, id, artifact)
	if err != nil {
		return -1, translog.Anchor{}, false, err
	}
	return idx, a, true, nil
}

// Cosign witnesses the current tree head. It is a no-op unless witness
// cosigning is enabled. A fork or rollback is returned as an error.
func (c Config) Cosign() (translog.Cosignature, bool, error) {
	if !c.Witness {
		return translog.Cosignature{}, false, nil
	}
	l, err := c.Open()
	if err != nil {
		return translog.Cosignature{}, false, err
	}
	w, err := translog.OpenWitness(c.WitnessDir)
	if err != nil {
		return translog.Cosignature{}, false, err
	}
	head := l.TreeHead()
	var proof []translog.Hash
	if st, ok, err := w.State(); err != nil {
		return translog.Cosignature{}, false, err
	} else if ok && head.TreeSize > st.TreeHead.TreeSize {
		cons, err := l.ConsistencyProof(st.TreeHead.TreeSize)
		if err != nil {
			return translog.Cosignature{}, false, err
		}
		var okProof bool
		proof, okProof = hashesFromHex(cons.Proof)
		if !okProof {
			return translog.Cosignature{}, false, errBadProof
		}
	}
	cosig, err := w.Cosign(head, proof)
	if err != nil {
		return translog.Cosignature{}, false, err
	}
	return cosig, true, nil
}

// Bundle exports an offline-verifiable proof for the anchor at index. When
// witness cosigning is enabled the exported head is cosigned too, so the
// bundle can be checked with --require-witness on a machine that has no log.
func (c Config) Bundle(index int64) (translog.Bundle, error) {
	l, err := c.Open()
	if err != nil {
		return translog.Bundle{}, err
	}
	head := l.TreeHead()
	var cosig *translog.Cosignature
	if c.Witness {
		w, err := translog.OpenWitness(c.WitnessDir)
		if err != nil {
			return translog.Bundle{}, err
		}
		var proof []translog.Hash
		if st, ok, err := w.State(); err != nil {
			return translog.Bundle{}, err
		} else if ok && head.TreeSize > st.TreeHead.TreeSize {
			cons, err := l.ConsistencyProof(st.TreeHead.TreeSize)
			if err != nil {
				return translog.Bundle{}, err
			}
			var okProof bool
			proof, okProof = hashesFromHex(cons.Proof)
			if !okProof {
				return translog.Bundle{}, errBadProof
			}
		}
		cc, err := w.Cosign(head, proof)
		if err != nil {
			return translog.Bundle{}, err
		}
		cosig = &cc
	}
	return l.Bundle(index, &head, cosig)
}

// Embed finds the newest anchor for artifact and returns a portable bundle for
// it. It never creates a log: ok is false when nothing is anchored on this
// machine. The bundle is suitable for embedding in the artifact's JSON.
func (c Config) Embed(artifact []byte) (translog.Bundle, bool, error) {
	if len(artifact) == 0 {
		return translog.Bundle{}, false, nil
	}
	l, present, err := translog.OpenExisting(c.LogDir)
	if err != nil || !present {
		return translog.Bundle{}, false, err
	}
	idxs := l.FindAnchors(translog.ArtifactDigest(artifact))
	if len(idxs) == 0 {
		return translog.Bundle{}, false, nil
	}
	b, err := c.Bundle(idxs[len(idxs)-1])
	if err != nil {
		return translog.Bundle{}, false, err
	}
	return b, true, nil
}

// Status is the transparency verdict for one artifact.
type Status struct {
	Present  bool // a log exists on this machine
	Anchored bool
	Verified bool
	// Pinned reports whether verification was anchored to a caller-pinned
	// key (local log key in Check, --log-key in the CLI certificate flow).
	// Verified without Pinned means self-consistent only: the bundle's own
	// key vouches for itself (TOFU) — never present that as anchored trust.
	Pinned   bool
	Index    int64
	TreeSize int64
}

// Check verifies whether artifact is anchored and its inclusion proof holds.
// It never creates a log: with no log on disk it returns a zero Status.
func (c Config) Check(artifact []byte) (Status, error) {
	if len(artifact) == 0 {
		return Status{}, nil
	}
	l, ok, err := translog.OpenExisting(c.LogDir)
	if err != nil || !ok {
		return Status{}, err
	}
	st, err := l.VerifyAnchor(artifact, l.PublicKey())
	if err != nil {
		return Status{Present: true, Anchored: st.Anchored, Index: st.Index}, err
	}
	return Status{
		Present:  true,
		Anchored: st.Anchored,
		Verified: st.Verified,
		Pinned:   true, // verified against this machine log's own key
		Index:    st.Index,
		TreeSize: st.TreeHead.TreeSize,
	}, nil
}

// Describe renders a Status for a human reader.
func (s Status) Describe() string {
	switch {
	case !s.Present:
		return "no transparency log on this machine"
	case s.Anchored && s.Verified:
		return "LOGGED at leaf " + strconv.FormatInt(s.Index, 10) + " (tree size " + strconv.FormatInt(s.TreeSize, 10) + ", inclusion verified)"
	case s.Anchored:
		return "anchored at leaf " + strconv.FormatInt(s.Index, 10) + " but the inclusion proof does NOT verify"
	default:
		return "not anchored in the transparency log"
	}
}

// OK reports whether the artifact satisfies the policy. Without Require an
// unanchored artifact is fine; with Require it must be anchored and verified.
func (c Config) OK(s Status) bool {
	return !c.Require || (s.Anchored && s.Verified)
}

var errBadProof = errors.New("transparency: malformed consistency proof")

func hashesFromHex(in []string) ([]translog.Hash, bool) {
	out := make([]translog.Hash, 0, len(in))
	for _, s := range in {
		var h translog.Hash
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != translog.HashSize {
			return nil, false
		}
		copy(h[:], b)
		out = append(out, h)
	}
	return out, true
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}
