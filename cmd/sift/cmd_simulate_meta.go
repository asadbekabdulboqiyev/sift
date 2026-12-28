package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

// cmd_simulate_meta.go - shared helpers of the simulate subcommands:
// effective leakage guards, strict enforcement, hashing and flag parsing.

func buildEffectiveLeakageGuard(metadata *twin.LeakageGuard, manifest *twin.DatasetManifest, ver twin.LeakageVerification, manifestPath string) *twin.LeakageGuard {
	lg := &twin.LeakageGuard{Status: twin.LeakageStatusUnverified, Verified: false, Proven: false, Enforced: false, VerificationSource: "none", Reason: "no leakage verification performed"}
	if metadata != nil {
		// Copy caller metadata for traceability but do not trust as verification.
		cp := *metadata
		lg = &cp
		lg.Status = twin.LeakageStatusUnverified
		lg.Verified = false
		lg.Proven = false
		if lg.Enforced || lg.Proven {
			lg.VerificationSource = "metadata_unverified"
			if strings.TrimSpace(lg.Reason) == "" {
				lg.Reason = "metadata-only leakage claim provided but not verified against manifest/provenance"
			} else {
				lg.Reason = "metadata-only leakage claim not verified against manifest/provenance; " + lg.Reason
			}
		} else {
			lg.VerificationSource = "metadata_unverified"
			if strings.TrimSpace(lg.Reason) == "" {
				lg.Reason = "leakage not verified; metadata does not prove absence of leakage"
			}
		}
	}
	if manifestPath != "" {
		// Manifest-backed verification result is authoritative.
		lg = twin.ApplyLeakageVerification(lg, ver)
		lg.ManifestPath = manifestPath
		lg.VerificationSource = "manifest"
		lg.Enforced = true
		if manifest != nil {
			lg.ManifestSchema = manifest.SchemaVersion
			lg.ManifestKind = manifest.Kind
		}
		return lg
	}
	// No manifest path: keep unverified result, but include computed checks/reasons for transparency.
	lg.Checks = uniqueStrings(append(append([]string{}, lg.Checks...), ver.Checks...))
	if ver.OverlapCount > 0 {
		oc := ver.OverlapCount
		lg.OverlapCount = &oc
	}
	if strings.TrimSpace(lg.Status) == "" {
		lg.Status = ver.Status
	}
	if ver.Status == twin.LeakageStatusLeakageDetected {
		lg.Status = twin.LeakageStatusLeakageDetected
		lg.Enforced = true
	}
	if strings.TrimSpace(lg.Reason) == "" {
		lg.Reason = strings.TrimSpace(ver.Summary)
	}
	if strings.TrimSpace(lg.Method) == "" && len(ver.Checks) > 0 {
		lg.Method = strings.Join(ver.Checks, ",")
	}
	return lg
}

func enforceStrictLeakageVerification(lg *twin.LeakageGuard, ver twin.LeakageVerification, hasManifest bool) error {
	if !hasManifest {
		return fmt.Errorf("strict validation requires a canonical dataset manifest (--manifest)")
	}
	if lg == nil {
		return fmt.Errorf("strict validation requires leakage verification")
	}
	if ver.Status == twin.LeakageStatusLeakageDetected || lg.Status == twin.LeakageStatusLeakageDetected {
		return fmt.Errorf("leakage detected: %s", fallback(lg.Reason, "train/validation overlap detected"))
	}
	if ver.Status != twin.LeakageStatusVerifiedNoLeakage || !lg.Verified || !lg.Proven {
		reason := strings.TrimSpace(lg.Reason)
		if reason == "" {
			reason = strings.TrimSpace(ver.Summary)
		}
		if reason == "" {
			reason = "insufficient provenance/IDs to verify separation"
		}
		return fmt.Errorf("leakage cannot be verified as absent: %s", reason)
	}
	return nil
}

func hashFileSHA256Hex(path string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	b, err := os.ReadFile(clean) // #nosec G304 -- local artifact/file selected by operator for provenance hashing
	if err != nil {
		return "", err
	}
	return twin.HashBytesSHA256(b), nil
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func durationMS(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func parseSplitMetaFlag(s string) (*twin.SplitSpec, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var v twin.SplitSpec
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func parseDatasetMetaFlag(s string) (*twin.DatasetRef, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var v twin.DatasetRef
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func parseLeakageMetaFlag(s string) (*twin.LeakageGuard, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var v twin.LeakageGuard
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// clampUint64ToInt converts n without wrapping on 32-bit platforms. Counts
// that exceed the platform's int range are saturating rather than negative.
func clampUint64ToInt(n uint64) int {
	if n > uint64(math.MaxInt) {
		return math.MaxInt
	}
	return int(n)
}
