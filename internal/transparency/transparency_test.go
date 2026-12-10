package transparency

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

func TestFromEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_TRANSPARENCY", "true")
	t.Setenv("SIFT_TRANSPARENCY_REQUIRE", "1")
	t.Setenv("SIFT_TRANSPARENCY_WITNESS", "1")

	c := FromEnv()
	if !c.Enabled || !c.Require || !c.Witness {
		t.Fatalf("config = %+v", c)
	}
	if c.LogDir != home {
		t.Errorf("log dir = %q, want %q", c.LogDir, home)
	}
	if c.WitnessDir != filepath.Join(home, "witness") {
		t.Errorf("witness dir = %q", c.WitnessDir)
	}
}

func TestAnchorDisabledIsNoop(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	c := FromEnv()
	idx, _, did, err := c.Anchor("certificate", "c1", []byte("x"))
	if err != nil || did || idx != -1 {
		t.Fatalf("idx=%d did=%v err=%v", idx, did, err)
	}
	if _, err := os.Stat(filepath.Join(c.LogDir, "translog.jsonl")); !os.IsNotExist(err) {
		t.Fatal("disabled anchoring created a log")
	}
}

func TestCheckNeverCreatesLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	c := FromEnv()
	st, err := c.Check([]byte("x"))
	if err != nil || st.Present {
		t.Fatalf("status=%+v err=%v", st, err)
	}
	if _, err := os.Stat(filepath.Join(home, "translog.jsonl")); !os.IsNotExist(err) {
		t.Fatal("Check created a log as a side effect")
	}
	if got := st.Describe(); got != "no transparency log on this machine" {
		t.Errorf("describe = %q", got)
	}
}

func TestAnchorAndCheck(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	c := FromEnv()
	c.Enabled = true
	artifact := []byte(`canonical payload`)

	idx, a, did, err := c.Anchor("certificate", "c1", artifact)
	if err != nil || !did {
		t.Fatalf("anchor: %v", err)
	}
	if idx != 0 || !a.Matches(artifact) {
		t.Fatalf("idx=%d anchor=%+v", idx, a)
	}

	st, err := c.Check(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present || !st.Anchored || !st.Verified || st.Index != 0 || st.TreeSize != 1 {
		t.Fatalf("status = %+v", st)
	}
	if !c.OK(st) {
		t.Error("non-required policy rejected a verified anchor")
	}

	other, err := c.Check([]byte("different"))
	if err != nil || other.Anchored {
		t.Fatalf("other = %+v err=%v", other, err)
	}
	c.Require = true
	if c.OK(other) {
		t.Error("required policy accepted an unanchored artifact")
	}
	if !c.OK(st) {
		t.Error("required policy rejected a verified anchor")
	}
}

func TestCosign(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	c := FromEnv()
	c.Enabled = true
	if _, _, _, err := c.Anchor("artifact", "a", []byte("one")); err != nil {
		t.Fatal(err)
	}

	// Witness disabled: nothing happens.
	if _, ok, err := c.Cosign(); ok || err != nil {
		t.Fatalf("cosign with witness off: ok=%v err=%v", ok, err)
	}

	c.Witness = true
	cosig, ok, err := c.Cosign()
	if err != nil || !ok {
		t.Fatalf("cosign: ok=%v err=%v", ok, err)
	}
	if err := translog.VerifyCosignature(cosig); err != nil {
		t.Fatalf("cosignature: %v", err)
	}

	// Grow the log and cosign again: this exercises the consistency path.
	if _, _, _, err := c.Anchor("artifact", "b", []byte("two")); err != nil {
		t.Fatal(err)
	}
	cosig2, ok, err := c.Cosign()
	if err != nil || !ok {
		t.Fatalf("cosign 2: ok=%v err=%v", ok, err)
	}
	if cosig2.TreeSize != 2 {
		t.Fatalf("cosigned size = %d, want 2", cosig2.TreeSize)
	}
}

func TestBundleExportsOfflineProof(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	c := FromEnv()
	c.Enabled = true
	artifact := []byte(`canonical payload`)

	idx, _, did, err := c.Anchor("certificate", "c1", artifact)
	if err != nil || !did {
		t.Fatalf("anchor: did=%v err=%v", did, err)
	}
	b, err := c.Bundle(idx)
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	l, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := translog.VerifyBundle(b, artifact, l.PublicKey(), nil, false); err != nil {
		t.Fatalf("bundle does not verify offline: %v", err)
	}
	if err := translog.VerifyBundle(b, []byte("tampered"), l.PublicKey(), nil, false); err == nil {
		t.Fatal("bundle verified an artifact it does not contain")
	}
}

func TestBundleCarriesWitnessCosignature(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	c := FromEnv()
	c.Enabled = true
	c.Witness = true
	artifact := []byte("payload")
	if _, _, _, err := c.Anchor("artifact", "a", artifact); err != nil {
		t.Fatal(err)
	}

	b, err := c.Bundle(0)
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	if !b.Witnessed() {
		t.Fatal("witness enabled, but the bundle carries no cosignature")
	}
	l, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	w, err := translog.OpenWitness(c.WitnessDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := translog.VerifyBundle(b, artifact, l.PublicKey(), w.PublicKey(), true); err != nil {
		t.Fatalf("witnessed bundle does not verify: %v", err)
	}
}

func TestEmbedFindsNewestAnchor(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	c := FromEnv()
	c.Enabled = true
	artifact := []byte("payload")

	// Empty artifact: quiet no-op.
	if _, ok, err := c.Embed(nil); ok || err != nil {
		t.Fatalf("empty artifact: ok=%v err=%v", ok, err)
	}
	// No log on this machine yet: quiet no-op, and it must not create one.
	if _, ok, err := c.Embed(artifact); ok || err != nil {
		t.Fatalf("no log: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(c.LogDir, "translog.jsonl")); !os.IsNotExist(err) {
		t.Fatal("Embed created a log as a side effect")
	}

	// Two anchors for the same artifact: the newest one must be exported.
	if _, _, _, err := c.Anchor("artifact", "first", artifact); err != nil {
		t.Fatal(err)
	}
	idx, _, _, err := c.Anchor("artifact", "second", artifact)
	if err != nil {
		t.Fatal(err)
	}
	b, ok, err := c.Embed(artifact)
	if err != nil || !ok {
		t.Fatalf("embed: ok=%v err=%v", ok, err)
	}
	if b.LeafIndex != idx {
		t.Fatalf("embedded leaf %d, want the newest %d", b.LeafIndex, idx)
	}
	l, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := translog.VerifyBundle(b, artifact, l.PublicKey(), nil, false); err != nil {
		t.Fatalf("embedded bundle does not verify: %v", err)
	}
}

func TestStatusDescribe(t *testing.T) {
	cases := []struct {
		name string
		st   Status
		want string
	}{
		{"no log", Status{}, "no transparency log on this machine"},
		{"verified", Status{Present: true, Anchored: true, Verified: true, Index: 3, TreeSize: 9},
			"LOGGED at leaf 3 (tree size 9, inclusion verified)"},
		{"bad proof", Status{Present: true, Anchored: true},
			"anchored at leaf 0 but the inclusion proof does NOT verify"},
		{"not anchored", Status{Present: true},
			"not anchored in the transparency log"},
	}
	for _, tc := range cases {
		if got := tc.st.Describe(); got != tc.want {
			t.Errorf("%s: describe = %q, want %q", tc.name, got, tc.want)
		}
	}
}
