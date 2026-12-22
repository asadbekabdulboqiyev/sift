package mastercmd

import "testing"

// TestMasterTokenEnvFallback locks in the CI-3 residual fix: the shared token
// can be supplied through the container environment, so the deploy script no
// longer needs to put it in the master process argv. An explicit -token flag
// still takes precedence for CLI compatibility.
func TestMasterTokenEnvFallback(t *testing.T) {
	original := *token
	defer func() { *token = original }()

	t.Setenv("SIFT_MASTER_TOKEN", "env-master-secret")
	*token = ""
	if got := masterToken(); got != "env-master-secret" {
		t.Fatalf("masterToken() with empty flag = %q, want the env value", got)
	}

	*token = "explicit-flag-secret"
	if got := masterToken(); got != "explicit-flag-secret" {
		t.Fatalf("masterToken() with explicit flag = %q, want the flag value", got)
	}

	t.Setenv("SIFT_MASTER_TOKEN", "")
	*token = ""
	if got := masterToken(); got != "" {
		t.Fatalf("masterToken() with neither source = %q, want empty (auth disabled)", got)
	}
}
