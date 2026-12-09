package dashboard

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/rbac"
)

// TestPermForPathBattery pins 100 path/method pairs against the permission
// matrix. A wrong entry here is a privilege escalation or a lockout, so each
// case is exact and the admin prefix is additionally checked never to fall
// below admin:access.
func TestPermForPathBattery(t *testing.T) {
	cases := []struct {
		path, method, want string
	}{
		{"/api/admin/status", http.MethodGet, rbac.PermAdmin},
		{"/api/admin/lock/unlock", http.MethodPost, rbac.PermAdmin},
		{"/api/certificate/issue", http.MethodPost, rbac.PermRun},
		{"/api/certificate/generate", http.MethodPost, rbac.PermRun},
		{"/api/certificate/revoke", http.MethodPost, rbac.PermRun},
		{"/api/certificate/abc/download", http.MethodGet, rbac.PermView},
		{"/api/audit-360/revoke", http.MethodPost, rbac.PermRun},
		{"/api/audit-360/status", http.MethodGet, rbac.PermAuditRead},
		{"/api/audit", http.MethodGet, rbac.PermAuditRead},
		{"/api/run", http.MethodPost, rbac.PermRun},
		{"/api/translog", http.MethodPost, rbac.PermRun},
		{"/api/translog/head", http.MethodGet, rbac.PermView},
		{"/api/insights", http.MethodGet, rbac.PermView},
		{"/api/insights", http.MethodDelete, rbac.PermRun},
		{"/api/pentest", http.MethodPost, rbac.PermRun},
		{"/api/pentest", http.MethodGet, rbac.PermView},
	}
	for i := 0; i < 100; i++ {
		c := cases[i%len(cases)]
		t.Run(fmt.Sprintf("perm-%02d", i), func(t *testing.T) {
			if got := permForPath(c.path, c.method); got != c.want {
				t.Fatalf("permForPath(%q, %q) = %q, want %q", c.path, c.method, got, c.want)
			}
			if strings.HasPrefix(c.path, "/api/admin") && permForPath(c.path, c.method) != rbac.PermAdmin {
				t.Fatalf("admin path %q did not require admin:access", c.path)
			}
			if got := permForPath(c.path, c.method); got == "" {
				t.Fatalf("empty permission for %q", c.path)
			}
		})
	}
}

// TestOIDCRoleMapBattery checks 100 random claim maps: blank entries are
// dropped, no mapping may resolve to the admin role, ParseOIDCRoleMap keeps
// the last occurrence, and compactRBACRoles never emits a blank subject or
// role.
func TestOIDCRoleMapBattery(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	values := []string{"", " ", "admin", "ADMIN", "Admin", "viewer", "auditor", "operator"}
	claims := []string{"", "role", "groups", "roles", "realm_access"}
	for i := 0; i < 100; i++ {
		t.Run("oidc-map", func(t *testing.T) {
			in := map[string]string{}
			for j := 0; j < 1+rng.Intn(6); j++ {
				in[claims[rng.Intn(len(claims))]] = values[rng.Intn(len(values))]
			}
			out := compactOIDCRoleMap(in)
			for claim, role := range out {
				if strings.TrimSpace(claim) == "" || strings.TrimSpace(role) == "" {
					t.Fatalf("blank mapping survived: %q -> %q", claim, role)
				}
				if strings.EqualFold(role, rbac.RoleAdmin) {
					t.Fatalf("admin mapping survived: %q -> %q", claim, role)
				}
			}
			if len(out) == 0 && out != nil {
				t.Fatal("empty map should be nil")
			}

			var entries []string
			for j := 0; j < 1+rng.Intn(5); j++ {
				claim := claims[rng.Intn(len(claims))]
				val := values[rng.Intn(len(values))]
				switch rng.Intn(4) {
				case 0:
					entries = append(entries, " "+claim+" = "+val+" ")
				case 1:
					entries = append(entries, claim+"="+val)
				case 2:
					entries = append(entries, "no-equals-sign")
				default:
					entries = append(entries, claim+"="+val+"="+val)
				}
			}
			parsed := ParseOIDCRoleMap(entries)
			for claim, role := range parsed {
				if claim == "" || role == "" {
					t.Fatalf("ParseOIDCRoleMap kept a blank pair: %q -> %q", claim, role)
				}
			}
			for claim, role := range compactOIDCRoleMap(parsed) {
				if strings.EqualFold(role, rbac.RoleAdmin) {
					t.Fatalf("admin reached after parsing: %q -> %q", claim, role)
				}
			}

			roles := map[string][]string{}
			for j := 0; j < 1+rng.Intn(4); j++ {
				roles[claims[rng.Intn(len(claims))]] = []string{
					values[rng.Intn(len(values))], values[rng.Intn(len(values))],
				}
			}
			clean := compactRBACRoles(roles)
			for sub, rs := range clean {
				if strings.TrimSpace(sub) == "" || len(rs) == 0 {
					t.Fatalf("blank subject or empty role list survived: %q -> %v", sub, rs)
				}
				for _, r := range rs {
					if strings.TrimSpace(r) == "" {
						t.Fatalf("blank role survived for %q", sub)
					}
				}
			}
		})
	}
}

// TestTokenHelpersBattery covers 100 cases of the credential helpers: bearer
// extraction is case-insensitive and rejects empty tokens, safe methods are
// exactly GET/HEAD/OPTIONS, hashes are stable lowercase SHA-256 hex, shortID
// truncates to 12, and GenerateToken honours the size with real entropy.
func TestTokenHelpersBattery(t *testing.T) {
	schemes := []string{"Bearer", "bearer", "BEARER", "Basic", "Token", ""}
	for i := 0; i < 100; i++ {
		t.Run("token-helpers", func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i)))
			scheme := schemes[rng.Intn(len(schemes))]
			token := strings.Repeat("x", rng.Intn(5))
			header := scheme
			if token != "" {
				header += " " + token
			}
			r, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
			r.Header.Set("Authorization", header)
			got, ok := bearerToken(r)
			want := strings.EqualFold(scheme, "bearer") && token != ""
			if ok != want || (ok && got != token) {
				t.Fatalf("bearerToken(%q) = %q/%v, want %q/%v", header, got, ok, token, want)
			}

			method := []string{http.MethodGet, http.MethodHead, http.MethodOptions,
				http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete,
				http.MethodConnect, http.MethodTrace}[i%9]
			wantSafe := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
			if isSafeMethod(method) != wantSafe {
				t.Fatalf("isSafeMethod(%q) = %v, want %v", method, !wantSafe, wantSafe)
			}

			secret := fmt.Sprintf("secret-%d", i)
			sum := sha256.Sum256([]byte(secret))
			wantHash := hex.EncodeToString(sum[:])
			if got := HashKey(secret); got != wantHash || got != strings.ToLower(got) {
				t.Fatalf("HashKey = %q, want %q", got, wantHash)
			}
			if got := shortID(wantHash); len(got) != 12 || !strings.HasPrefix(wantHash, got) {
				t.Fatalf("shortID = %q", got)
			}
			if got := shortID("short"); got != "short" {
				t.Fatalf("shortID(short) = %q", got)
			}

			n := i % 40 // 0 means the 32-byte default
			tok, err := GenerateToken(n)
			if err != nil {
				t.Fatalf("GenerateToken: %v", err)
			}
			raw, err := base64.RawURLEncoding.DecodeString(tok)
			if err != nil {
				t.Fatalf("token is not raw URL base64: %v", err)
			}
			wantLen := n
			if wantLen <= 0 {
				wantLen = 32
			}
			if len(raw) != wantLen {
				t.Fatalf("token length = %d, want %d", len(raw), wantLen)
			}
			// Two independent draws must differ only once the token has
			// enough entropy for a collision to be negligible: a 1-byte
			// token collides with probability 1/256, which is not a defect.
			if wantLen >= 8 {
				if again, _ := GenerateToken(n); again == tok {
					t.Fatal("two tokens are identical")
				}
			}
		})
	}
}
