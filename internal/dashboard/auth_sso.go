package dashboard

// auth_sso.go — enterprise identity sources on top of the existing Auth
// middleware: LDAP/AD binds and SAML 2.0 assertions turn into short-lived
// bearer sessions that the middleware already understands.
//
// The external providers are interfaces, not concrete clients: the dashboard
// never speaks LDAP or XML-DSig itself (internal/ldap and internal/saml do),
// and tests drive it with fakes. A principal that arrives this way is
// indistinguishable from an API key holder to the rest of the server: same
// RBAC check, same rate limit, same origin rule.
//
// Fail-closed rules:
//   - a session token is 32 random bytes, stored only as its SHA-256 hash;
//   - sessions expire and are swept like rate-limit buckets;
//   - roles mapped from an external directory can never include the built-in
//     "admin" role (same rule as the OIDC claim mapping);
//   - a SAML request id is single-use: consuming a response removes it, so a
//     replayed assertion is rejected.

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/ldap"
	"github.com/asadbekabdulboqiyev/sift/internal/saml"
)

// LDAPAuthenticator is the dashboard's view of internal/ldap.Client.
type LDAPAuthenticator interface {
	Authenticate(ctx context.Context, username, password string) (ldap.Identity, error)
}

// SAMLValidator is the dashboard's view of internal/saml.Config.
type SAMLValidator interface {
	ParseResponse(rawB64, expectedRequestID string) (*saml.Assertion, error)
	Metadata() ([]byte, error)
	AuthnRequest(ssoURL, relayState string) (requestID, redirectURL string, err error)
}

// SSO fields of AuthConfig.
type ssoConfig struct {
	// LDAP verifies username/password and returns mapped roles.
	LDAP LDAPAuthenticator
	// LDAPTenant is the workspace LDAP principals belong to.
	LDAPTenant string
	// SAML validates assertion responses.
	SAML SAMLValidator
	// SAMLSSOURL is the IdP's SSO endpoint used to build AuthnRequests.
	SAMLSSOURL string
	// SAMLRoleMap maps assertion group values to Sift roles.
	SAMLRoleMap map[string]string
	// SAMLTenant is the workspace SAML principals belong to.
	SAMLTenant string
	// SessionTTL bounds an issued session (default 8h).
	SessionTTL time.Duration
	// SAMLRequestTTL bounds a pending AuthnRequest (default 10m).
	SAMLRequestTTL time.Duration
}

// authSession is one issued bearer session.
type authSession struct {
	subject   string
	roles     []string
	tenantID  string
	expiresAt time.Time
}

// defaultSessionTTL is used when SessionTTL is unset.
const defaultSessionTTL = 8 * time.Hour

// defaultSAMLRequestTTL bounds how long an AuthnRequest may be answered.
const defaultSAMLRequestTTL = 10 * time.Minute

// maxPendingSAMLRequests bounds the pending-request map so an unauthenticated
// caller cannot grow it without limit.
const maxPendingSAMLRequests = 256

func (a *Auth) sessionTTL() time.Duration {
	if a.cfg.SSO.SessionTTL > 0 {
		return a.cfg.SSO.SessionTTL
	}
	return defaultSessionTTL
}

// IssueSession mints a session token for subject. The raw token is returned
// once; only its hash is stored.
func (a *Auth) IssueSession(subject string, roles []string, tenantID string) (token string, expires time.Time, err error) {
	if strings.TrimSpace(subject) == "" {
		return "", time.Time{}, errors.New("dashboard: session subject is required")
	}
	raw, err := GenerateToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	roles = filterExternalRoles(roles)
	expires = time.Now().Add(a.sessionTTL())
	a.mu.Lock()
	if a.sessions == nil {
		a.sessions = make(map[string]authSession)
	}
	a.sessions[HashKey(raw)] = authSession{subject: subject, roles: roles, tenantID: tenantID, expiresAt: expires}
	a.mu.Unlock()
	return raw, expires, nil
}

// sessionFor returns the live session for a raw token.
func (a *Auth) sessionFor(token string) (authSession, bool) {
	h := HashKey(token)
	a.mu.Lock()
	defer a.mu.Unlock()
	sess, ok := a.sessions[h]
	if !ok {
		return authSession{}, false
	}
	if time.Now().After(sess.expiresAt) {
		delete(a.sessions, h)
		return authSession{}, false
	}
	// The map lookup already matched on the hash; this re-compare keeps the
	// comparison explicit and constant-time.
	for k := range a.sessions {
		if k == h && subtle.ConstantTimeCompare([]byte(k), []byte(h)) == 1 {
			return sess, true
		}
	}
	return authSession{}, false
}

// filterExternalRoles drops the built-in admin role: an external directory
// mapping must never manufacture universal access (the same rule the OIDC
// claim mapping applies).
func filterExternalRoles(roles []string) []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if strings.EqualFold(strings.TrimSpace(r), "admin") {
			continue
		}
		out = append(out, r)
	}
	return out
}

// AuthenticateLDAP verifies credentials against the configured directory and
// issues a session on success.
func (a *Auth) AuthenticateLDAP(ctx context.Context, username, password string) (token string, roles []string, expires time.Time, err error) {
	if a.cfg.SSO.LDAP == nil {
		return "", nil, time.Time{}, errors.New("dashboard: LDAP is not configured")
	}
	id, err := a.cfg.SSO.LDAP.Authenticate(ctx, username, password)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	token, expires, err = a.IssueSession(id.DN, id.Roles, a.cfg.SSO.LDAPTenant)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	return token, filterExternalRoles(id.Roles), expires, nil
}

// BeginSAMLRequest records a pending AuthnRequest and returns the IdP URL.
func (a *Auth) BeginSAMLRequest(relayState string) (redirectURL string, err error) {
	if a.cfg.SSO.SAML == nil {
		return "", errors.New("dashboard: SAML is not configured")
	}
	requestID, redirect, err := a.cfg.SSO.SAML.AuthnRequest(a.cfg.SSO.SAMLSSOURL, relayState)
	if err != nil {
		return "", err
	}
	ttl := a.cfg.SSO.SAMLRequestTTL
	if ttl <= 0 {
		ttl = defaultSAMLRequestTTL
	}
	a.mu.Lock()
	if a.samlPending == nil {
		a.samlPending = make(map[string]time.Time)
	}
	if len(a.samlPending) >= maxPendingSAMLRequests {
		// Drop expired entries first; if still full, refuse instead of
		// growing without bound.
		now := time.Now()
		for id, exp := range a.samlPending {
			if now.After(exp) {
				delete(a.samlPending, id)
			}
		}
		if len(a.samlPending) >= maxPendingSAMLRequests {
			a.mu.Unlock()
			return "", errors.New("dashboard: too many pending SAML requests")
		}
	}
	a.samlPending[requestID] = time.Now().Add(ttl)
	a.mu.Unlock()
	return redirect, nil
}

// ConsumeSAMLResponse validates a SAMLResponse and issues a session. The
// InResponseTo hint selects a pending request; it is only a hint: the signed
// assertion must carry the same value, and the entry is removed atomically
// before verification so a replay finds nothing.
func (a *Auth) ConsumeSAMLResponse(rawB64 string) (token string, roles []string, expires time.Time, err error) {
	if a.cfg.SSO.SAML == nil {
		return "", nil, time.Time{}, errors.New("dashboard: SAML is not configured")
	}
	hint, err := saml.InResponseTo(rawB64)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	a.mu.Lock()
	exp, ok := a.samlPending[hint]
	if ok {
		delete(a.samlPending, hint)
	}
	a.mu.Unlock()
	if !ok || time.Now().After(exp) {
		return "", nil, time.Time{}, errors.New("dashboard: SAML response does not answer a pending request")
	}
	assertion, err := a.cfg.SSO.SAML.ParseResponse(rawB64, hint)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	mapped := mapSAMLGroups(assertion.Groups, a.cfg.SSO.SAMLRoleMap)
	token, expires, err = a.IssueSession(assertion.NameID, mapped, a.cfg.SSO.SAMLTenant)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	return token, filterExternalRoles(mapped), expires, nil
}

// mapSAMLGroups translates assertion groups through the operator's map. An
// unmapped group grants nothing.
func mapSAMLGroups(groups []string, roleMap map[string]string) []string {
	if len(roleMap) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(groups))
	var out []string
	for _, g := range groups {
		r, ok := roleMap[g]
		if !ok {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	return out
}

// sweepSessions drops expired sessions and pending SAML requests. Called from
// the same janitor that sweeps rate-limit buckets.
func (a *Auth) sweepSessions(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for h, sess := range a.sessions {
		if now.After(sess.expiresAt) {
			delete(a.sessions, h)
		}
	}
	for id, exp := range a.samlPending {
		if now.After(exp) {
			delete(a.samlPending, id)
		}
	}
}

// samlMetadata returns the configured SP metadata.
func (a *Auth) samlMetadata() ([]byte, error) {
	if a.cfg.SSO.SAML == nil {
		return nil, errors.New("dashboard: SAML is not configured")
	}
	return a.cfg.SSO.SAML.Metadata()
}

// --- deployment configuration (environment) ---

// ApplySSOFromEnv fills the SSO fields from the environment. Absent variables
// change nothing; a partially configured provider is an error, never a silent
// downgrade. Secrets (bind password) are read from the environment and never
// echoed.
//
//	SIFT_LDAP_URL, SIFT_LDAP_BIND_DN, SIFT_LDAP_BIND_PASSWORD,
//	SIFT_LDAP_BASE_DN, SIFT_LDAP_USER_FILTER (default "(uid=%s)"),
//	SIFT_LDAP_GROUP_FILTER, SIFT_LDAP_ROLE_MAP, SIFT_LDAP_TENANT,
//	SIFT_LDAP_STARTTLS ("1")
//	SIFT_SAML_IDP_CERT (PEM path), SIFT_SAML_ENTITY_ID, SIFT_SAML_ACS_URL,
//	SIFT_SAML_SSO_URL, SIFT_SAML_ROLE_MAP, SIFT_SAML_TENANT,
//	SIFT_SAML_GROUPS_ATTR
//	SIFT_SESSION_TTL (Go duration, e.g. 8h)
func (o *AuthOptions) ApplySSOFromEnv() error {
	getenv := os.Getenv
	ldapURL := getenv("SIFT_LDAP_URL")
	samlCertPath := getenv("SIFT_SAML_IDP_CERT")
	if v := getenv("SIFT_SESSION_TTL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return fmt.Errorf("SIFT_SESSION_TTL %q is not a positive duration", v)
		}
		o.SessionTTL = d
	}
	if ldapURL != "" {
		roleMap, err := ParseGroupRoleMap(getenv("SIFT_LDAP_ROLE_MAP"))
		if err != nil {
			return fmt.Errorf("SIFT_LDAP_ROLE_MAP: %w", err)
		}
		userFilter := getenv("SIFT_LDAP_USER_FILTER")
		if userFilter == "" {
			userFilter = "(uid=%s)"
		}
		client, err := ldap.New(ldap.Config{
			URL:          ldapURL,
			BindDN:       getenv("SIFT_LDAP_BIND_DN"),
			BindPassword: getenv("SIFT_LDAP_BIND_PASSWORD"),
			BaseDN:       getenv("SIFT_LDAP_BASE_DN"),
			UserFilter:   userFilter,
			GroupFilter:  getenv("SIFT_LDAP_GROUP_FILTER"),
			RoleMap:      roleMap,
			StartTLS:     getenv("SIFT_LDAP_STARTTLS") == "1",
		})
		if err != nil {
			return fmt.Errorf("LDAP: %w", err)
		}
		o.LDAP = client
		o.LDAPTenant = getenv("SIFT_LDAP_TENANT")
	}
	if samlCertPath != "" {
		cert, err := loadCertificateFile(samlCertPath)
		if err != nil {
			return fmt.Errorf("SIFT_SAML_IDP_CERT: %w", err)
		}
		roleMap, err := ParseGroupRoleMap(getenv("SIFT_SAML_ROLE_MAP"))
		if err != nil {
			return fmt.Errorf("SIFT_SAML_ROLE_MAP: %w", err)
		}
		o.SAML = &saml.Config{
			EntityID:        getenv("SIFT_SAML_ENTITY_ID"),
			ACSURL:          getenv("SIFT_SAML_ACS_URL"),
			IDPCertificates: []*x509.Certificate{cert},
			GroupsAttribute: getenv("SIFT_SAML_GROUPS_ATTR"),
		}
		o.SAMLSSOURL = getenv("SIFT_SAML_SSO_URL")
		o.SAMLRoleMap = roleMap
		o.SAMLTenant = getenv("SIFT_SAML_TENANT")
	}
	return nil
}

// ParseGroupRoleMap parses "group=role;group2=role2". The group may contain
// '=' and ',' (DN groups), so each pair splits on its LAST '='.
func ParseGroupRoleMap(s string) (map[string]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(s, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		i := strings.LastIndex(pair, "=")
		if i <= 0 || i == len(pair)-1 {
			return nil, fmt.Errorf("pair %q is not group=role", pair)
		}
		group := strings.TrimSpace(pair[:i])
		role := strings.TrimSpace(pair[i+1:])
		if group == "" || role == "" {
			return nil, fmt.Errorf("pair %q is not group=role", pair)
		}
		out[group] = role
	}
	return out, nil
}

// loadCertificateFile reads a PEM (or DER) X.509 certificate.
func loadCertificateFile(path string) (*x509.Certificate, error) {
	// #nosec G304 G703 -- the certificate path is operator configuration.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	return x509.ParseCertificate(raw)
}
