// Package ldap is a small LDAPv3 client for dashboard authentication:
// simple bind, search, StartTLS and group-to-role mapping.
//
// It speaks just enough of the protocol (RFC 4511) to authenticate a user
// against Active Directory or OpenLDAP and read group membership, and nothing
// more: no schema discovery, no writes, no referrals. Requests are BER-encoded
// by hand and responses are decoded with a bounded parser, so a hostile or
// broken server cannot make the client allocate unbounded memory.
//
// The credential flow is deliberate:
//
//  1. bind as the configured service account;
//  2. search for the user and read its DN and groups;
//  3. rebind as that DN with the supplied password (this is the only step that
//     proves the password);
//  4. map group values to Sift roles through the operator's RoleMap.
//
// An empty username or password is rejected before any bind: LDAP treats a
// bind with an empty password as an *unauthenticated* bind that succeeds, so
// letting it through would authenticate everyone.
package ldap

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Sentinel errors.
var (
	ErrInvalidConfig = errors.New("ldap: invalid config")
	ErrInvalidCreds  = errors.New("ldap: invalid credentials")
	ErrNoUser        = errors.New("ldap: user not found")
	ErrAmbiguousUser = errors.New("ldap: user filter matched more than one entry")
)

// maxMessage bounds one LDAP message (16 MiB is far above any auth reply).
const maxMessage = 16 << 20

// Config describes how to reach the directory and find users.
type Config struct {
	// URL is ldap://host:389 or ldaps://host:636.
	URL string
	// BindDN and BindPassword are the service account used for the search.
	BindDN       string
	BindPassword string
	// BaseDN is the search base.
	BaseDN string
	// UserFilter is applied with the escaped username, e.g.
	// "(uid=%s)" or "(sAMAccountName=%s)". It must contain exactly one %s.
	UserFilter string
	// GroupFilter, when set, is applied with the escaped user DN to find
	// groups: "(member=%s)". When empty, groups are read from GroupAttr on
	// the user entry.
	GroupFilter string
	// GroupAttr is the attribute read from the user entry when GroupFilter
	// is empty. Defaults to "memberOf".
	GroupAttr string
	// RoleMap maps a directory group to a Sift role. A group matches by its
	// full value or by the CN part of its DN.
	RoleMap map[string]string
	// StartTLS upgrades a plain ldap:// connection (RFC 4511 §4.14).
	StartTLS bool
	// TLSConfig is used for ldaps:// and StartTLS. It must not be nil-insecure:
	// the caller decides about verification explicitly.
	TLSConfig *tls.Config
	// Timeout bounds dial and each operation. Defaults to 10s.
	Timeout time.Duration
	// Dial overrides the dialer in tests.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// Identity is the result of a successful authentication.
type Identity struct {
	DN     string
	Groups []string
	Roles  []string
}

// Client is a validated Config.
type Client struct{ cfg Config }

// New validates cfg and returns the client.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return nil, fmt.Errorf("%w: URL must be ldap:// or ldaps://<host>:<port>", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.BaseDN) == "" {
		return nil, fmt.Errorf("%w: BaseDN is required", ErrInvalidConfig)
	}
	if strings.Count(cfg.UserFilter, "%s") != 1 {
		return nil, fmt.Errorf("%w: UserFilter must contain exactly one %%s", ErrInvalidConfig)
	}
	if cfg.GroupAttr == "" {
		cfg.GroupAttr = "memberOf"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: cfg.Timeout}
		cfg.Dial = d.DialContext
	}
	if cfg.TLSConfig == nil {
		cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &Client{cfg: cfg}, nil
}

// Config returns the normalized configuration.
func (c *Client) Config() Config { return c.cfg }

// EscapeFilter escapes a value for use inside an LDAP filter (RFC 4515).
func EscapeFilter(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\5c`)
		case '*':
			b.WriteString(`\2a`)
		case '(':
			b.WriteString(`\28`)
		case ')':
			b.WriteString(`\29`)
		case 0:
			b.WriteString(`\00`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// conn is one LDAP connection with a message-id counter.
type conn struct {
	nc  net.Conn
	br  *bufio.Reader
	msg int
}

func (c *conn) nextID() int {
	c.msg++
	return c.msg
}

// Authenticate verifies username/password and returns the mapped roles.
func (c *Client) Authenticate(ctx context.Context, username, password string) (Identity, error) {
	if strings.TrimSpace(username) == "" || password == "" {
		return Identity{}, ErrInvalidCreds
	}
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(c.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	u, _ := url.Parse(c.cfg.URL)
	nc, err := c.cfg.Dial(ctx, "tcp", u.Host)
	if err != nil {
		return Identity{}, fmt.Errorf("ldap: dial: %w", err)
	}
	defer func() { _ = nc.Close() }()
	_ = nc.SetDeadline(deadline)

	if u.Scheme == "ldaps" {
		tc := tls.Client(nc, c.cfg.TLSConfig)
		if err := tc.HandshakeContext(ctx); err != nil {
			return Identity{}, fmt.Errorf("ldap: tls handshake: %w", err)
		}
		nc = tc
	}
	cn := &conn{nc: nc, br: newBufReader(nc)}

	if u.Scheme == "ldap" && c.cfg.StartTLS {
		if err := cn.startTLS(ctx, c.cfg.TLSConfig); err != nil {
			return Identity{}, err
		}
	}

	// 1. Service bind (anonymous when BindDN is empty).
	if err := cn.bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		return Identity{}, fmt.Errorf("ldap: service bind: %w", err)
	}

	// 2. Search the user.
	userDN, groups, err := cn.searchUser(c.cfg.BaseDN, fmt.Sprintf(c.cfg.UserFilter, EscapeFilter(username)), c.cfg.GroupAttr)
	if err != nil {
		return Identity{}, err
	}

	// 3. Rebind as the user: the only step that proves the password.
	if err := cn.bind(userDN, password); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidCreds, err)
	}
	_ = cn.unbind()

	// 4. Group lookup (service account again when a GroupFilter is used).
	if c.cfg.GroupFilter != "" {
		g, err := c.searchGroups(ctx, userDN)
		if err != nil {
			return Identity{}, err
		}
		groups = g
	}

	return Identity{DN: userDN, Groups: groups, Roles: mapRoles(groups, c.cfg.RoleMap)}, nil
}

// searchGroups opens a fresh connection, binds the service account and runs
// the group filter for userDN.
func (c *Client) searchGroups(ctx context.Context, userDN string) ([]string, error) {
	u, _ := url.Parse(c.cfg.URL)
	nc, err := c.cfg.Dial(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("ldap: dial: %w", err)
	}
	defer func() { _ = nc.Close() }()
	_ = nc.SetDeadline(time.Now().Add(c.cfg.Timeout))
	if u.Scheme == "ldaps" {
		tc := tls.Client(nc, c.cfg.TLSConfig)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("ldap: tls handshake: %w", err)
		}
		nc = tc
	}
	cn := &conn{nc: nc, br: newBufReader(nc)}
	if u.Scheme == "ldap" && c.cfg.StartTLS {
		if err := cn.startTLS(ctx, c.cfg.TLSConfig); err != nil {
			return nil, err
		}
	}
	if err := cn.bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		return nil, fmt.Errorf("ldap: service bind: %w", err)
	}
	defer func() { _ = cn.unbind() }()
	return cn.searchGroups(c.cfg.BaseDN, fmt.Sprintf(c.cfg.GroupFilter, EscapeFilter(userDN)), "cn")
}

// mapRoles converts directory groups to roles through the operator's map.
// Exact group values win; otherwise the CN of a DN group is matched. Unmapped
// groups grant nothing (fail closed).
func mapRoles(groups []string, roleMap map[string]string) []string {
	if len(roleMap) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var roles []string
	add := func(r string) {
		if r == "" {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		roles = append(roles, r)
	}
	for _, g := range groups {
		if r, ok := roleMap[g]; ok {
			add(r)
			continue
		}
		if cn := firstRDNValue(g); cn != "" {
			add(roleMap[cn])
		}
	}
	return roles
}

// firstRDNValue returns the value of the first RDN ("CN=admins,OU=x" -> "admins").
func firstRDNValue(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, v, ok := strings.Cut(first, "=")
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

// servicePassword is never logged: configs are printed with it redacted.
func (c Config) String() string {
	return fmt.Sprintf("ldap.Config{URL:%q BaseDN:%q BindDN:%q BindPassword:<redacted>}",
		c.URL, c.BaseDN, c.BindDN)
}
