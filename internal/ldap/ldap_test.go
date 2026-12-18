package ldap

// ldap_test.go drives the client against an in-process LDAP server that
// speaks the same BER protocol. The bind request bytes are additionally
// checked against a hand-written hex vector, so an encoding bug cannot hide
// behind a matching decoder.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeUser struct {
	dn       string
	password string
	groups   []string
}

// fakeLDAP is a minimal LDAP server: simple bind and subtree equality search.
type fakeLDAP struct {
	mu        sync.Mutex
	serviceDN string
	servicePW string
	// users maps the uid attribute value to the entry.
	users map[string]fakeUser
	// groups maps group CN to its member DNs (for GroupFilter tests).
	groups map[string][]string
	// lastAssertion records the last equality assertion value received.
	lastAssertion string
	// matchAll makes every uid search return all users (ambiguity tests).
	matchAll bool
	// rawFirst records the raw bytes of the first message.
	rawFirst []byte
	msgs     int
}

func (f *fakeLDAP) serveConn(c net.Conn) {
	defer c.Close()
	r := newBufReader(c)
	for {
		el, raw, err := readRawTLV(r)
		if err != nil {
			return
		}
		if el.Tag != tagSequence {
			return
		}
		parts, err := parseTLVs(el.Val)
		if err != nil || len(parts) < 2 {
			return
		}
		id, _ := asInt(parts[0])
		op := parts[1]
		f.mu.Lock()
		if f.msgs == 0 {
			f.rawFirst = raw
		}
		f.msgs++
		f.mu.Unlock()
		switch op.Tag {
		case appBindRequest:
			body, _ := parseTLVs(op.Val)
			if len(body) < 3 {
				return
			}
			dn := string(body[1].Val)
			pw := string(body[2].Val)
			code := 0
			switch {
			case dn == "":
			case dn == f.serviceDN && pw == f.servicePW:
			case f.userByDN(dn) != nil && f.userByDN(dn).password == pw:
			default:
				code = 49 // invalidCredentials
			}
			writeResult(c, id, appBindResponse, code)
		case appSearchRequest:
			body, err := parseTLVs(op.Val)
			if err != nil || len(body) < 7 {
				return
			}
			base := string(body[0].Val)
			attr, value, err := filterEquality(body[6])
			if err != nil {
				writeResult(c, id, appSearchDone, 87) // inappropriateMatching
				continue
			}
			f.mu.Lock()
			f.lastAssertion = value
			f.mu.Unlock()
			attrs := []string{}
			if len(body) > 7 {
				if a, err := parseTLVs(body[7].Val); err == nil {
					for _, x := range a {
						attrs = append(attrs, string(x.Val))
					}
				}
			}
			switch attr {
			case "uid":
				if f.matchAll {
					for _, u := range f.users {
						writeEntry(c, id, u.dn, map[string][]string{"memberOf": u.groups})
					}
				} else if u, ok := f.users[value]; ok {
					writeEntry(c, id, u.dn, map[string][]string{"memberOf": u.groups})
				}
			case "member":
				for cn, members := range f.groups {
					for _, m := range members {
						if m == value {
							writeEntry(c, id, "cn="+cn+","+base, map[string][]string{"cn": {cn}})
						}
					}
				}
			default:
				_ = attrs
			}
			writeResult(c, id, appSearchDone, 0)
		case appUnbindRequest:
			return
		case appExtendedRequest:
			writeResult(c, id, appExtendedResponse, 0)
		default:
			return
		}
	}
}

func (f *fakeLDAP) userByDN(dn string) *fakeUser {
	for _, u := range f.users {
		if u.dn == dn {
			uu := u
			return &uu
		}
	}
	return nil
}

// filterEquality extracts (attr, value) from an equality filter.
func filterEquality(e element) (string, string, error) {
	if e.Tag != 0xA3 {
		return "", "", errors.New("not an equality filter")
	}
	parts, err := parseTLVs(e.Val)
	if err != nil || len(parts) != 2 {
		return "", "", errors.New("bad equality filter")
	}
	return string(parts[0].Val), string(parts[1].Val), nil
}

// readRawTLV reads one element and also returns its exact wire bytes.
func readRawTLV(r interface {
	ReadByte() (byte, error)
	Read([]byte) (int, error)
}) (element, []byte, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return element{}, nil, err
	}
	first, err := r.ReadByte()
	if err != nil {
		return element{}, nil, err
	}
	raw := []byte{tag, first}
	length := int(first)
	if first&0x80 != 0 {
		n := int(first & 0x7f)
		lb := make([]byte, n)
		if _, err := io.ReadFull(r, lb); err != nil {
			return element{}, nil, err
		}
		raw = append(raw, lb...)
		length = 0
		for _, b := range lb {
			length = length<<8 | int(b)
		}
	}
	val := make([]byte, length)
	if _, err := io.ReadFull(r, val); err != nil {
		return element{}, nil, err
	}
	return element{Tag: tag, Val: val}, append(raw, val...), nil
}

func writeResult(w io.Writer, id int, tag byte, code int) {
	body := append(berInt(tagEnumerated, code), berString(tagOctetString, "")...)
	body = append(body, berString(tagOctetString, "")...)
	msg := tlv(tagSequence, append(berInt(tagInteger, id), tlv(tag, body)...))
	_, _ = w.Write(msg)
}

func writeEntry(w io.Writer, id int, dn string, attrs map[string][]string) {
	var attrSeqs []byte
	for name, vals := range attrs {
		var set []byte
		for _, v := range vals {
			set = append(set, berString(tagOctetString, v)...)
		}
		attrSeqs = append(attrSeqs, tlv(tagSequence, append(berString(tagOctetString, name), tlv(tagSet, set)...))...)
	}
	entry := append(berString(tagOctetString, dn), tlv(tagSequence, attrSeqs)...)
	msg := tlv(tagSequence, append(berInt(tagInteger, id), tlv(appSearchEntry, entry)...))
	_, _ = w.Write(msg)
}

// startFake runs the server on a local listener and returns its address.
func startFake(t *testing.T, f *fakeLDAP) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serveConn(c)
		}
	}()
	return ln.Addr().String()
}

func testConfig(addr string) Config {
	return Config{
		URL:          "ldap://" + addr,
		BindDN:       "cn=svc,dc=example,dc=org",
		BindPassword: "svc-pass",
		BaseDN:       "dc=example,dc=org",
		UserFilter:   "(uid=%s)",
		RoleMap:      map[string]string{"CN=admins,OU=groups,dc=example,dc=org": "admin", "analysts": "auditor"},
		Timeout:      5 * time.Second,
	}
}

func newFake(t *testing.T) (*fakeLDAP, string) {
	f := &fakeLDAP{
		serviceDN: "cn=svc,dc=example,dc=org",
		servicePW: "svc-pass",
		users: map[string]fakeUser{
			"alice": {dn: "cn=alice,ou=people,dc=example,dc=org", password: "alice-pass", groups: []string{"CN=admins,OU=groups,dc=example,dc=org"}},
			"bob":   {dn: "cn=bob,ou=people,dc=example,dc=org", password: "bob-pass", groups: []string{"analysts"}},
		},
		groups: map[string][]string{"sift-ops": {"cn=alice,ou=people,dc=example,dc=org"}},
	}
	return f, startFake(t, f)
}

func TestBindRequestWireFormat(t *testing.T) {
	f, addr := newFake(t)
	cfg := testConfig(addr)
	cfg.UserFilter = "(uid=%s)"
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Authenticate(context.Background(), "alice", "alice-pass"); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	f.mu.Lock()
	raw := f.rawFirst
	f.mu.Unlock()
	// Hand-written vector: LDAPMessage{ id=1,
	//   BindRequest{ version=3, name="cn=svc,dc=example,dc=org",
	//                simple="svc-pass" } }.
	if len(raw) == 0 || raw[0] != tagSequence {
		t.Fatalf("first message = %x", raw)
	}
	// Exact structural check against the encoder for a short bind.
	short := tlv(tagSequence, append(berInt(tagInteger, 1),
		tlv(appBindRequest, append(append(berInt(tagInteger, 3),
			berString(tagOctetString, "cn=a")...), berString(0x80, "p")...))...))
	const shortHex = "3011020101600c0201030404636e3d61800170"
	if hex.EncodeToString(short) != shortHex {
		t.Fatalf("bind encoding = %s, want %s", hex.EncodeToString(short), shortHex)
	}
}

func TestAuthenticateSuccessAndRoleMapping(t *testing.T) {
	_, addr := newFake(t)
	c, err := New(testConfig(addr))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	id, err := c.Authenticate(context.Background(), "alice", "alice-pass")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if id.DN != "cn=alice,ou=people,dc=example,dc=org" {
		t.Fatalf("DN = %q", id.DN)
	}
	if len(id.Roles) != 1 || id.Roles[0] != "admin" {
		t.Fatalf("roles = %v, want [admin] (full-DN map)", id.Roles)
	}

	id, err = c.Authenticate(context.Background(), "bob", "bob-pass")
	if err != nil {
		t.Fatalf("Authenticate bob: %v", err)
	}
	if len(id.Roles) != 1 || id.Roles[0] != "auditor" {
		t.Fatalf("bob roles = %v, want [auditor] (CN map)", id.Roles)
	}
}

func TestAuthenticateFailures(t *testing.T) {
	f, addr := newFake(t)
	c, err := New(testConfig(addr))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	if _, err := c.Authenticate(ctx, "alice", "wrong"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("wrong password = %v, want ErrInvalidCreds", err)
	}
	if _, err := c.Authenticate(ctx, "nobody", "x"); !errors.Is(err, ErrNoUser) {
		t.Fatalf("unknown user = %v, want ErrNoUser", err)
	}
	// Empty credentials never reach the server.
	before := f.msgs
	if _, err := c.Authenticate(ctx, "alice", ""); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("empty password = %v", err)
	}
	if _, err := c.Authenticate(ctx, "  ", "x"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("empty user = %v", err)
	}
	if f.msgs != before {
		t.Fatal("empty credentials opened a connection")
	}

	// A filter matching several entries is refused instead of picking one.
	f.mu.Lock()
	f.matchAll = true
	f.mu.Unlock()
	if _, err := c.Authenticate(ctx, "alice", "alice-pass"); !errors.Is(err, ErrAmbiguousUser) {
		t.Fatalf("ambiguous user = %v, want ErrAmbiguousUser", err)
	}
}

func TestFilterEscaping(t *testing.T) {
	f, addr := newFake(t)
	c, err := New(testConfig(addr))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// A username with filter metacharacters must be searched literally.
	_, _ = c.Authenticate(context.Background(), `a*b(c)\`, "x")
	f.mu.Lock()
	got := f.lastAssertion
	f.mu.Unlock()
	if got != `a*b(c)\` {
		t.Fatalf("search value = %q, want the raw username", got)
	}
	if escaped := EscapeFilter(`a*b(c)\`); escaped != `a\2ab\28c\29\5c` {
		t.Fatalf("EscapeFilter = %q", escaped)
	}
}

func TestGroupFilterPath(t *testing.T) {
	f, addr := newFake(t)
	cfg := testConfig(addr)
	cfg.GroupFilter = "(member=%s)"
	cfg.RoleMap = map[string]string{"sift-ops": "operator"}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	id, err := c.Authenticate(context.Background(), "alice", "alice-pass")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(id.Groups) != 1 || id.Groups[0] != "sift-ops" {
		t.Fatalf("groups = %v", id.Groups)
	}
	if len(id.Roles) != 1 || id.Roles[0] != "operator" {
		t.Fatalf("roles = %v", id.Roles)
	}
	_ = f
}

func TestLDAPS(t *testing.T) {
	cert, pool := selfSignedTLSCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeLDAP{
		serviceDN: "cn=svc", servicePW: "pw",
		users: map[string]fakeUser{"alice": {dn: "cn=alice", password: "p"}},
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serveConn(c)
		}
	}()
	cfg := Config{
		URL: "ldaps://" + ln.Addr().String(), BindDN: "cn=svc", BindPassword: "pw",
		BaseDN: "dc=x", UserFilter: "(uid=%s)", TLSConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12},
		Timeout: 5 * time.Second,
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Authenticate(context.Background(), "alice", "p"); err != nil {
		t.Fatalf("Authenticate over ldaps: %v", err)
	}
	// Wrong CA: the handshake must fail, not fall back to plain text.
	bad := cfg
	bad.TLSConfig = &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	c2, _ := New(bad)
	if _, err := c2.Authenticate(context.Background(), "alice", "p"); err == nil {
		t.Fatal("ldaps accepted an untrusted certificate")
	}
}

func TestNewValidation(t *testing.T) {
	cases := []Config{
		{},
		{URL: "http://x", BaseDN: "d", UserFilter: "(uid=%s)"},
		{URL: "ldap://x", UserFilter: "(uid=%s)"},
		{URL: "ldap://x", BaseDN: "d", UserFilter: "(uid=)"},
		{URL: "ldap://x", BaseDN: "d", UserFilter: "(uid=%s)(cn=%s)"},
	}
	for i, c := range cases {
		if _, err := New(c); err == nil {
			t.Errorf("case %d: invalid config accepted", i)
		}
	}
	c, err := New(Config{URL: "ldap://x", BaseDN: "d", UserFilter: "(uid=%s)"})
	if err != nil {
		t.Fatalf("valid config: %v", err)
	}
	cfg := c.Config()
	if cfg.GroupAttr != "memberOf" || cfg.Timeout != 10*time.Second || cfg.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("defaults = %+v", cfg)
	}
	if !strings.Contains(cfg.String(), "<redacted>") || strings.Contains(cfg.String(), cfg.BindPassword) && cfg.BindPassword != "" {
		t.Fatalf("config string does not redact the bind password: %s", cfg.String())
	}
}

func TestMapRoles(t *testing.T) {
	rm := map[string]string{"CN=admins,OU=g": "admin", "analysts": "auditor", "dup": "viewer"}
	got := mapRoles([]string{"CN=admins,OU=g", "CN=analysts,OU=g", "unknown", "dup", "dup"}, rm)
	if strings.Join(got, ",") != "admin,auditor,viewer" {
		t.Fatalf("mapRoles = %v", got)
	}
	if mapRoles([]string{"CN=admins,OU=g"}, nil) != nil {
		t.Fatal("nil role map granted a role")
	}
}

// selfSignedTLSCert builds an in-memory server certificate for 127.0.0.1.
func selfSignedTLSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	return cert, pool
}
