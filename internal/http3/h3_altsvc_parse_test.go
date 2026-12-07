package http3

import "testing"

// TestParseAltSvcH3Port pins advertised-port extraction: the port comes from
// the Alt-Svc authority, the host part is ignored (callers keep dialing the
// validated target host), and unparseable values degrade to port 0.
func TestParseAltSvcH3Port(t *testing.T) {
	cases := []struct {
		line     string
		wantOK   bool
		wantPort int
	}{
		{`Alt-Svc: h3=":443"; ma=86400`, true, 443},
		{`Alt-Svc: h3="example.com:8443"; ma=60`, true, 8443},
		{`Alt-Svc: h3-29=":9443"`, true, 9443},
		{`Alt-Svc: h3=":443", h2=":443"`, true, 443},
		{`alt-svc: H3=":18443"`, true, 18443},
		{`Alt-Svc: h3=":notaport"`, true, 0},
		{`Alt-Svc: h3=":0"`, true, 0},
		{`Alt-Svc: h3=":99999"`, true, 0},
		{`Alt-Svc: h2=":443"`, false, 0},
		{`HTTP/1.1 200 OK`, false, 0},
	}
	for _, c := range cases {
		ok, port := parseAltSvcH3(c.line)
		if ok != c.wantOK || port != c.wantPort {
			t.Errorf("parseAltSvcH3(%q) = (%t, %d), want (%t, %d)", c.line, ok, port, c.wantOK, c.wantPort)
		}
	}
}
