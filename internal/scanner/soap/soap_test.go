package soap

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const bankingWSDL = `<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions
  xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:tns="urn:corebanking:payments"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema"
  targetNamespace="urn:corebanking:payments"
  name="PaymentService">
  <wsdl:types>
    <xsd:schema targetNamespace="urn:corebanking:payments">
      <xsd:element name="GetBalanceRequest">
        <xsd:complexType>
          <xsd:sequence>
            <xsd:element name="accountId" type="xsd:string"/>
          </xsd:sequence>
        </xsd:complexType>
      </xsd:element>
      <xsd:element name="GetBalanceResponse">
        <xsd:complexType>
          <xsd:sequence>
            <xsd:element name="balance" type="xsd:decimal"/>
            <xsd:element name="currency" type="xsd:string"/>
          </xsd:sequence>
        </xsd:complexType>
      </xsd:element>
      <xsd:complexType name="FaultInfo">
        <xsd:sequence>
          <xsd:element name="code" type="xsd:string"/>
        </xsd:sequence>
      </xsd:complexType>
    </xsd:schema>
  </wsdl:types>

  <wsdl:message name="GetBalanceInput">
    <wsdl:part name="parameters" element="tns:GetBalanceRequest"/>
  </wsdl:message>
  <wsdl:message name="GetBalanceOutput">
    <wsdl:part name="parameters" element="tns:GetBalanceResponse"/>
  </wsdl:message>

  <wsdl:portType name="PaymentPortType">
    <wsdl:operation name="GetBalance">
      <wsdl:input message="tns:GetBalanceInput"/>
      <wsdl:output message="tns:GetBalanceOutput"/>
    </wsdl:operation>
  </wsdl:portType>

  <wsdl:binding name="PaymentBinding" type="tns:PaymentPortType">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetBalance">
      <soap:operation soapAction="urn:corebanking:GetBalance"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input>
      <wsdl:output><soap:body use="literal"/></wsdl:output>
    </wsdl:operation>
  </wsdl:binding>

  <wsdl:service name="PaymentService">
    <wsdl:port name="PaymentPort" binding="tns:PaymentBinding">
      <soap:address location="https://bank.example.test/soap/payments"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>`

const bankingWSDL12 = `<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions
  xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
  xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"
  xmlns:tns="urn:corebanking:accounts"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema"
  targetNamespace="urn:corebanking:accounts">
  <wsdl:types>
    <xsd:schema targetNamespace="urn:corebanking:accounts">
      <xsd:element name="ListAccountsRequest"/>
      <xsd:element name="ListAccountsResponse"/>
    </xsd:schema>
  </wsdl:types>
  <wsdl:message name="ListAccountsInput">
    <wsdl:part name="parameters" element="tns:ListAccountsRequest"/>
  </wsdl:message>
  <wsdl:message name="ListAccountsOutput">
    <wsdl:part name="parameters" element="tns:ListAccountsResponse"/>
  </wsdl:message>
  <wsdl:portType name="AccountPortType">
    <wsdl:operation name="ListAccounts">
      <wsdl:input message="tns:ListAccountsInput"/>
      <wsdl:output message="tns:ListAccountsOutput"/>
    </wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="AccountBinding" type="tns:AccountPortType">
    <soap12:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="ListAccounts">
      <soap12:operation soapAction="urn:corebanking:ListAccounts"/>
      <wsdl:input><soap12:body use="literal"/></wsdl:input>
      <wsdl:output><soap12:body use="literal"/></wsdl:output>
    </wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="AccountService">
    <wsdl:port name="AccountPort" binding="tns:AccountBinding">
      <soap12:address location="https://bank.example.test/soap/accounts"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>`

func TestParseWSDL_BankingSOAP11(t *testing.T) {
	doc, err := ParseWSDL([]byte(bankingWSDL))
	if err != nil {
		t.Fatalf("ParseWSDL: %v", err)
	}
	if doc.TargetNamespace != "urn:corebanking:payments" {
		t.Fatalf("target namespace = %q", doc.TargetNamespace)
	}
	if len(doc.Types) < 3 {
		t.Fatalf("types = %d, want >=3", len(doc.Types))
	}
	if len(doc.Messages) != 2 {
		t.Fatalf("messages = %d", len(doc.Messages))
	}
	if doc.Messages[0].Parts[0].Element != "tns:GetBalanceRequest" {
		t.Fatalf("part element = %q", doc.Messages[0].Parts[0].Element)
	}
	if len(doc.PortTypes) != 1 || doc.PortTypes[0].Name != "PaymentPortType" {
		t.Fatalf("portTypes = %+v", doc.PortTypes)
	}
	if len(doc.Bindings) != 1 || doc.Bindings[0].SOAPVersion != "1.1" {
		t.Fatalf("bindings = %+v", doc.Bindings)
	}
	if doc.Bindings[0].Operations[0].SOAPAction != "urn:corebanking:GetBalance" {
		t.Fatalf("soapAction = %q", doc.Bindings[0].Operations[0].SOAPAction)
	}
	if len(doc.Services) != 1 || doc.Services[0].Ports[0].Location != "https://bank.example.test/soap/payments" {
		t.Fatalf("services = %+v", doc.Services)
	}
	if len(doc.Operations) != 1 {
		t.Fatalf("operations = %+v", doc.Operations)
	}
	op := doc.Operations[0]
	if op.Name != "GetBalance" || op.SOAPVersion != "1.1" || op.SOAPAction != "urn:corebanking:GetBalance" {
		t.Fatalf("op = %+v", op)
	}
	if op.Endpoint != "https://bank.example.test/soap/payments" {
		t.Fatalf("endpoint = %q", op.Endpoint)
	}
	if len(op.MessageParts) != 1 || op.MessageParts[0].Element != "tns:GetBalanceRequest" {
		t.Fatalf("message parts = %+v", op.MessageParts)
	}
}

func TestParseWSDL_SOAP12(t *testing.T) {
	doc, err := ParseWSDL([]byte(bankingWSDL12))
	if err != nil {
		t.Fatalf("ParseWSDL: %v", err)
	}
	if len(doc.Operations) != 1 {
		t.Fatalf("ops = %+v", doc.Operations)
	}
	op := doc.Operations[0]
	if op.SOAPVersion != "1.2" {
		t.Fatalf("version = %q", op.SOAPVersion)
	}
	if op.SOAPAction != "urn:corebanking:ListAccounts" {
		t.Fatalf("action = %q", op.SOAPAction)
	}
	if op.Endpoint != "https://bank.example.test/soap/accounts" {
		t.Fatalf("endpoint = %q", op.Endpoint)
	}
}

func TestParseWSDL_Errors(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "empty", raw: "", want: "empty"},
		{name: "malformed", raw: "<wsdl:definitions>", want: "malformed"},
		{name: "not wsdl", raw: `<?xml version="1.0"?><root/>`, want: "definitions"},
		{name: "doctype", raw: `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"></wsdl:definitions>`, want: "DOCTYPE"},
		{name: "external entity doctype", raw: `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"></wsdl:definitions>`, want: "DOCTYPE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseWSDL([]byte(tt.raw))
			if err == nil {
				t.Fatalf("expected error")
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tt.want)) {
				t.Fatalf("err = %v, want contains %q", err, tt.want)
			}
		})
	}
}

func TestParseWSDL_RejectsDeepNesting(t *testing.T) {
	// Build deeply nested XML.
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">`)
	for i := 0; i < maxXMLDepth+10; i++ {
		b.WriteString("<a>")
	}
	b.WriteString("x")
	for i := 0; i < maxXMLDepth+10; i++ {
		b.WriteString("</a>")
	}
	b.WriteString("</wsdl:definitions>")
	_, err := ParseWSDL([]byte(b.String()))
	if err == nil {
		t.Fatalf("expected nesting error")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "deep") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseWSDL_RejectsTooLarge(t *testing.T) {
	raw := make([]byte, maxWSDLBytes+1)
	copy(raw, []byte("<wsdl:definitions/>"))
	_, err := ParseWSDL(raw)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseWSDL_DoctypeNotExpanded(t *testing.T) {
	// Ensure we reject, not silently expand. This is the key hostile-XML case.
	raw := `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///nonexistent-sift-xxe-marker">
]>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" name="&xxe;"></wsdl:definitions>`
	_, err := ParseWSDL([]byte(raw))
	if err == nil {
		t.Fatalf("expected DOCTYPE rejection")
	}
	if !strings.Contains(err.Error(), "DOCTYPE") {
		t.Fatalf("err = %v", err)
	}
}

func TestEnvelope_SOAP11(t *testing.T) {
	op := Operation{Name: "GetBalance", SOAPAction: "urn:corebanking:GetBalance", SOAPVersion: "1.1"}
	body, err := Envelope(op, map[string]string{"accountId": "100200300"}, "1.1")
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	s := string(body)
	for _, want := range []string{
		NamespaceSOAP11,
		"<soap:Body>",
		"<GetBalance>",
		"<accountId>100200300</accountId>",
		"</GetBalance>",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("envelope missing %q:\n%s", want, s)
		}
	}
	if got := ActionHeader(op, "1.1"); got != "urn:corebanking:GetBalance" {
		t.Fatalf("soapAction = %q", got)
	}
	if ct := ContentTypeForVersion("1.1", ""); ct != "text/xml; charset=utf-8" {
		t.Fatalf("content-type = %q", ct)
	}
}

func TestEnvelope_SOAP12(t *testing.T) {
	op := Operation{Name: "ListAccounts", SOAPAction: "urn:corebanking:ListAccounts", SOAPVersion: "1.2"}
	body, err := Envelope(op, map[string]string{"customerId": "C-42"}, "1.2")
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	s := string(body)
	if !strings.Contains(s, NamespaceSOAP12) {
		t.Fatalf("missing soap12 ns: %s", s)
	}
	if strings.Contains(s, NamespaceSOAP11) {
		t.Fatalf("should not contain soap11 ns: %s", s)
	}
	if got := ActionHeader(op, "1.2"); got != "" {
		t.Fatalf("soap12 action header should be empty, got %q", got)
	}
	ct := ContentTypeForVersion("1.2", op.SOAPAction)
	if !strings.Contains(ct, "application/soap+xml") || !strings.Contains(ct, "action=\"urn:corebanking:ListAccounts\"") {
		t.Fatalf("content-type = %q", ct)
	}
}

func TestEnvelope_EscapesValues(t *testing.T) {
	op := Operation{Name: "Transfer", SOAPVersion: "1.1"}
	body, err := Envelope(op, map[string]string{"note": `<foo>&"'</foo>`}, "1.1")
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	s := string(body)
	if strings.Contains(s, "<foo>") {
		t.Fatalf("raw XML was not escaped: %s", s)
	}
	for _, want := range []string{"&lt;foo&gt;", "&amp;"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing escaped %q in %s", want, s)
		}
	}
	// Quotes/apostrophes may be escaped as numeric or named entities depending on encoder.
	if !strings.Contains(s, "&#34;") && !strings.Contains(s, "&quot;") {
		t.Fatalf("missing escaped double quote in %s", s)
	}
	if !strings.Contains(s, "&#39;") && !strings.Contains(s, "&apos;") {
		t.Fatalf("missing escaped apostrophe in %s", s)
	}
}

func TestEnvelope_RejectsEmptyName(t *testing.T) {
	_, err := Envelope(Operation{}, nil, "1.1")
	if err == nil {
		t.Fatalf("expected error")
	}
}

func TestEnvelope_DeterministicParamOrder(t *testing.T) {
	op := Operation{Name: "Op", SOAPVersion: "1.1"}
	params := map[string]string{"b": "2", "a": "1", "c": "3"}
	b1, _ := Envelope(op, params, "1.1")
	b2, _ := Envelope(op, params, "1.1")
	if string(b1) != string(b2) {
		t.Fatalf("non-deterministic output:\n%s\n%s", b1, b2)
	}
	if strings.Index(string(b1), "<a>") > strings.Index(string(b1), "<b>") {
		t.Fatalf("params not sorted: %s", b1)
	}
}

func TestEnvelope_UsesMessagePartsWhenNoParams(t *testing.T) {
	op := Operation{Name: "GetBalance", SOAPVersion: "1.1", MessageParts: []Part{{Name: "accountId", Element: "tns:GetBalanceRequest"}}}
	body, err := Envelope(op, map[string]string{}, "1.1")
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	if !strings.Contains(string(body), "<accountId/>") {
		t.Fatalf("expected skeleton part: %s", body)
	}
}

// --- Check fixtures ---

// vulnerableSOAPServer simulates a dangerously misconfigured SOAP endpoint:
// - expands internal XML entities (naive string replacement for the marker)
// - echoes injected XML back unescaped (reflects body inside response)
// - ignores auth completely
func vulnerableSOAPServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = r.Body.Close()
		s := string(body)

		// Naive "entity expansion": replace &xxe; with marker (simulates vulnerable parser).
		// Also if the entity declaration is present and &xxe; referenced, expand it.
		if strings.Contains(s, "&xxe;") && strings.Contains(s, "ENTITY xxe") {
			// extract marker value crudely
			const prefix = `<!ENTITY xxe "`
			if idx := strings.Index(s, prefix); idx >= 0 {
				rest := s[idx+len(prefix):]
				if end := strings.Index(rest, `"`); end >= 0 {
					val := rest[:end]
					s = strings.ReplaceAll(s, "&xxe;", val)
				}
			}
		}

		// Echo the (possibly "expanded"/injected) body back inside a SOAP response.
		// This simulates a debuggy/reflective handler that embeds input unsafely.
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Response>`)
		_, _ = io.WriteString(w, extractInner(s))
		_, _ = io.WriteString(w, `</Response></soap:Body></soap:Envelope>`)
	}))
}

// hardenedSOAPServer simulates a properly configured endpoint:
// - rejects DOCTYPE/entity-bearing payloads
// - does not reflect raw injected markup; escapes/ignores
// - enforces auth
func hardenedSOAPServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = r.Body.Close()
		s := string(body)

		// Reject DOCTYPE.
		if strings.Contains(strings.ToUpper(s), "<!DOCTYPE") || strings.Contains(s, "&xxe;") || strings.Contains(s, "&ext;") {
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>Client</faultcode><faultstring>DTD forbidden</faultstring></soap:Fault></soap:Body></soap:Envelope>`)
			return
		}

		// Enforce auth.
		auth := r.Header.Get("Authorization")
		if auth != "Bearer sift-legit-token" {
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>Client.Auth</faultcode><faultstring>Unauthorized</faultstring></soap:Fault></soap:Body></soap:Envelope>`)
			return
		}

		// Safe response: never echo user-controlled markup.
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetBalanceResponse><balance>100.00</balance><currency>UZS</currency></GetBalanceResponse></soap:Body></soap:Envelope>`)
	}))
}

// extractInner pulls a crude inner fragment to simulate reflective behavior.
func extractInner(s string) string {
	// Return the body-ish content between <soap:Body> and </soap:Body> if present.
	lower := strings.ToLower(s)
	start := strings.Index(lower, "<soap:body>")
	end := strings.Index(lower, "</soap:body>")
	if start >= 0 && end > start {
		return s[start+len("<soap:Body>") : end]
	}
	return "ok"
}

func TestScan_VulnerableFixture_AllFindings(t *testing.T) {
	srv := vulnerableSOAPServer(t)
	defer srv.Close()

	cfg := ScanConfig{
		Endpoint:    srv.URL,
		Operation:   Operation{Name: "GetBalance", SOAPAction: "urn:corebanking:GetBalance", SOAPVersion: "1.1"},
		SOAPVersion: "1.1",
		Params:      map[string]string{"accountId": "100200300"},
		AuthHeader:  "Authorization",
		AuthValue:   "Bearer sift-legit-token",
		Timeout:     5 * time.Second,
	}

	checks, err := Scan(context.Background(), srv.Client(), cfg)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(checks) != 3 {
		t.Fatalf("got %d checks: %+v", len(checks), checks)
	}

	byName := map[string]Check{}
	for _, c := range checks {
		byName[c.Name] = c
	}

	xxe := byName["soap_xxe"]
	if !xxe.Result {
		t.Fatalf("XXE not detected: %+v", xxe)
	}
	if xxe.Severity != SeverityHigh || xxe.Remediation == "" || xxe.Evidence == "" {
		t.Fatalf("XXE check incomplete: %+v", xxe)
	}

	inj := byName["soap_xml_injection"]
	if !inj.Result {
		t.Fatalf("XML injection not detected: %+v", inj)
	}
	if !strings.Contains(inj.Evidence, xmlInjectMark) {
		t.Fatalf("injection evidence missing marker: %+v", inj)
	}

	auth := byName["soap_auth_bypass"]
	if !auth.Result {
		t.Fatalf("auth bypass not detected: %+v", auth)
	}
	if auth.Severity != SeverityHigh {
		t.Fatalf("auth severity = %q", auth.Severity)
	}
}

func TestScan_HardenedFixture_NoFalsePositives(t *testing.T) {
	srv := hardenedSOAPServer(t)
	defer srv.Close()

	cfg := ScanConfig{
		Endpoint:    srv.URL,
		Operation:   Operation{Name: "GetBalance", SOAPAction: "urn:corebanking:GetBalance", SOAPVersion: "1.1"},
		SOAPVersion: "1.1",
		Params:      map[string]string{"accountId": "100200300"},
		AuthHeader:  "Authorization",
		AuthValue:   "Bearer sift-legit-token",
		Timeout:     5 * time.Second,
	}

	checks, err := Scan(context.Background(), srv.Client(), cfg)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, c := range checks {
		if c.Result {
			t.Fatalf("false positive: %+v", c)
		}
		if c.Name == "" || c.Severity == "" || c.Remediation == "" {
			t.Fatalf("incomplete check: %+v", c)
		}
	}
}
