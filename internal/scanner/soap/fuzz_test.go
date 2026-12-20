package soap

// fuzz_test.go - the WSDL parser is the untrusted-input surface of the SOAP
// scanner (a WSDL comes from the target). The contract: never panic, never
// expand a doctype, and either return a document or an error.

import "testing"

// FuzzParseWSDL feeds arbitrary bytes to the WSDL parser. Size and nesting caps
// keep the working set bounded.
func FuzzParseWSDL(f *testing.F) {
	seeds := [][]byte{
		[]byte(`<?xml version="1.0"?><definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x"></definitions>`),
		[]byte(`<?xml version="1.0"?><definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:bank" name="Bank">
  <types><xsd:schema targetNamespace="urn:bank"><xsd:element name="TransferRequest"><xsd:complexType><xsd:sequence><xsd:element name="amount" type="xsd:decimal"/></xsd:sequence></xsd:complexType></xsd:element></xsd:schema></types>
  <message name="TransferIn"><part name="parameters" element="tns:TransferRequest"/></message>
  <portType name="BankPort"><operation name="transfer"><input message="tns:TransferIn"/></operation></portType>
  <binding name="BankBinding" type="tns:BankPort"><soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/><operation name="transfer"><soap:operation soapAction="urn:transfer"/></operation></binding>
  <service name="BankService"><port name="BankPort" binding="tns:BankBinding"><soap:address location="https://bank.example/soap"/></port></service>
</definitions>`),
		// Billion laughs: must never be expanded.
		[]byte(`<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;"><!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]><definitions>&lol3;</definitions>`),
		// External entity.
		[]byte(`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><definitions>&e;</definitions>`),
		// Deep nesting.
		func() []byte {
			b := []byte("<definitions>")
			for i := 0; i < 500; i++ {
				b = append(b, "<a>"...)
			}
			for i := 0; i < 500; i++ {
				b = append(b, "</a>"...)
			}
			b = append(b, "</definitions>"...)
			return b
		}(),
		[]byte(`<definitions><service name="s"><port binding="x"/></service>`),
		[]byte("\xff\xfe\x00\x01"),
		[]byte(``),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		doc, err := ParseWSDL(raw)
		if err == nil && doc == nil {
			t.Fatal("nil document without an error")
		}
	})
}
