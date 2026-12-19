package soap

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// NamespaceSOAP11 is the SOAP 1.1 envelope namespace.
	NamespaceSOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
	// NamespaceSOAP12 is the SOAP 1.2 envelope namespace.
	NamespaceSOAP12 = "http://www.w3.org/2003/05/soap-envelope"

	// WSDL namespaces.
	nsWSDL11 = "http://schemas.xmlsoap.org/wsdl/"
	nsSOAP11 = "http://schemas.xmlsoap.org/wsdl/soap/"
	nsSOAP12 = "http://schemas.xmlsoap.org/wsdl/soap12/"
	nsXSD    = "http://www.w3.org/2001/XMLSchema"

	maxXMLDepth  = 128
	maxXMLTokens = 20000
	maxWSDLBytes = 2 << 20 // 2 MiB
)

// Document is a parsed WSDL document with the information needed to build
// SOAP requests and reason about operations.
type Document struct {
	TargetNamespace string     `json:"target_namespace"`
	Types           []XSDType  `json:"types,omitempty"`
	Messages        []Message  `json:"messages,omitempty"`
	PortTypes       []PortType `json:"port_types,omitempty"`
	Bindings        []Binding  `json:"bindings,omitempty"`
	Services        []Service  `json:"services,omitempty"`
	// Operations is a flattened view of portType operations enriched with
	// binding/service metadata (SOAP version, SOAPAction, endpoint).
	Operations []Operation `json:"operations,omitempty"`
}

// XSDType captures a top-level schema element or complexType name from the
// WSDL types section. It is intentionally lightweight (no full XSD model).
type XSDType struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // "element" or "complexType"
	Namespace string `json:"namespace,omitempty"`
}

// Message is a WSDL message.
type Message struct {
	Name  string `json:"name"`
	Parts []Part `json:"parts,omitempty"`
}

// Part is a WSDL message part.
type Part struct {
	Name    string `json:"name"`
	Element string `json:"element,omitempty"`
	Type    string `json:"type,omitempty"`
}

// PortType is a WSDL portType.
type PortType struct {
	Name       string          `json:"name"`
	Operations []PortOperation `json:"operations,omitempty"`
}

// PortOperation describes an operation inside a portType.
type PortOperation struct {
	Name   string `json:"name"`
	Input  string `json:"input,omitempty"`  // message QName
	Output string `json:"output,omitempty"` // message QName
}

// Binding is a WSDL binding.
type Binding struct {
	Name        string             `json:"name"`
	Type        string             `json:"type,omitempty"` // portType QName
	SOAPVersion string             `json:"soap_version"`   // "1.1" or "1.2"
	Transport   string             `json:"transport,omitempty"`
	Operations  []BindingOperation `json:"operations,omitempty"`
}

// BindingOperation is a binding-level operation.
type BindingOperation struct {
	Name       string `json:"name"`
	SOAPAction string `json:"soap_action,omitempty"`
	Style      string `json:"style,omitempty"`
}

// Service is a WSDL service.
type Service struct {
	Name  string `json:"name"`
	Ports []Port `json:"ports,omitempty"`
}

// Port is a WSDL service port.
type Port struct {
	Name     string `json:"name"`
	Binding  string `json:"binding,omitempty"`
	Location string `json:"location,omitempty"`
}

// Operation is a flattened, executable view of a WSDL operation.
type Operation struct {
	Name          string `json:"name"`
	PortType      string `json:"port_type,omitempty"`
	Binding       string `json:"binding,omitempty"`
	SOAPAction    string `json:"soap_action,omitempty"`
	SOAPVersion   string `json:"soap_version"` // "1.1" or "1.2"
	Endpoint      string `json:"endpoint,omitempty"`
	InputMessage  string `json:"input_message,omitempty"`
	OutputMessage string `json:"output_message,omitempty"`
	// MessageParts are the input message parts (used to build envelope body).
	MessageParts []Part `json:"message_parts,omitempty"`
}

// ParseWSDL parses a WSDL 1.1 document from raw bytes. It rejects malformed
// XML, DOCTYPE declarations (which could carry entity definitions), and
// documents with excessive nesting.
func ParseWSDL(raw []byte) (*Document, error) {
	if len(raw) == 0 {
		return nil, errors.New("soap: empty WSDL")
	}
	if len(raw) > maxWSDLBytes {
		return nil, fmt.Errorf("soap: WSDL too large (%d bytes)", len(raw))
	}
	if err := validateXML(raw); err != nil {
		return nil, err
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true

	var doc definitions
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("soap: parse WSDL: %w", err)
	}
	if strings.ToLower(doc.XMLName.Local) != "definitions" {
		// Some producers use non-standard roots; accept if namespace matches.
		if doc.XMLName.Space != nsWSDL11 {
			return nil, fmt.Errorf("soap: expected wsdl:definitions root, got %s", doc.XMLName.Local)
		}
	}

	out := &Document{TargetNamespace: doc.TargetNamespace}
	out.Types = parseTypes(doc.Types)
	out.Messages = parseMessages(doc.Messages)
	out.PortTypes = parsePortTypes(doc.PortTypes)
	out.Bindings = parseBindings(doc.Bindings)
	out.Services = parseServices(doc.Services)
	out.Operations = flattenOperations(out)
	return out, nil
}

// validateXML performs a streaming pre-pass that enforces: no DOCTYPE, bounded
// nesting, bounded token count, and well-formedness. encoding/xml does not
// expand external entities, but we reject DOCTYPE entirely so a hostile
// document never reaches a lax downstream parser and to make the security
// contract explicit.
func validateXML(raw []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	depth := 0
	tokens := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if depth != 0 {
				return errors.New("soap: malformed XML: unbalanced elements")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("soap: malformed XML: %w", err)
		}
		tokens++
		if tokens > maxXMLTokens {
			return errors.New("soap: XML too complex")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > maxXMLDepth {
				return fmt.Errorf("soap: XML nesting too deep (>%d)", maxXMLDepth)
			}
			_ = t
		case xml.EndElement:
			depth--
			if depth < 0 {
				return errors.New("soap: malformed XML: unbalanced end element")
			}
		case xml.Directive:
			// Reject DOCTYPE (and any other directive) to prevent entity
			// declarations from being present at all.
			if isDOCTYPE(t) {
				return errors.New("soap: DOCTYPE is not allowed")
			}
		case xml.ProcInst:
			// ok
		case xml.CharData, xml.Comment:
			// ok
		}
	}
}

func isDOCTYPE(d xml.Directive) bool {
	// Directive content is like: "DOCTYPE foo [...]" (without leading <! and trailing >)
	s := strings.TrimSpace(string(d))
	if len(s) < 7 {
		return false
	}
	prefix := strings.ToUpper(s[:7])
	return prefix == "DOCTYPE"
}

// --- XML model structs for decoding WSDL 1.1 ---

type definitions struct {
	XMLName         xml.Name   `xml:"definitions"`
	TargetNamespace string     `xml:"targetNamespace,attr"`
	Types           []types    `xml:"types"`
	Messages        []message  `xml:"message"`
	PortTypes       []portType `xml:"portType"`
	Bindings        []binding  `xml:"binding"`
	Services        []service  `xml:"service"`
}

type types struct {
	Schemas []schema `xml:"schema"`
}

type schema struct {
	TargetNamespace string       `xml:"targetNamespace,attr"`
	Elements        []xsdElement `xml:"element"`
	ComplexTypes    []xsdComplex `xml:"complexType"`
	SimpleTypes     []xsdNamed   `xml:"simpleType"`
}

type xsdElement struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xsdComplex struct {
	Name string `xml:"name,attr"`
}

type xsdNamed struct {
	Name string `xml:"name,attr"`
}

type message struct {
	Name  string `xml:"name,attr"`
	Parts []part `xml:"part"`
}

type part struct {
	Name    string `xml:"name,attr"`
	Element string `xml:"element,attr"`
	Type    string `xml:"type,attr"`
}

type portType struct {
	Name       string          `xml:"name,attr"`
	Operations []portOperation `xml:"operation"`
}

type portOperation struct {
	Name   string `xml:"name,attr"`
	Input  portIO `xml:"input"`
	Output portIO `xml:"output"`
}

type portIO struct {
	Message string `xml:"message,attr"`
	Name    string `xml:"name,attr"`
}

type binding struct {
	Name       string             `xml:"name,attr"`
	Type       string             `xml:"type,attr"`
	SOAP11     *soapBinding       `xml:"http://schemas.xmlsoap.org/wsdl/soap/ binding"`
	SOAP12     *soapBinding       `xml:"http://schemas.xmlsoap.org/wsdl/soap12/ binding"`
	Operations []bindingOperation `xml:"operation"`
}

type soapBinding struct {
	Transport string `xml:"transport,attr"`
	Style     string `xml:"style,attr"`
}

type bindingOperation struct {
	Name   string         `xml:"name,attr"`
	SOAP11 *soapOperation `xml:"http://schemas.xmlsoap.org/wsdl/soap/ operation"`
	SOAP12 *soapOperation `xml:"http://schemas.xmlsoap.org/wsdl/soap12/ operation"`
	Input  bindingBody    `xml:"input"`
	Output bindingBody    `xml:"output"`
}

type soapOperation struct {
	SOAPAction string `xml:"soapAction,attr"`
	Style      string `xml:"style,attr"`
}

type bindingBody struct {
	Name   string    `xml:"name,attr"`
	SOAP11 *soapBody `xml:"http://schemas.xmlsoap.org/wsdl/soap/ body"`
	SOAP12 *soapBody `xml:"http://schemas.xmlsoap.org/wsdl/soap12/ body"`
}

type soapBody struct {
	Use string `xml:"use,attr"`
}

type service struct {
	Name  string `xml:"name,attr"`
	Ports []port `xml:"port"`
}

type port struct {
	Name    string       `xml:"name,attr"`
	Binding string       `xml:"binding,attr"`
	SOAP11  *soapAddress `xml:"http://schemas.xmlsoap.org/wsdl/soap/ address"`
	SOAP12  *soapAddress `xml:"http://schemas.xmlsoap.org/wsdl/soap12/ address"`
}

type soapAddress struct {
	Location string `xml:"location,attr"`
}

func parseTypes(ts []types) []XSDType {
	var out []XSDType
	for _, t := range ts {
		for _, s := range t.Schemas {
			ns := s.TargetNamespace
			for _, el := range s.Elements {
				if el.Name == "" {
					continue
				}
				out = append(out, XSDType{Name: el.Name, Kind: "element", Namespace: ns})
			}
			for _, ct := range s.ComplexTypes {
				if ct.Name == "" {
					continue
				}
				out = append(out, XSDType{Name: ct.Name, Kind: "complexType", Namespace: ns})
			}
			for _, st := range s.SimpleTypes {
				if st.Name == "" {
					continue
				}
				out = append(out, XSDType{Name: st.Name, Kind: "simpleType", Namespace: ns})
			}
		}
	}
	return out
}

func parseMessages(ms []message) []Message {
	out := make([]Message, 0, len(ms))
	for _, m := range ms {
		msg := Message{Name: m.Name}
		for _, p := range m.Parts {
			msg.Parts = append(msg.Parts, Part(p))
		}
		out = append(out, msg)
	}
	return out
}

func parsePortTypes(pts []portType) []PortType {
	out := make([]PortType, 0, len(pts))
	for _, pt := range pts {
		p := PortType{Name: pt.Name}
		for _, op := range pt.Operations {
			p.Operations = append(p.Operations, PortOperation{
				Name:   op.Name,
				Input:  op.Input.Message,
				Output: op.Output.Message,
			})
		}
		out = append(out, p)
	}
	return out
}

func parseBindings(bs []binding) []Binding {
	out := make([]Binding, 0, len(bs))
	for _, b := range bs {
		bind := Binding{Name: b.Name, Type: b.Type}
		switch {
		case b.SOAP12 != nil:
			bind.SOAPVersion = "1.2"
			bind.Transport = b.SOAP12.Transport
		case b.SOAP11 != nil:
			bind.SOAPVersion = "1.1"
			bind.Transport = b.SOAP11.Transport
		default:
			// Unknown binding kind; default to 1.1 to be permissive but explicit.
			bind.SOAPVersion = "1.1"
		}
		for _, op := range b.Operations {
			bo := BindingOperation{Name: op.Name}
			if op.SOAP12 != nil {
				bo.SOAPAction = op.SOAP12.SOAPAction
				bo.Style = op.SOAP12.Style
				if bind.SOAPVersion == "" {
					bind.SOAPVersion = "1.2"
				}
			} else if op.SOAP11 != nil {
				bo.SOAPAction = op.SOAP11.SOAPAction
				bo.Style = op.SOAP11.Style
				if bind.SOAPVersion == "" {
					bind.SOAPVersion = "1.1"
				}
			}
			bind.Operations = append(bind.Operations, bo)
		}
		out = append(out, bind)
	}
	return out
}

func parseServices(ss []service) []Service {
	out := make([]Service, 0, len(ss))
	for _, s := range ss {
		svc := Service{Name: s.Name}
		for _, p := range s.Ports {
			port := Port{Name: p.Name, Binding: p.Binding}
			if p.SOAP12 != nil {
				port.Location = p.SOAP12.Location
			} else if p.SOAP11 != nil {
				port.Location = p.SOAP11.Location
			}
			svc.Ports = append(svc.Ports, port)
		}
		out = append(out, svc)
	}
	return out
}

func flattenOperations(doc *Document) []Operation {
	// Index helpers.
	msgByName := map[string]Message{}
	for _, m := range doc.Messages {
		msgByName[m.Name] = m
		msgByName[localName(m.Name)] = m
	}
	bindingByType := map[string]Binding{}
	for _, b := range doc.Bindings {
		bindingByType[b.Type] = b
		bindingByType[localName(b.Type)] = b
		bindingByType[b.Name] = b
	}
	// portType name -> binding
	portBinding := map[string]Binding{}
	for _, b := range doc.Bindings {
		portBinding[localName(b.Type)] = b
	}

	// endpoint by binding name
	endpointByBinding := map[string]string{}
	for _, svc := range doc.Services {
		for _, p := range svc.Ports {
			endpointByBinding[localName(p.Binding)] = p.Location
			endpointByBinding[p.Binding] = p.Location
		}
	}

	var ops []Operation
	for _, pt := range doc.PortTypes {
		b, hasBinding := portBinding[pt.Name]
		for _, op := range pt.Operations {
			flat := Operation{
				Name:          op.Name,
				PortType:      pt.Name,
				InputMessage:  op.Input,
				OutputMessage: op.Output,
				SOAPVersion:   "1.1",
			}
			if hasBinding {
				flat.Binding = b.Name
				flat.SOAPVersion = b.SOAPVersion
				flat.Endpoint = endpointByBinding[b.Name]
				if flat.Endpoint == "" {
					flat.Endpoint = endpointByBinding[localName(b.Name)]
				}
				for _, bo := range b.Operations {
					if bo.Name == op.Name {
						flat.SOAPAction = bo.SOAPAction
						break
					}
				}
			}
			if m, ok := msgByName[op.Input]; ok {
				flat.MessageParts = append(flat.MessageParts, m.Parts...)
			} else if m, ok := msgByName[localName(op.Input)]; ok {
				flat.MessageParts = append(flat.MessageParts, m.Parts...)
			}
			ops = append(ops, flat)
		}
	}

	// If there were no portTypes but bindings exist, surface binding ops.
	if len(ops) == 0 {
		for _, b := range doc.Bindings {
			for _, bo := range b.Operations {
				ops = append(ops, Operation{
					Name:        bo.Name,
					Binding:     b.Name,
					SOAPAction:  bo.SOAPAction,
					SOAPVersion: b.SOAPVersion,
					Endpoint:    endpointByBinding[b.Name],
				})
			}
		}
	}
	return ops
}

func localName(qname string) string {
	qname = strings.TrimSpace(qname)
	if qname == "" {
		return ""
	}
	if i := strings.LastIndex(qname, ":"); i >= 0 && i < len(qname)-1 {
		return qname[i+1:]
	}
	return qname
}
