package remediate

import (
	"sort"
	"strings"
)

// Category identifies a remediation playbook class.
// Category is one Sift finding class.
type Category string

// The finding classes the engine knows.
const (
	CategoryBOLA      Category = "bola-idor"
	CategoryRace      Category = "double-spend-race"
	CategoryGraphQL   Category = "graphql-batching"
	CategoryDLP       Category = "pci-dlp"
	CategoryJWT       Category = "jwt-fapi"
	CategoryInjection Category = "injection" // SQLi/SSTI/XXE
	CategorySOAP      Category = "soap"
	CategoryHeaders   Category = "missing-headers"
)

// Lang identifies the artifact language/target.
// Lang is an artifact language.
type Lang string

// The artifact languages: virtual patches first, then secure code.
const (
	LangShield Lang = "shield"
	LangNginx  Lang = "nginx"
	LangEnvoy  Lang = "envoy"
	LangGo     Lang = "go"
	LangJava   Lang = "java"
	LangNode   Lang = "node"
	LangPython Lang = "python"
)

// Artifact is one concrete, copy-pasteable remediation snippet.
type Artifact struct {
	Lang  Lang   `json:"lang"`
	Title string `json:"title"`
	Code  string `json:"code"`
}

// Playbook groups virtual patches and code fixes for one finding category.
type Playbook struct {
	Category Category   `json:"category"`
	Title    string     `json:"title"`
	Summary  string     `json:"summary"`
	Virtual  []Artifact `json:"virtual"` // shield, nginx, envoy
	Code     []Artifact `json:"code"`    // go, java, node, python
}

var categoryOrder = []Category{
	CategoryBOLA,
	CategoryRace,
	CategoryGraphQL,
	CategoryDLP,
	CategoryJWT,
	CategoryInjection,
	CategorySOAP,
	CategoryHeaders,
}

var playbooks = map[Category]Playbook{
	CategoryBOLA:      playbookBOLA(),
	CategoryRace:      playbookRace(),
	CategoryGraphQL:   playbookGraphQL(),
	CategoryDLP:       playbookDLP(),
	CategoryJWT:       playbookJWT(),
	CategoryInjection: playbookInjection(),
	CategorySOAP:      playbookSOAP(),
	CategoryHeaders:   playbookHeaders(),
}

// All returns every playbook in stable category order.
func All() []Playbook {
	out := make([]Playbook, 0, len(categoryOrder))
	for _, c := range categoryOrder {
		out = append(out, clonePlaybook(playbooks[c]))
	}
	return out
}

// For returns the playbook for a category.
func For(c Category) (Playbook, bool) {
	p, ok := playbooks[c]
	if !ok {
		return Playbook{}, false
	}
	return clonePlaybook(p), true
}

// Classify maps free-form finding text to categories. It is case-insensitive,
// returns deduplicated categories in stable order, and returns nil for unknown text.
func Classify(parts ...string) []Category {
	if len(parts) == 0 {
		return nil
	}
	text := strings.ToLower(strings.Join(parts, " \n "))
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[Category]struct{}, 4)
	add := func(c Category) { seen[c] = struct{}{} }

	// BOLA / IDOR / BFLA / object-level auth
	if containsAny(text,
		"bola", "idor", "bfla", "broken object", "object level", "object-level",
		"broken function level", "unauthorized access", "authoriz", "ownership",
		"other user's", "other users", "foreign object") {
		add(CategoryBOLA)
	}

	// Race / double-spend / overdraft / idempotency
	if containsAny(text,
		"race", "double-spend", "double spend", "doublespend", "overdraft",
		"idempotency", "idempotent", "concurrent spend", "concurrent transfer",
		"too many requests") {
		add(CategoryRace)
	}

	// GraphQL batching / alias / introspection / depth
	if containsAny(text,
		"graphql", "batching", "alias overload", "alias-overload", "introspection",
		"query depth", "depth dos", "depth-dos", "__schema") {
		add(CategoryGraphQL)
	}

	// DLP / PAN / PINFL / cardholder / PII
	if containsAny(text,
		"dlp", "pan", "pinfl", "cardholder", "card number", "primary account",
		"iban", "cvv", "track data", "pii leak", "data leak", "unmasked") {
		add(CategoryDLP)
	}

	// JWT / FAPI / OAuth / PKCE / alg / token
	if containsAny(text,
		"jwt", "fapi", "pkce", "alg:none", "alg none", "jku", "x5u",
		"bearer token", "weak hmac", "token forg", "dpop", "oauth") {
		add(CategoryJWT)
	}

	// Injection: SQLi / SSTI / XXE / RCE-ish template/path injection
	if containsAny(text,
		"sqli", "sql injection", "sql-injection", "ssti", "template injection",
		"xxe", "xml external", "path traversal", "injection", "os command", "rce") {
		add(CategoryInjection)
	}

	// SOAP / WSDL
	if containsAny(text, "soap", "wsdl", "xml-injection", "xml injection") {
		add(CategorySOAP)
	}

	// Missing security headers / HSTS / CSP / clickjacking
	if containsAny(text,
		"security header", "missing header", "hsts", "content-security-policy",
		"csp", "x-frame-options", "x-content-type-options", "referrer-policy",
		"permissions-policy", "clickjack", "strict-transport-security") {
		add(CategoryHeaders)
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]Category, 0, len(seen))
	for _, c := range categoryOrder {
		if _, ok := seen[c]; ok {
			out = append(out, c)
		}
	}
	return out
}

// Artifacts filters playbook artifacts by language. An empty lang returns
// Virtual then Code. A known lang returns only matching artifacts. An unknown
// lang returns nil.
func (p Playbook) Artifacts(lang Lang) []Artifact {
	if lang == "" {
		out := make([]Artifact, 0, len(p.Virtual)+len(p.Code))
		out = append(out, cloneArtifacts(p.Virtual)...)
		out = append(out, cloneArtifacts(p.Code)...)
		return out
	}
	if !knownLang(lang) {
		return nil
	}
	out := make([]Artifact, 0, 1)
	for _, a := range p.Virtual {
		if a.Lang == lang {
			out = append(out, a)
		}
	}
	for _, a := range p.Code {
		if a.Lang == lang {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Summary returns a concise, non-truncated one-paragraph remediation summary
// for the finding text. Unknown text returns "".
func Summary(text string) string {
	cats := Classify(text)
	if len(cats) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cats))
	for _, c := range cats {
		p, ok := playbooks[c]
		if !ok {
			continue
		}
		parts = append(parts, p.Title+": "+p.Summary)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ")
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func knownLang(lang Lang) bool {
	switch lang {
	case LangShield, LangNginx, LangEnvoy, LangGo, LangJava, LangNode, LangPython:
		return true
	default:
		return false
	}
}

func clonePlaybook(p Playbook) Playbook {
	p.Virtual = cloneArtifacts(p.Virtual)
	p.Code = cloneArtifacts(p.Code)
	return p
}

func cloneArtifacts(in []Artifact) []Artifact {
	if len(in) == 0 {
		return nil
	}
	out := make([]Artifact, len(in))
	copy(out, in)
	return out
}

var _ = sort.Strings
