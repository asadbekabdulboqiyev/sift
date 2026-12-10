package scanner

// intrusive_payloads.go - payloads, caps, thresholds, probe names and
// reference sets for the intrusive scanner. Kept apart from the probe code so a
// new family adds data here and logic there.

import (
	"regexp"
	"time"
)

// ── constants: payloads, caps and detection thresholds ───────────────────────

// Defaults applied when the corresponding IntrusiveOptions field is <= 0.
const (
	intrusiveDefaultMaxParams    = 3
	intrusiveDefaultMaxEndpoints = 5
)

// intrusiveMaxTotalRequests is the whole-scan request allowance this file will
// ever attempt, on top of the core.Requester's own budget. Worst case with the
// default caps: per endpoint CRLF 3 + Boolean 3x6=18 + traversal 12 + SSRF 16
// + SSTI 25 (1 baseline + 4 syntaxes x 3 params, plus at most one confirmation
// per candidate) + CMDi 25 (1 baseline + 4 payloads x 2 params, plus at most
// one confirmation and one control per candidate) + XXE 4 (canary + payload
// per signature) + LDAP 9 (1 baseline + 2 params x (1 control + 3 payloads))
// + XPath 10 (1 baseline + 2 params x (1 control + 4 payloads)) + NoSQL 9
// (1 baseline + 2 params x (1 control + 3 payloads)) + Host header 2 = 132,
// times 5 endpoints = 660, plus the time-based cap (18, counted separately)
// and the write-method probe (4).
const intrusiveMaxTotalRequests = 672

// intrusiveLengthDeltaPercent is the materiality bar: a body difference only
// counts when the SHA-256 differs AND the length differs by more than this
// percentage of the longer response. One byte of echo is not a differential.
const intrusiveLengthDeltaPercent = 5

const (
	intrusiveFormContentType = "application/x-www-form-urlencoded"
	intrusiveIDPrefix        = "INTR"
	intrusiveWritePathPrefix = "intrusive-nonexistent-"
)

// Probe family names reported by Enabled().
const (
	intrusiveProbeCRLF        = "crlf-injection"
	intrusiveProbeBooleanSQLi = "boolean-sqli"
	intrusiveProbeTimeSQLi    = "time-based-sqli"
	intrusiveProbeTraversal   = "path-traversal"
	intrusiveProbeSSRF        = "ssrf-indicators"
	intrusiveProbeSSTI        = "ssti"
	intrusiveProbeCmdInj      = "command-injection"
	intrusiveProbeXXE         = "xxe"
	intrusiveProbeLDAP        = "ldap-injection"
	intrusiveProbeXPath       = "xpath-injection"
	intrusiveProbeNoSQL       = "nosql-injection"
	intrusiveProbeHostHeader  = "host-header-injection"
	intrusiveProbeWriteMethod = "write-method-probes"
)

// Confidence vocabulary. Vulnerability has no Confidence field, so confidence
// is encoded as a "confidence=<value>; ..." prefix in Evidence.
const (
	intrusiveConfidenceConfirmed     = "confirmed"
	intrusiveConfidenceHigh          = "high"
	intrusiveConfidenceHeuristic     = "heuristic"
	intrusiveConfidenceInformational = "informational"
)

// CRLF carrier. The sequence is injected percent-encoded, so it stays inert on
// the wire and only becomes a real CRLF if the target decodes the parameter
// (or the form field) and echoes it into a response header.
const (
	intrusiveCRLFSuffix      = "%0d%0aX-SS-Canary:1"
	intrusiveCRLFCanaryName  = "X-SS-Canary"
	intrusiveCRLFMarker      = "X-SS-Canary"
	intrusiveCRLFMaxPerParam = 2 // one GET, plus one POST when AllowPost is set
)

// Boolean SQLi payloads. The numeric family is appended to the original value,
// so a value of "1" becomes "1 AND 1=1" / "1 AND 1=2".
const (
	intrusiveSQLiQuoteTrue  = "' AND 1=1-- "
	intrusiveSQLiQuoteFalse = "' AND 1=2-- "
	intrusiveSQLiNumTrue    = " AND 1=1"
	intrusiveSQLiNumFalse   = " AND 1=2"
	intrusiveSQLiControlTag = "ssqctl"
	intrusiveSQLiPairs      = 2                        // payload pairs per parameter (quote and numeric)
	intrusiveSQLiRequests   = intrusiveSQLiPairs*2 + 2 // + the mandatory control pair
)

// Time-based SQLi. The sent sleep is hard-capped at 2 seconds and is only ever
// these two literals: no computed, multiplied or longer delay ever leaves this
// process. intrusiveTimeFloor is the detection floor (see IntrusiveScanner).
const (
	intrusiveSleepMySQL      = "' AND SLEEP(2)-- "
	intrusiveSleepPostgres   = "';SELECT pg_sleep(2)-- "
	intrusiveTimeFloor       = 2 * time.Second
	intrusiveTimeRepeats     = 3 // samples per payload family
	intrusiveTimeConfirms    = 2 // samples that must exceed the threshold
	intrusiveTimeMaxParams   = 2
	intrusiveTimeBaselineN   = 3 // baseline requests, median wins
	intrusiveTimeMaxRequests = 18
	// intrusiveTimeJitterFactor: if the slowest baseline sample is more than
	// this many times the median, the endpoint is timing-noisy and no delay
	// proves anything, so the probe fails closed.
	intrusiveTimeJitterFactor = 4
	// intrusiveTimeNoiseFloor keeps the jitter check meaningful on an unloaded
	// host where the median baseline is a fraction of a millisecond.
	intrusiveTimeNoiseFloor = 5 * time.Millisecond
)

// Path traversal. Payloads are appended to parameter values and, separately,
// appended to the endpoint path.
var intrusiveTraversalPayloads = []string{
	"../../../../etc/passwd",
	"..%2f..%2f..%2f..%2fetc%2fpasswd",
	"....//....//etc/passwd",
	`..\..\..\..\windows\win.ini`,
}

const (
	intrusiveTraversalCanaryFile = "passive-canary-" // + <rand> + ".txt"
	intrusiveTraversalCanaryExt  = ".txt"
	intrusivePasswdSignature     = "root:x:0:0:" // #nosec G101 -- security reference/signature constant, not a credential
	intrusiveWinINISignature     = "[fonts]"
	intrusiveTraversalReadLimit  = 4 << 10 // 4 KiB, per the safety rules
	intrusiveTraversalPathProbes = 2       // canary + payload, per parameter slot
)

// intrusiveSignature maps an unambiguous byte signature to the name reported in
// a finding. The signature itself is never echoed back to the operator.
type intrusiveSignature struct {
	marker string
	name   string
}

var intrusiveTraversalSignatures = []intrusiveSignature{
	{marker: intrusivePasswdSignature, name: "/etc/passwd"},
	{marker: intrusiveWinINISignature, name: "windows/win.ini"},
}

// SSRF indicator parameters. The canary host is the RFC 2606 reserved,
// non-resolving TLD; the loopback URLs point at a CLOSED port on purpose, so a
// successful body fetch can never be observed.
const intrusiveSSRFParamPattern = `(?i)^(url|uri|link|src|source|dest|destination|redirect|next|target|callback|webhook|feed|host|domain|proxy|fetch|image|img|file|path|return|returnurl)$`

// intrusiveSSRFCanaryHost is the RFC 2606 reserved, non-resolving TLD the whole
// file uses for values that are meant to "come back". It never resolves, so the
// scanner cannot pull cloud credentials or phone an outside box.
const intrusiveSSRFCanaryHost = "ss-canary.invalid"

var (
	intrusiveSSRFParamRe = regexp.MustCompile(intrusiveSSRFParamPattern)

	intrusiveSSRFPayloads = []string{
		"http://ss-canary.invalid/",
		"http://127.0.0.1:1/",
		"http://[::1]:1/",
		"ss-canary.invalid",
	}

	// intrusiveSSRFErrorNeedles are resolution/refusal phrases that a target
	// shows only when it actually tried to reach the injected origin. The
	// payload text itself is deliberately NOT a needle: a target that merely
	// echoes the parameter must not look like an SSRF.
	intrusiveSSRFErrorNeedles = []string{
		"no such host",
		"cannot resolve",
		"can not resolve",
		"could not resolve",
		"name resolution",
		"temporary failure in name resolution",
		"nodename nor servname provided",
		"getaddrinfo",
		"host not found",
		"unknown host",
		"connection refused",
		"econnrefused",
		"dial tcp",
	}

	intrusiveSSRFMaxParams = 2
	intrusiveSSRFRequests  = len(intrusiveSSRFPayloads) * 2 // payload + same-length control
)

// Server-side template injection. Each family is a syntax pair used by a
// different engine family; the operands are random per request, so a page that
// already contains the product cannot fake a hit, and the product is only
// searched for as a standalone number (never inside a longer digit run).
type intrusiveSSTIFamily struct {
	name   string
	prefix string
	suffix string
}

var intrusiveSSTIFamilies = []intrusiveSSTIFamily{
	{name: "{{...}} (Jinja2/Twig/Nunjucks)", prefix: "{{", suffix: "}}"},
	{name: "${...} (JSP EL/Spring/Thymeleaf)", prefix: "${", suffix: "}"},
	{name: "<%= ... %> (ERB/EJS)", prefix: "<%= ", suffix: " %>"},
	{name: "#{...} (Ruby/Slim)", prefix: "#{", suffix: "}"},
}

const (
	// Two-digit operands keep the product far from page-id magnitudes and the
	// expression short enough to survive input filters.
	intrusiveSSTIMinOperand = 11
	intrusiveSSTIMaxOperand = 99
	// intrusiveProductResamples is how many fresh operand pairs are drawn when
	// the untouched baseline already contains the product.
	intrusiveProductResamples = 2
	// intrusiveSSTIDelimiter is placed around the expression so an evaluated
	// product can never be glued to digits from the original value (which would
	// hide it from the standalone-number check).
	intrusiveSSTIDelimiter = "x"
)

// Command injection. The injected command only computes and prints a random
// product. Each family carries both the shell payload and a non-shell control
// of the same shape: a shell prints the control literally, while an
// application-side evaluator that merely multiplies numbers would compute it
// and veto the finding.
type intrusiveCmdFamily struct {
	name    string
	payload string // %s = "a*b"
	control string // %s = "a*b"
}

var intrusiveCmdFamilies = []intrusiveCmdFamily{
	{name: "semicolon", payload: "; echo $((%s)) ;", control: "; echo ((%s)) ;"},
	{name: "pipe", payload: "| echo $((%s))", control: "| echo ((%s))"},
	{name: "and", payload: "&& echo $((%s))", control: "&& echo ((%s))"},
	{name: "subshell", payload: "$(echo $((%s)))", control: "$(echo ((%s)))"},
}

const intrusiveCmdMaxParams = 2

// XXE. The entity points at a well-known file whose signature is unambiguous.
// A nonexistent canary file is requested first with the same shape, and a
// signature that appears even for the canary suppresses that signature (the
// target is echoing it, not reading it).
const (
	intrusiveXXEContentType = "application/xml"
	intrusiveXXECanaryBase  = "file:///nonexistent-canary-"
	intrusiveXXEReadLimit   = 64 << 10
)

var intrusiveXXETargets = []struct {
	systemID string
	sig      intrusiveSignature
}{
	{systemID: "file:///etc/passwd", sig: intrusiveSignature{marker: intrusivePasswdSignature, name: "/etc/passwd"}},
	{systemID: "file:///c:/windows/win.ini", sig: intrusiveSignature{marker: intrusiveWinINISignature, name: "windows/win.ini"}},
}

// LDAP injection. The payloads close the filter value and open a new
// condition; the needles are error text that servers leak when the filter
// breaks. A hit counts only when the payload - not the untouched baseline and
// not a benign same-shape control - produces the needle.
var intrusiveLDAPPayloads = []string{
	"*)(uid=*",
	"*)(objectClass=*",
	"|(uid=*",
}

var intrusiveLDAPErrorNeedles = []string{
	"javax.naming",
	"ldapexception",
	"namingexception",
	"ldap error",
	"invalid dn",
	"protocol error",
	"filter compilation",
	"unwilling to perform",
	"size limit exceeded",
}

const (
	intrusiveLDAPMaxParams  = 2
	intrusiveLDAPControlTag = "ssldctl"
)

var intrusiveLDAPProbe = intrusiveErrorProbe{
	family:      "LDAP",
	payloads:    intrusiveLDAPPayloads,
	needles:     intrusiveLDAPErrorNeedles,
	maxParams:   intrusiveLDAPMaxParams,
	controlTag:  intrusiveLDAPControlTag,
	title:       "LDAP injection indicator: filter error disclosed",
	category:    "A03:2021 - Injection",
	cvss:        8.2,
	cwe:         "CWE-90",
	confidence:  intrusiveConfidenceHeuristic,
	references:  intrusiveRefLDAP,
	impact:      "LDAP injection can bypass authentication, widen a directory search beyond its intended scope, and disclose directory entries.",
	remediation: "Escape every LDAP filter metacharacter (RFC 4515) or use a filter builder, and bind with a least-privilege service account.",
}

// XPath injection. Same shape as LDAP: grammar-breaking payloads, error text as
// the observable, control-vetoed.
var intrusiveXPathPayloads = []string{
	"'",
	"]|//*[",
	"') or ('1'='1",
	"1' or '1'='1",
}

var intrusiveXPathErrorNeedles = []string{
	"xpathexception",
	"invalid xpath",
	"xpath syntax",
	"javax.xml.xpath",
	"xmlxpath",
	"expression must evaluate",
	"unexpected token",
	"could not compile xpath",
}

const (
	intrusiveXPathMaxParams  = 2
	intrusiveXPathControlTag = "ssxpctl"
)

var intrusiveXPathProbe = intrusiveErrorProbe{
	family:      "XPath",
	payloads:    intrusiveXPathPayloads,
	needles:     intrusiveXPathErrorNeedles,
	maxParams:   intrusiveXPathMaxParams,
	controlTag:  intrusiveXPathControlTag,
	title:       "XPath injection indicator: expression error disclosed",
	category:    "A03:2021 - Injection",
	cvss:        8.2,
	cwe:         "CWE-643",
	confidence:  intrusiveConfidenceHeuristic,
	references:  intrusiveRefXPath,
	impact:      "XPath injection can bypass authentication and disclose arbitrary nodes of the XML document behind it, including credentials.",
	remediation: "Never build XPath from user input. Use parameterised XPath or a fixed expression with variables, and validate values against a strict allowlist.",
}

// NoSQL injection. The payloads break string/JSON parsing or inject a query
// operator; the needles are driver error text, control-vetoed like LDAP/XPath.
var intrusiveNoSQLPayloads = []string{
	`'"\`,
	`' || '1'=='1`,
	`{"$gt": ""}`,
}

var intrusiveNoSQLErrorNeedles = []string{
	"bsontypeerror",
	"mongoerror",
	"mongodb",
	"cast to objectid failed",
	"e11000",
	"unknown operator",
}

const (
	intrusiveNoSQLMaxParams  = 2
	intrusiveNoSQLControlTag = "ssnctl"
)

var intrusiveNoSQLProbe = intrusiveErrorProbe{
	family:      "NoSQL",
	payloads:    intrusiveNoSQLPayloads,
	needles:     intrusiveNoSQLErrorNeedles,
	maxParams:   intrusiveNoSQLMaxParams,
	controlTag:  intrusiveNoSQLControlTag,
	title:       "NoSQL injection indicator: driver error disclosed",
	category:    "A03:2021 - Injection",
	cvss:        8.2,
	cwe:         "CWE-943",
	confidence:  intrusiveConfidenceHeuristic,
	references:  intrusiveRefNoSQL,
	impact:      "NoSQL injection can bypass authentication and read or modify documents beyond the intended query.",
	remediation: "Never pass raw user input into a query document. Cast and validate types, reject operator keys such as $gt/$ne in user input, and use an ODM's typed query builder.",
}

// Host header injection. The canary host never resolves; only the target's
// own use of the Host value can make it appear in a URL it emits.
const intrusiveHostCanaryPrefix = "sshh-"

// Write-method probe caps. The path is random per run, and a GET must prove it
// is a 404 before anything is written.
const (
	intrusiveWriteRandomLen = 12
	intrusiveWriteRequests  = 4 // GET, PUT, GET, DELETE
)

// Reference sets per family. The WSTG links are the slugs OWASP's own
// navigation uses (verified, not guessed); the CWE links are the stable
// definitions pages.
var (
	intrusiveRefCRLF = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/15-HTTP_Response_Splitting",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/93.html",
	}
	intrusiveRefSQLi = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/05-SQL_Injection",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/89.html",
	}
	intrusiveRefBlindSQLi = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/05-SQL_Injection",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/89.html",
	}
	intrusiveRefTraversal = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization/01-Directory_Traversal_File_Include",
		"https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
		"https://cwe.mitre.org/data/definitions/22.html",
	}
	intrusiveRefSSRF = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/19-Server-Side_Request_Forgery",
		"https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_(SSRF)/",
		"https://cwe.mitre.org/data/definitions/918.html",
	}
	intrusiveRefSSTI = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/18-Testing_for_Server-side_Template_Injection",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/1336.html",
	}
	intrusiveRefCmdInj = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/02-Testing_for_Command_Injection",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/78.html",
	}
	intrusiveRefXXE = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/07-Testing_for_XML_Injection",
		"https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
		"https://cwe.mitre.org/data/definitions/611.html",
	}
	intrusiveRefLDAP = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/06-Testing_for_LDAP_Injection",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/90.html",
	}
	intrusiveRefXPath = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/09-Testing_for_XPath_Injection",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/643.html",
	}
	intrusiveRefNoSQL = []string{
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/943.html",
	}
	intrusiveRefHostHeader = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/17-Host_Header_Injection",
		"https://owasp.org/Top10/A03_2021-Injection/",
		"https://cwe.mitre.org/data/definitions/644.html",
	}
	intrusiveRefWriteMethod = []string{
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/06-HTTP_Methods",
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Injection/03-HTTP_Verb_Tampering",
		"https://cwe.mitre.org/data/definitions/650.html",
	}
)
