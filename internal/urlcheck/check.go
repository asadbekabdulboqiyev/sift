package urlcheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// Request is the body accepted by the URL-check API.
type Request struct {
	URL string `json:"url"`
}

// Item is one check performed on a URL, with its outcome and weight.
type Item struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass|warn|fail|info
	Detail string `json:"detail"`
	Points int    `json:"points,omitempty"`
}

// RedirectHop is one hop in a URL's redirect chain.
type RedirectHop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code,omitempty"`
	Host       string `json:"host,omitempty"`
}

// Result is the full outcome of checking one URL.
type Result struct {
	OK                bool          `json:"ok"`
	Verdict           string        `json:"verdict"`    // SAFE|CAUTION|RISKY|INVALID
	RiskLevel         string        `json:"risk_level"` // LOW|MEDIUM|HIGH
	RiskScore         int           `json:"risk_score"` // 0-100 (higher = riskier)
	Summary           string        `json:"summary"`
	SimpleSummary     string        `json:"simple_summary,omitempty"`
	NormalizedURL     string        `json:"normalized_url,omitempty"`
	FinalURL          string        `json:"final_url,omitempty"`
	Host              string        `json:"host,omitempty"`
	ImpersonatedBrand string        `json:"impersonated_brand,omitempty"`
	OfficialDomain    string        `json:"official_domain,omitempty"`
	Checks            []Item        `json:"checks"`
	Recommendations   []string      `json:"recommendations,omitempty"`
	RedirectChain     []RedirectHop `json:"redirect_chain,omitempty"`
	Signals           []string      `json:"signals,omitempty"`
	CheckedAt         string        `json:"checked_at"`
	Error             string        `json:"error,omitempty"`
}

var (
	suspiciousHostWords = []string{"login", "signin", "verify", "secure", "account", "update", "password", "wallet", "bank", "support", "billing", "confirm", "bonus", "free", "gift", "prize", "urgent", "recover", "reset", "appleid", "microsoft"}
	suspiciousTLDs      = map[string]struct{}{"zip": {}, "mov": {}, "top": {}, "xyz": {}, "click": {}, "country": {}, "gq": {}, "tk": {}, "ml": {}, "cf": {}, "work": {}, "support": {}, "cam": {}, "rest": {}}
	shortenerHosts      = map[string]struct{}{"bit.ly": {}, "tinyurl.com": {}, "t.co": {}, "goo.gl": {}, "ow.ly": {}, "is.gd": {}, "cutt.ly": {}, "rb.gy": {}, "rebrand.ly": {}}
	// ipLoggerHosts are registrable domains whose purpose is covert
	// IP-logging: opening a link on them silently records the opener's IP
	// address, user-agent, timezone and approximate location and shows them
	// to the link owner. Community blocklists (Piperun's IP-Logger filter,
	// hagezi dns-blocklists, Anti-Grabify) track the same core set plus
	// Grabify's rotating masking domains; this list is the stable core.
	ipLoggerHosts = map[string]struct{}{
		"iplogger.org": {}, "iplogger.com": {}, "iplogger.ru": {}, "iplogger.info": {}, "iplogger.us": {},
		"grabify.link": {}, "grabify.icu": {},
		"blasze.com": {}, "blasze.tk": {},
		"2no.co": {}, "yip.su": {}, "mapper.info": {},
		"02ip.ru": {}, "iplo.ru": {}, "iplis.ru": {}, "ezstat.ru": {},
		"ipgrab.org": {}, "ip-trap.com": {}, "myiptest.com": {},
		"webresolver.nl": {}, "gyazo.nl": {}, "ctrlhub.co": {},
		"skypegrab.net": {}, "whatstheirip.com": {},
		// Grabify masking domains (rotate often; core names kept).
		"bmwforum.co": {}, "leancoding.co": {}, "spottyfly.com": {}, "stopify.co": {},
		"joinmy.site": {}, "catsnthings.fun": {}, "catsnthing.com": {}, "curiouscat.club": {},
		"stonks.boats": {}, "stonks.fun": {}, "yum.mom": {}, "freegiftcards.co": {},
		"fortnight.space": {}, "fortnitechat.site": {},
	}
	// ipLoggerToolHosts are mainstream tracking-lookup sites that also host
	// IP-logger tool pages; the path decides (see IP logger tool rule).
	ipLoggerToolHosts = map[string]struct{}{"iptrackeronline.com": {}}
	// ipLoggerKeywords catch lookalike logger domains that are not on the
	// known list yet. Compounds only, so ordinary words never match.
	ipLoggerKeywords = []string{"iplogger", "ip-logger", "ipgrab", "ip-grab", "grabify", "blasze", "logmyip", "trackmyip", "iptrap", "ip-trap", "skypegrab", "whoclicked"}
	brandDomains     = map[string]string{
		"google.com": "Google", "accounts.google.com": "Google", "googleapis.com": "Google", "apple.com": "Apple", "icloud.com": "Apple", "microsoft.com": "Microsoft", "live.com": "Microsoft", "microsoftonline.com": "Microsoft",
		"facebook.com": "Facebook", "instagram.com": "Instagram", "telegram.org": "Telegram", "paypal.com": "PayPal", "amazon.com": "Amazon", "github.com": "GitHub",
		"netflix.com": "Netflix", "yahoo.com": "Yahoo", "binance.com": "Binance",
	}
)

// Options controls the optional network checks.
type Options struct {
	// Offline disables DNS, RDAP and the HTTP fetch: only string heuristics
	// run, and nothing leaves the machine.
	Offline bool
}

// Check inspects raw for phishing and safety signals using local heuristics.
// It never contacts the target beyond an optional HEAD/GET probe and makes no
// promise that a URL is safe: the verdict is advisory, not a guarantee.
func Check(ctx context.Context, raw string) Result {
	return CheckWithOptions(ctx, raw, Options{})
}

// CheckWithOptions is Check with the optional network checks controlled.
func CheckWithOptions(ctx context.Context, raw string, opts Options) Result {
	now := time.Now().UTC().Format(time.RFC3339)
	resp := Result{OK: true, CheckedAt: now, Checks: []Item{}}
	normalized := strings.TrimSpace(raw)
	if normalized == "" {
		return Result{OK: false, Verdict: "INVALID", RiskLevel: "HIGH", RiskScore: 100, Summary: "URL is required.", SimpleSummary: "Please enter a link.", Error: "url is required", CheckedAt: now, Checks: []Item{{Name: "URL format", Status: "fail", Detail: "URL is empty.", Points: 100}}}
	}
	if !strings.Contains(normalized, "://") {
		normalized = "https://" + normalized
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Hostname() == "" {
		resp.OK = false
		resp.Verdict = "INVALID"
		resp.RiskLevel = "HIGH"
		resp.RiskScore = 100
		resp.Summary = "The URL is invalid and cannot be checked safely."
		resp.SimpleSummary = "This link is not valid. Do not open it."
		resp.Error = "invalid URL"
		resp.Checks = append(resp.Checks, Item{Name: "URL format", Status: "fail", Detail: "Could not parse URL.", Points: 100})
		return resp
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		resp.OK = false
		resp.Verdict = "INVALID"
		resp.RiskLevel = "HIGH"
		resp.RiskScore = 100
		resp.Summary = "Only http/https URLs are supported."
		resp.SimpleSummary = "Only http/https links can be checked."
		resp.Error = "unsupported scheme"
		resp.Checks = append(resp.Checks, Item{Name: "URL scheme", Status: "fail", Detail: "Only http/https URLs are supported.", Points: 100})
		return resp
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	resp.NormalizedURL = u.String()
	resp.Host = host
	score := 0
	add := func(name, status, detail string, points int) {
		if points < 0 {
			points = 0
		}
		score += points
		resp.Checks = append(resp.Checks, Item{Name: name, Status: status, Detail: detail, Points: points})
		if status == "warn" || status == "fail" {
			resp.Signals = append(resp.Signals, name+": "+detail)
		}
	}
	// IP-logger / IP-grabber services: links whose only purpose is to capture
	// the opener's IP address and device details for the link owner. They are
	// not phishing pages, so brand/lookalike checks score them 0 — they need
	// this dedicated signal.
	if matched, ok := ipLoggerHostMatch(host); ok {
		add("IP logger service", "fail", fmt.Sprintf("This link belongs to %s, a known IP-logging service. Opening it silently records your IP address, device/browser details and approximate location and reports them to whoever sent the link.", matched), 65)
		resp.Recommendations = append(resp.Recommendations, "Do not open IP-logger links from unexpected senders: they exist only to capture your IP and device details. If you already opened one, the sender has your IP address.")
	} else if kw := ipLoggerKeyword(host); kw != "" {
		add("IP logger keyword", "warn", fmt.Sprintf("The domain contains %q, a name associated with IP-logging/tracking services that capture visitors' IP addresses and device details.", kw), 45)
	} else if _, isTool := ipLoggerToolHosts[host]; isTool && strings.Contains(strings.ToLower(u.Path), "logger") {
		add("IP logger tool", "warn", "This page is on a tracking site and appears to be an IP-logger tool page: links it generates capture the opener's IP address and device details.", 40)
	}
	// URL encoding obfuscation: double-encoded traversal characters (%252e / %252f).
	// These are commonly used to hide directory traversal behind encoding layers.
	if strings.Contains(raw, "%252e") || strings.Contains(raw, "%252E") ||
		strings.Contains(raw, "%252f") || strings.Contains(raw, "%252F") {
		resp.Signals = append(resp.Signals, "URL encoding obfuscation: double-encoded path traversal characters detected")
		add("URL encoding obfuscation", "warn", "Double-encoded path traversal characters (%252e/%252f) detected in URL. Often used to hide directory traversal.", 6)
	}
	if u.Scheme == "https" {
		add("HTTPS", "pass", "Uses HTTPS.", 0)
	} else {
		add("HTTPS", "fail", "Uses HTTP (not encrypted). Login/payment pages on HTTP are risky.", 25)
	}
	if u.User != nil {
		add("URL userinfo", "fail", "URL contains username/password part (@). This is a common phishing trick.", 25)
		atCount := strings.Count(raw, "@")
		if atCount > 1 {
			add("Multiple @ symbols", "warn", "URL contains "+fmt.Sprintf("%d", atCount)+" @ symbols. Multiple userinfo parts are a strong obfuscation/phishing signal.", 15)
		}
	} else {
		add("URL userinfo", "pass", "No embedded username/password in URL.", 0)
	}
	ip := net.ParseIP(host)
	if ip != nil {
		add("Host type", "fail", "Host is an IP address instead of a domain name. Often risky for phishing.", 20)
	} else {
		add("Host type", "pass", "Host is a domain name.", 0)
	}
	switch {
	case strings.HasPrefix(host, "xn--") || strings.Contains(host, ".xn--"):
		add("Punycode/IDN", "warn", "Domain uses punycode/IDN. Could be legitimate, but also used for look-alike attacks.", 15)
	case hasConfusableChars(host):
		add("Look-alike characters", "fail", "Domain contains characters that can look like normal letters (homograph risk).", 30)
	case !isASCII(host):
		add("Punycode/IDN", "warn", "Domain contains non-ASCII characters. Verify it is the real brand domain.", 15)
	default:
		add("Punycode/IDN", "pass", "Domain uses plain ASCII characters.", 0)
	}
	if brand, similar, ok := detectBrandLookalike(host); ok {
		resp.ImpersonatedBrand = brand
		resp.OfficialDomain = similar
		add("Brand look-alike", "fail", fmt.Sprintf("Domain looks similar to %s (%s) but is not the official domain.", brand, similar), 35)
		resp.Recommendations = append(resp.Recommendations, "If you meant "+brand+", type the official domain manually: "+similar)
	} else if officialBrand, ok := officialBrandMatch(host); ok {
		resp.OfficialDomain = host
		add("Official domain match", "pass", fmt.Sprintf("Domain matches a known official %s domain.", officialBrand), 0)
	} else {
		add("Brand look-alike", "pass", "No obvious brand look-alike pattern detected by local heuristic.", 0)
	}
	if _, ok := shortenerHosts[host]; ok {
		add("URL shortener", "warn", "This is a shortened link. The real destination may be hidden.", 12)
	} else {
		add("URL shortener", "info", "Not a known URL shortener domain.", 0)
	}
	// Brand-in-subdomain: a known brand appears as a subdomain label, but the
	// registered domain is not the official brand domain. Common phishing pattern
	// (e.g. paypal.evil-security.com).
	if !isASCII(host) {
		// skip IDN hosts for token-based subdomain check
	} else if _, ok := officialBrandMatch(host); !ok {
		labels := strings.Split(host, ".")
		if len(labels) >= 3 {
			registered := labels[len(labels)-2] + "." + labels[len(labels)-1]
			for i := 0; i < len(labels)-2; i++ {
				label := strings.ToLower(labels[i])
				for legitDomain, b := range brandDomains {
					base := strings.TrimSuffix(strings.TrimSuffix(legitDomain, ".com"), ".org")
					if label == base && registered != legitDomain && registered != strings.TrimSuffix(legitDomain, ".com") && registered != strings.TrimSuffix(legitDomain, ".org") {
						add("Brand in subdomain", "fail", "Known brand \""+b+"\" appears as a subdomain label, but the registered domain is \""+registered+"\" (not the official domain). Common phishing pattern.", 20)
						break
					}
				}
			}
		}
	}
	if len(raw) > 120 {
		add("URL length", "warn", "URL is unusually long. Long URLs can hide deceptive destinations.", 8)
	} else {
		add("URL length", "pass", "URL length looks normal.", 0)
	}
	// Path depth: many path segments can hide the real destination behind a
	// trusted-looking prefix.
	pathSegments := strings.Count(u.EscapedPath(), "/")
	if pathSegments > 6 {
		add("Path depth", "warn", "URL has many path segments ("+fmt.Sprintf("%d", pathSegments)+"). Deep paths can disguise the real destination.", 8)
	} else {
		add("Path depth", "pass", "Path depth looks normal.", 0)
	}
	if strings.Contains(raw, "\\") {
		add("Backslash in URL", "warn", "URL contains backslash characters. This can be used to confuse users/browsers.", 8)
	}
	labels := strings.Split(host, ".")
	if len(labels) >= 5 {
		add("Subdomain depth", "warn", fmt.Sprintf("Many subdomains (%d labels). This can be used to mimic real brands.", len(labels)), 10)
	} else {
		add("Subdomain depth", "pass", "Subdomain depth looks normal.", 0)
	}
	// Subdomain entropy: a random-looking first label (high alphanumeric ratio,
	// no vowels) is common in DGA-generated or throwaway phishing domains.
	if len(labels) >= 2 {
		first := labels[0]
		if len(first) >= 6 {
			vowels := 0
			for _, r := range first {
				switch strings.ToLower(string(r)) {
				case "a", "e", "i", "o", "u":
					vowels++
				}
			}
			alphanum := 0
			for _, r := range first {
				if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
					alphanum++
				}
			}
			if vowels == 0 && alphanum == len(first) && len(first) >= 8 {
				add("Random subdomain", "warn", "First subdomain label looks random (no vowels, "+fmt.Sprintf("%d", len(first))+" alphanumeric chars). Common in auto-generated phishing domains.", 10)
			}
		}
	}
	hyphens := strings.Count(host, "-")
	if hyphens >= 4 {
		add("Hyphen pattern", "warn", fmt.Sprintf("Domain contains many hyphens (%d). This is common in phishing domains.", hyphens), 8)
	} else {
		add("Hyphen pattern", "pass", "Domain hyphen usage looks normal.", 0)
	}
	lower := strings.ToLower(raw)
	hits := []string{}
	for _, kw := range suspiciousHostWords {
		if strings.Contains(lower, kw) {
			hits = append(hits, kw)
		}
	}
	if len(hits) > 0 {
		pts := 6 + (len(hits)-1)*2
		if pts > 16 {
			pts = 16
		}
		add("Suspicious keywords", "warn", "Contains sensitive keywords: "+strings.Join(uniqueStrings(hits), ", ")+". This is only a signal; context matters.", pts)
	} else {
		add("Suspicious keywords", "pass", "No common phishing keywords detected.", 0)
	}
	tld := ""
	if len(labels) > 0 {
		tld = labels[len(labels)-1]
	}
	if tld != "" {
		if _, bad := suspiciousTLDs[tld]; bad {
			add("TLD reputation signal", "warn", "TLD ."+tld+" is frequently abused. Not proof of phishing, but be careful.", 8)
		} else {
			add("TLD reputation signal", "info", "TLD ."+tld+" has no local high-risk flag.", 0)
		}
	}
	port := u.Port()
	if port != "" && port != "80" && port != "443" {
		add("Port", "warn", "Uses unusual port :"+port+".", 8)
	} else {
		add("Port", "pass", "Uses standard web port.", 0)
	}
	if opts.Offline {
		add("DNS resolution", "info", "Skipped in offline mode: nothing is looked up.", 0)
	} else {
		lookupCtx, cancelLookup := context.WithTimeout(ctx, 3*time.Second)
		defer cancelLookup()
		ips, dnsErr := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
		if dnsErr != nil {
			add("DNS resolution", "warn", "Domain did not resolve (or DNS lookup failed). This may be temporary, but unreachable domains are risky.", 15)
		} else {
			add("DNS resolution", "pass", fmt.Sprintf("Domain resolves (%d address(es)).", len(ips)), 0)
			for _, a := range ips {
				if isPrivateIP(a.IP) {
					add("Resolved address", "warn", "Domain resolves to a private/local IP address. Unusual for public websites.", 10)
					break
				}
			}
		}
	}

	// RDAP + HTTP in parallel (faster)
	type rdapOut struct {
		days   int
		source string
		err    error
	}
	rdapCh := make(chan rdapOut, 1)
	httpCh := make(chan httpCheckResult, 1)
	if opts.Offline {
		add("Network checks", "info", "Skipped in offline mode: no domain-age lookup and no HTTP request.", 0)
		rdapCh <- rdapOut{days: -1, err: errors.New("skip")}
		httpCh <- httpCheckResult{}
	} else {
		go func() {
			if ip != nil || strings.HasSuffix(host, ".local") {
				rdapCh <- rdapOut{days: -1, err: errors.New("skip")}
				return
			}
			rdapCtx, cancelRDAP := context.WithTimeout(ctx, 3*time.Second)
			days, source, err := lookupDomainAgeDays(rdapCtx, host)
			cancelRDAP()
			rdapCh <- rdapOut{days: days, source: source, err: err}
		}()
		go func() { httpCh <- checkURLHTTP(ctx, u) }()
	}
	rdap := <-rdapCh
	if ip == nil && !strings.HasSuffix(host, ".local") {
		if rdap.err == nil && rdap.days >= 0 {
			switch {
			case rdap.days < 30:
				add("Domain age (RDAP)", "warn", fmt.Sprintf("Domain looks very new (%d days old, source: %s). New domains are often used for phishing.", rdap.days, rdap.source), 18)
			case rdap.days < 180:
				add("Domain age (RDAP)", "warn", fmt.Sprintf("Domain is relatively new (%d days old, source: %s). Check legitimacy carefully.", rdap.days, rdap.source), 8)
			default:
				add("Domain age (RDAP)", "pass", fmt.Sprintf("Domain age looks established (%d days, source: %s).", rdap.days, rdap.source), 0)
			}
		} else {
			add("Domain age (RDAP)", "info", "Domain age could not be determined (RDAP unavailable or unsupported).", 0)
		}
	}
	httpRes := <-httpCh
	for _, c := range httpRes.checks {
		add(c.Name, c.Status, c.Detail, c.Points)
	}
	resp.Recommendations = append(resp.Recommendations, httpRes.recommendations...)
	resp.RedirectChain = httpRes.redirectChain
	resp.FinalURL = httpRes.finalURL
	if loggerHost, hit := ipLoggerInChain(resp.RedirectChain, resp.FinalURL); hit {
		if _, self := ipLoggerHostMatch(host); !self {
			add("Redirects to IP logger", "fail", fmt.Sprintf("This link redirects (possibly through masked/shortened hops) to %s, an IP-logging service: opening the final destination silently records your IP address and device details for the sender.", loggerHost), 65)
			resp.Recommendations = append(resp.Recommendations, "The final destination is an IP logger whatever the first link looked like. Do not open it.")
		}
	}
	if resp.FinalURL == "" {
		resp.FinalURL = resp.NormalizedURL
	}
	if score > 100 {
		score = 100
	}
	resp.RiskScore = score
	switch {
	case score >= 60:
		resp.Verdict = "RISKY"
		resp.RiskLevel = "HIGH"
		resp.Summary = "Multiple risk signals detected. Do not enter passwords or payment data until you verify the real domain."
		resp.SimpleSummary = "This link looks dangerous. Do not enter passwords or card details. Check the real official domain first."
	case score >= 25:
		resp.Verdict = "CAUTION"
		resp.RiskLevel = "MEDIUM"
		resp.Summary = "Some warning signals were found. Check the domain carefully before trusting it."
		resp.SimpleSummary = "This link has warning signs. Check the domain name carefully before opening or trusting it."
	default:
		resp.Verdict = "SAFE"
		resp.RiskLevel = "LOW"
		resp.Summary = "No strong phishing signals were detected by local checks. Still verify the domain before entering sensitive data."
		resp.SimpleSummary = "No strong phishing signs were found. Still, open important websites yourself instead of clicking random links."
	}
	baseRecs := []string{"Check the exact domain spelling before login or payment.", "Open important sites manually (bookmark), not from random messages."}
	if u.Scheme != "https" {
		baseRecs = append(baseRecs, "Do not enter sensitive data on HTTP pages.")
	}
	if resp.Verdict != "SAFE" {
		baseRecs = append(baseRecs, "If this link came from an unexpected message, verify it through an official channel.")
	}
	resp.Recommendations = uniqueStrings(append(resp.Recommendations, baseRecs...))
	resp.Signals = uniqueStrings(resp.Signals)
	return resp
}

// ipLoggerHostMatch reports whether host is, or sits under, a known
// IP-logger registrable domain, returning the matched domain.
func ipLoggerHostMatch(host string) (string, bool) {
	for d := range ipLoggerHosts {
		if host == d || strings.HasSuffix(host, "."+d) {
			return d, true
		}
	}
	return "", false
}

// ipLoggerKeyword returns the first IP-logger keyword found in host, or "".
func ipLoggerKeyword(host string) string {
	for _, kw := range ipLoggerKeywords {
		if strings.Contains(host, kw) {
			return kw
		}
	}
	return ""
}

// ipLoggerInChain reports whether any redirect hop (or the final URL) lands
// on a known IP-logger host — the masked-link case, where the first hop
// looks innocent but the destination captures the opener's IP.
func ipLoggerInChain(chain []RedirectHop, finalURL string) (string, bool) {
	for _, hop := range chain {
		if _, ok := ipLoggerHostMatch(strings.ToLower(hop.Host)); ok {
			return strings.ToLower(hop.Host), true
		}
	}
	if parsed, err := url.Parse(finalURL); err == nil && parsed.Hostname() != "" {
		h := strings.ToLower(parsed.Hostname())
		if _, ok := ipLoggerHostMatch(h); ok {
			return h, true
		}
	}
	return "", false
}

type httpCheckResult struct {
	checks          []Item
	recommendations []string
	redirectChain   []RedirectHop
	finalURL        string
}

// allowPrivateURLCheckTargets is a test-only opt-in: the urlcheck suite
// spins up httptest servers on 127.0.0.1, which the SSRF dial guard below
// correctly refuses in production. TestMain sets this true; production
// leaves it false. It is never set from request data or configuration.
var allowPrivateURLCheckTargets bool

// blockedDialIP reports whether dialing ip would reach a non-public target:
// loopback, RFC1918/ULA private space, link-local (incl. the cloud metadata
// address 169.254.169.254), multicast, unspecified, CGNAT 100.64/10, and
// 0.0.0.0/8. This is stricter than isPrivateIP (which exists for scoring).
func blockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 { // 100.64.0.0/10 CGNAT
			return true
		}
		if ip4[0] == 0 { // 0.0.0.0/8 "this host on this network"
			return true
		}
	}
	return false
}

// ssrfSafeDialContext resolves the destination and refuses the connection
// when any resolved address is blocked (see blockedDialIP) — checked at
// dial time, so DNS rebinding between a pre-check and the dial cannot slip
// a private target past, and every redirect hop is covered because each
// hop dials through here. The checked IP is dialed directly; TLS
// ServerName still comes from the URL hostname via the transport.
func ssrfSafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if allowPrivateURLCheckTargets {
		return dialer.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		if blockedDialIP(ip) {
			return nil, fmt.Errorf("urlcheck: blocked non-public target %s", host)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("urlcheck: no addresses for host %s", host)
	}
	for _, a := range addrs {
		if blockedDialIP(a.IP) {
			return nil, fmt.Errorf("urlcheck: host %s resolves to a non-public address %s — blocked", host, a.IP)
		}
	}
	return dialer.DialContext(ctx, network, net.JoinHostPort(addrs[0].IP.String(), port))
}

var newURLCheckHTTPClient = func(u *url.URL, hops *[]RedirectHop) *http.Client {
	client := &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		*hops = append(*hops, RedirectHop{URL: req.URL.String(), Host: req.URL.Hostname()})
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	transport := &http.Transport{DialContext: ssrfSafeDialContext}
	if u.Scheme == "https" {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12} //nolint:gosec // diagnostic inspection
	}
	client.Transport = transport
	return client
}

func checkURLHTTP(ctx context.Context, u *url.URL) httpCheckResult {
	out := httpCheckResult{}
	var hops []RedirectHop
	client := newURLCheckHTTPClient(u, &hops)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		out.checks = append(out.checks, Item{Name: "HTTP check", Status: "warn", Detail: "Could not create HTTP request.", Points: 5})
		return out
	}
	req.Header.Set("User-Agent", "Sift-URL-Safety/1.0")
	res, err := client.Do(req)
	if err != nil {
		errMsg := err.Error()
		lower := strings.ToLower(errMsg)
		certIssue := strings.Contains(lower, "certificate") || strings.Contains(lower, "x509") || strings.Contains(lower, "tls:")
		if certIssue {
			status := "fail"
			pts := 20
			detail := "TLS/certificate problem: " + trimErr(err)
			if strings.Contains(lower, "expired") || strings.Contains(lower, "not yet valid") {
				detail = "TLS certificate is expired or not yet valid: " + trimErr(err)
				pts = 25
			}
			if strings.Contains(lower, "unknown authority") || strings.Contains(lower, "self-signed") {
				detail = "TLS certificate is not trusted (self-signed or unknown authority): " + trimErr(err)
				pts = 25
			}
			if strings.Contains(lower, "certificate is valid for") || strings.Contains(lower, "hostname") {
				detail = "TLS certificate hostname mismatch: " + trimErr(err)
				pts = 25
			}
			out.checks = append(out.checks, Item{Name: "TLS certificate", Status: status, Detail: detail, Points: pts})
			out.checks = append(out.checks, Item{Name: "Reachability", Status: "warn", Detail: "Connection failed due to TLS/certificate issue.", Points: 0})
		} else {
			out.checks = append(out.checks, Item{Name: "Reachability", Status: "warn", Detail: "Site could not be reached: " + trimErr(err), Points: 12})
		}
		if len(hops) > 0 {
			out.redirectChain = append([]RedirectHop{{URL: u.String(), Host: u.Hostname()}}, hops...)
			out.finalURL = hops[len(hops)-1].URL
			// Analyze redirect destinations even when the final hop failed to connect.
			finalHost := hops[len(hops)-1].Host
			crossHost := false
			for _, h := range hops {
				if h.Host != "" && h.Host != u.Hostname() {
					crossHost = true
					break
				}
			}
			if crossHost {
				status := "warn"
				pts := 12
				detail := "URL redirects to a different host: " + finalHost
				if ip := net.ParseIP(finalHost); ip != nil {
					status = "fail"
					pts = 25
					detail = "URL redirects to an IP address host: " + finalHost
					if isPrivateIP(ip) {
						pts = 30
						detail = "URL redirects to a private/local IP address: " + finalHost
						out.recommendations = append(out.recommendations, "Redirecting to a private/local IP is highly suspicious (local network lure/SSRF-style target).")
					} else {
						out.recommendations = append(out.recommendations, "Redirecting to an IP address is a strong phishing/malware signal.")
					}
				}
				out.checks = append(out.checks, Item{Name: "Redirect destination", Status: status, Detail: detail, Points: pts})
				out.recommendations = append(out.recommendations, "Check the final destination domain after redirect.")
				if brand, legit, ok := detectBrandLookalike(finalHost); ok {
					out.checks = append(out.checks, Item{Name: "Redirect brand look-alike", Status: "fail", Detail: fmt.Sprintf("Redirect lands on %s which looks like %s (%s).", finalHost, brand, legit), Points: 35})
					out.recommendations = append(out.recommendations, "Redirect destination looks like "+brand+" but is not the official domain: "+legit)
				}
			} else {
				out.checks = append(out.checks, Item{Name: "Redirect destination", Status: "pass", Detail: "No cross-host redirect detected.", Points: 0})
			}
			if len(out.redirectChain) > 2 {
				out.checks = append(out.checks, Item{Name: "Redirect count", Status: "warn", Detail: fmt.Sprintf("Multiple redirects detected (%d hops).", len(out.redirectChain)-1), Points: 6})
			}
			for _, h := range hops {
				if u.Scheme == "https" && strings.HasPrefix(strings.ToLower(h.URL), "http://") {
					out.checks = append(out.checks, Item{Name: "HTTPS downgrade", Status: "fail", Detail: "Redirect downgrades HTTPS to HTTP.", Points: 20})
					out.recommendations = append(out.recommendations, "Do not trust a secure URL that redirects to plain HTTP.")
					break
				}
			}
		}
		return out
	}
	defer func() { _ = res.Body.Close() }()
	_ = drainSmall(res)
	if res.Request != nil && res.Request.URL != nil {
		out.finalURL = res.Request.URL.String()
	}
	out.redirectChain = append(out.redirectChain, RedirectHop{URL: u.String(), Host: u.Hostname()})
	if len(hops) > 0 {
		out.redirectChain = append(out.redirectChain, hops...)
	} else if out.finalURL != "" && out.finalURL != u.String() && res.Request != nil && res.Request.URL != nil {
		out.redirectChain = append(out.redirectChain, RedirectHop{URL: out.finalURL, StatusCode: res.StatusCode, Host: res.Request.URL.Hostname()})
	}
	if len(out.redirectChain) > 0 {
		out.redirectChain[len(out.redirectChain)-1].StatusCode = res.StatusCode
	}
	out.checks = append(out.checks, Item{Name: "Reachability", Status: "pass", Detail: fmt.Sprintf("Site responded (HTTP %d).", res.StatusCode), Points: 0})
	crossHost := false
	for i := 1; i < len(out.redirectChain); i++ {
		if out.redirectChain[i].Host != "" && out.redirectChain[i].Host != u.Hostname() {
			crossHost = true
			break
		}
	}
	if crossHost {
		finalHost := u.Hostname()
		if res.Request != nil && res.Request.URL != nil {
			finalHost = res.Request.URL.Hostname()
		}
		status := "warn"
		pts := 12
		detail := "URL redirects to a different host: " + finalHost
		if ip := net.ParseIP(finalHost); ip != nil {
			status = "fail"
			pts = 25
			detail = "URL redirects to an IP address host: " + finalHost
			if isPrivateIP(ip) {
				pts = 30
				detail = "URL redirects to a private/local IP address: " + finalHost
				out.recommendations = append(out.recommendations, "Redirecting to a private/local IP is highly suspicious (local network lure/SSRF-style target).")
			} else {
				out.recommendations = append(out.recommendations, "Redirecting to an IP address is a strong phishing/malware signal.")
			}
		}
		out.checks = append(out.checks, Item{Name: "Redirect destination", Status: status, Detail: detail, Points: pts})
		out.recommendations = append(out.recommendations, "Check the final destination domain after redirect.")
		if brand, legit, ok := detectBrandLookalike(finalHost); ok {
			out.checks = append(out.checks, Item{Name: "Redirect brand look-alike", Status: "fail", Detail: fmt.Sprintf("Redirect lands on %s which looks like %s (%s).", finalHost, brand, legit), Points: 35})
			out.recommendations = append(out.recommendations, "Redirect destination looks like "+brand+" but is not the official domain: "+legit)
		}
	} else {
		out.checks = append(out.checks, Item{Name: "Redirect destination", Status: "pass", Detail: "No cross-host redirect detected.", Points: 0})
	}
	if len(out.redirectChain) > 2 {
		out.checks = append(out.checks, Item{Name: "Redirect count", Status: "warn", Detail: fmt.Sprintf("Multiple redirects detected (%d hops).", len(out.redirectChain)-1), Points: 6})
	}
	if u.Scheme == "https" && res.Request != nil && res.Request.URL != nil && strings.EqualFold(res.Request.URL.Scheme, "http") {
		out.checks = append(out.checks, Item{Name: "HTTPS downgrade", Status: "fail", Detail: "Redirect downgrades HTTPS to HTTP.", Points: 20})
		out.recommendations = append(out.recommendations, "Do not trust a secure URL that redirects to plain HTTP.")
	}
	if res.StatusCode >= 400 {
		out.checks = append(out.checks, Item{Name: "HTTP status", Status: "warn", Detail: fmt.Sprintf("Returned HTTP %d.", res.StatusCode), Points: 5})
	}
	if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 {
		cert := res.TLS.PeerCertificates[0]
		days := int(time.Until(cert.NotAfter).Hours() / 24)
		switch {
		case time.Now().After(cert.NotAfter):
			out.checks = append(out.checks, Item{Name: "TLS certificate", Status: "fail", Detail: "TLS certificate is expired.", Points: 20})
		case days < 7:
			out.checks = append(out.checks, Item{Name: "TLS certificate", Status: "warn", Detail: fmt.Sprintf("TLS certificate expires soon (%d days).", days), Points: 8})
		default:
			out.checks = append(out.checks, Item{Name: "TLS certificate", Status: "pass", Detail: fmt.Sprintf("TLS certificate is valid (expires in %d days).", days), Points: 0})
		}
		if cert.VerifyHostname(u.Hostname()) != nil {
			out.checks = append(out.checks, Item{Name: "Certificate hostname", Status: "fail", Detail: "Certificate hostname does not match the domain.", Points: 20})
		}
	}
	hsts := res.Header.Get("Strict-Transport-Security")
	if u.Scheme == "https" && hsts == "" {
		out.checks = append(out.checks, Item{Name: "HSTS header", Status: "info", Detail: "HSTS header not found. Not phishing proof, but security hardening is missing.", Points: 0})
	}
	return out
}

func lookupDomainAgeDays(ctx context.Context, host string) (int, string, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	host = strings.TrimPrefix(host, "www.")
	if host == "" || net.ParseIP(host) != nil {
		return -1, "", errors.New("not a domain")
	}
	// Use rdap.org bootstrap redirector (public). Best-effort only.
	u := "https://rdap.org/domain/" + url.PathEscape(host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return -1, "", err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Sift-URL-Safety/1.0")
	client := &http.Client{Timeout: 4 * time.Second}
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < 4*time.Second {
			client.Timeout = rem
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return -1, "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return -1, "", fmt.Errorf("rdap status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	if err != nil {
		return -1, "", err
	}
	var payload struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return -1, "", err
	}
	var created time.Time
	for _, ev := range payload.Events {
		a := strings.ToLower(strings.TrimSpace(ev.Action))
		if a == "registration" || a == "registered" || a == "created" {
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(ev.Date))
			if err == nil {
				created = t
				break
			}
		}
	}
	if created.IsZero() {
		// fallback: earliest event
		for _, ev := range payload.Events {
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(ev.Date))
			if err != nil {
				continue
			}
			if created.IsZero() || t.Before(created) {
				created = t
			}
		}
	}
	if created.IsZero() {
		return -1, "", errors.New("no rdap date")
	}
	days := int(time.Since(created).Hours() / 24)
	if days < 0 {
		days = 0
	}
	source := "rdap.org"
	if res.Request != nil && res.Request.URL != nil && res.Request.URL.Host != "" {
		source = res.Request.URL.Host
	}
	return days, source, nil
}

func officialBrandMatch(host string) (brand string, ok bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "www.")
	if b, exists := brandDomains[host]; exists {
		return b, true
	}
	for d, b := range brandDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return b, true
		}
	}
	return "", false
}

func detectBrandLookalike(host string) (brand string, legit string, ok bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "www.")
	if _, exists := brandDomains[host]; exists {
		return "", "", false
	}
	if _, ok := officialBrandMatch(host); ok {
		return "", "", false
	}
	for legitDomain, b := range brandDomains {
		legitBase := strings.TrimSuffix(strings.TrimSuffix(legitDomain, ".com"), ".org")
		if host == legitDomain || strings.HasSuffix(host, "."+legitDomain) {
			continue
		}
		if strings.Contains(host, legitBase) && containsBoundedBrandToken(host, legitBase) {
			return b, legitDomain, true
		}
	}
	labels := strings.Split(host, ".")
	main := labels[0]
	if len(labels) >= 2 {
		main = labels[len(labels)-2]
	}
	for legitDomain, b := range brandDomains {
		parts := strings.Split(legitDomain, ".")
		if len(parts) < 2 {
			continue
		}
		base := parts[len(parts)-2]
		if base == main || len(base) < 4 || len(main) < 4 {
			continue
		}
		d := levenshtein(main, base)
		if d > 0 && d <= 2 {
			return b, legitDomain, true
		}
	}
	return "", "", false
}

func containsBoundedBrandToken(host, brand string) bool {
	// Match brand as a token bounded by start/end or '.' or '-' on BOTH sides.
	// This avoids false positives like "microsoftonline" matching "microsoft".
	for i := 0; ; {
		j := strings.Index(host[i:], brand)
		if j < 0 {
			return false
		}
		j += i
		leftOK := j == 0 || host[j-1] == '.' || host[j-1] == '-'
		rightIdx := j + len(brand)
		rightOK := rightIdx == len(host) || host[rightIdx] == '.' || host[rightIdx] == '-'
		if leftOK && rightOK {
			return true
		}
		i = j + 1
		if i >= len(host) {
			return false
		}
	}
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	da, db := len(ra), len(rb)
	dp := make([][]int, da+1)
	for i := range dp {
		dp[i] = make([]int, db+1)
		dp[i][0] = i
	}
	for j := 0; j <= db; j++ {
		dp[0][j] = j
	}
	for i := 1; i <= da; i++ {
		for j := 1; j <= db; j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			m := dp[i-1][j] + 1
			if dp[i][j-1]+1 < m {
				m = dp[i][j-1] + 1
			}
			if dp[i-1][j-1]+cost < m {
				m = dp[i-1][j-1] + cost
			}
			dp[i][j] = m
		}
	}
	return dp[da][db]
}

func hasConfusableChars(host string) bool {
	confusables := []rune{'а', 'е', 'о', 'р', 'с', 'х', 'у', 'к', 'і', 'ѕ', 'һ', 'ԁ', 'ց', 'ո'}
	for _, r := range host {
		for _, c := range confusables {
			if r == c {
				return true
			}
		}
	}
	return false
}
func drainSmall(res *http.Response) error {
	buf := make([]byte, 4096)
	_, _ = res.Body.Read(buf)
	return nil
}
func trimErr(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > 140 {
		msg = msg[:140] + "..."
	}
	return msg
}
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return utf8.ValidString(s)
}
func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	privateBlocks := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}
	for _, b := range privateBlocks {
		_, n, err := net.ParseCIDR(b)
		if err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}
func uniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		k := strings.ToLower(v)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, v)
	}
	return out
}
