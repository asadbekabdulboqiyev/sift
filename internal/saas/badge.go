package saas

// badge.go - the "Verified by Sift" trust badge.
//
// A customer embeds one URL:
//
//	<img src="https://api.example/api/badge/bank.uz.svg" alt="Verified by Sift">
//
// The handler answers with a self-contained SVG (no scripts, no external
// references, no fonts to fetch) built from the domain's latest verified
// resilience score and max tested RPS. The data is written by the audit
// pipeline through BadgeRepo; this file only reads and renders it. A missing,
// expired or unverified domain renders the grey "Unverified" badge - never a
// stale green one.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Badge is the public trust statement for one domain.
type Badge struct {
	Domain    string    `json:"domain"`
	TenantID  string    `json:"tenant_id"`
	Score     int       `json:"resilience_score"` // 0..100
	MaxRPS    int64     `json:"max_tested_rps"`
	Grade     string    `json:"grade,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ValidAt reports whether the badge may be shown at now.
func (b Badge) ValidAt(now time.Time) bool {
	return b.Score >= 0 && b.Score <= 100 && !b.ExpiresAt.IsZero() && now.Before(b.ExpiresAt)
}

// BadgeRepo reads and writes badge data.
type BadgeRepo interface {
	Upsert(ctx context.Context, b Badge) error
	Get(ctx context.Context, domain string) (Badge, error)
}

// BadgePath is the route the handler serves.
const BadgePath = "/api/badge/"

// BadgeHandler serves GET /api/badge/{domain}.svg.
func BadgeHandler(repo BadgeRepo, now func() time.Time) http.Handler {
	if now == nil {
		now = time.Now
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		domain, err := badgeDomain(r.URL.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var badge Badge
		verified := false
		if repo != nil {
			if got, err := repo.Get(r.Context(), domain); err == nil && got.ValidAt(now().UTC()) {
				badge, verified = got, true
			} else if err != nil && !errors.Is(err, ErrNotFound) {
				http.Error(w, "badge lookup failed", http.StatusInternalServerError)
				return
			}
		}

		svg := RenderBadge(badge, verified)
		sum := sha256.Sum256([]byte(svg))
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		h := w.Header()
		h.Set("Content-Type", "image/svg+xml; charset=utf-8")
		h.Set("Cache-Control", "public, max-age=300, stale-while-revalidate=60")
		h.Set("ETag", etag)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(svg)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte(svg))
	})
}

// badgeDomain extracts and validates the domain from /api/badge/x.svg.
func badgeDomain(path string) (string, error) {
	if !strings.HasPrefix(path, BadgePath) {
		return "", fmt.Errorf("badge: unknown route")
	}
	rest := strings.TrimPrefix(path, BadgePath)
	if !strings.HasSuffix(rest, ".svg") {
		return "", fmt.Errorf("badge: expected /api/badge/<domain>.svg")
	}
	rest = strings.TrimSuffix(rest, ".svg")
	if rest == "" {
		return "", fmt.Errorf("badge: expected /api/badge/<domain>.svg")
	}
	if strings.ContainsAny(rest, "/\\?#") || strings.ContainsRune(rest, 0) {
		return "", fmt.Errorf("badge: invalid domain")
	}
	domain := normalizeDomain(rest)
	if domain == "" || !strings.Contains(domain, ".") {
		return "", fmt.Errorf("badge: invalid domain")
	}
	return domain, nil
}

// badgePalette is the colour of a score band.
func scoreColor(score int) string {
	switch {
	case score >= 90:
		return "#2ea44f" // green
	case score >= 70:
		return "#d29922" // amber
	default:
		return "#cf222e" // red
	}
}

// FormatRPS renders a rate compactly: 150k, 25k, 1.5M.
func FormatRPS(rps int64) string {
	switch {
	case rps >= 1_000_000:
		return trimZero(fmt.Sprintf("%.1f", float64(rps)/1_000_000)) + "M"
	case rps >= 1_000:
		return trimZero(fmt.Sprintf("%.1f", float64(rps)/1_000)) + "k"
	}
	return strconv.FormatInt(rps, 10)
}

func trimZero(s string) string {
	s = strings.TrimSuffix(s, ".0")
	return s
}

// xmlEscape escapes text for an SVG text node.
func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// badgeSegment is one coloured block of the badge.
type badgeSegment struct {
	text  string
	fill  string
	width int
}

// textWidth approximates the rendered width at 11px in a sans-serif face:
// 6.6px per character is the conservative average for digits and capitals.
func textWidth(s string) int { return len(s)*7 + 10 }

// RenderBadge builds the SVG. verified=false always renders the grey
// "Unverified" badge, whatever the badge struct holds.
func RenderBadge(b Badge, verified bool) string {
	const height = 20
	var segments []badgeSegment
	if verified {
		segments = []badgeSegment{
			{"Sift Verified", "#24292f", 0},
			{fmt.Sprintf("%d/100", b.Score), scoreColor(b.Score), 0},
			{FormatRPS(b.MaxRPS) + " RPS", "#24292f", 0},
		}
	} else {
		segments = []badgeSegment{
			{"Sift Verified", "#24292f", 0},
			{"Unverified", "#6e7781", 0},
		}
	}
	total := 0
	for i := range segments {
		segments[i].width = textWidth(segments[i].text)
		total += segments[i].width
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" role="img" aria-label="%s" shape-rendering="crispEdges">`, total, height, xmlEscape(badgeLabel(segments)))
	sb.WriteString(`<title>` + xmlEscape(badgeLabel(segments)) + `</title>`)
	sb.WriteString(`<defs><clipPath id="r"><rect width="` + strconv.Itoa(total) + `" height="20" rx="3"/></clipPath></defs>`)
	sb.WriteString(`<g clip-path="url(#r)">`)
	x := 0
	for _, seg := range segments {
		fmt.Fprintf(&sb, `<rect x="%d" width="%d" height="%d" fill="%s"/>`, x, seg.width, height, seg.fill)
		x += seg.width
	}
	sb.WriteString(`</g>`)
	x = 0
	for _, seg := range segments {
		fmt.Fprintf(&sb, `<text x="%d" y="14" fill="#fff" font-family="Verdana,DejaVu Sans,Geneva,sans-serif" font-size="11" text-anchor="middle">%s</text>`,
			x+seg.width/2, xmlEscape(seg.text))
		x += seg.width
	}
	sb.WriteString(`</svg>`)
	return sb.String()
}

func badgeLabel(segments []badgeSegment) string {
	parts := make([]string, len(segments))
	for i, s := range segments {
		parts[i] = s.text
	}
	return strings.Join(parts, " | ")
}
