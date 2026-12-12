// hidden.go - classify a discovered endpoint as a place attackers look for.
//
// The crawl discovers the surface an operator links to. A hidden path is the
// opposite: something nobody links to but everybody probes (VCS metadata,
// dotfiles, admin/debug consoles, backups). The classification is lexical and
// honest - it says the path *looks* hidden, not that anything answered there;
// the Status field is the only thing that says a URL was actually fetched.
package crawl

import (
	"net/url"
	"strings"
)

// hiddenSegments are path segments (case-insensitive, matched whole) that are
// worth surfacing. Exact matching keeps "/administration" or a page merely
// mentioning "config" out of the list.
var hiddenSegments = map[string]bool{
	".git": true, ".svn": true, ".hg": true, ".env": true, ".htaccess": true,
	".htpasswd": true, ".ds_store": true, ".idea": true, ".vscode": true,
	"admin": true, "administrator": true, "backup": true, "backups": true,
	"config": true, "configuration": true, "debug": true, "internal": true,
	"private": true, "secret": true, "secrets": true, "credentials": true,
	"credential": true, "passwd": true, "password": true, "wp-admin": true,
	"phpmyadmin": true, "server-status": true, "actuator": true, "console": true,
	"manage": true, "management": true, "swagger": true, "swagger-ui": true,
	"graphql": true, "metrics": true, "dump": true, "sql": true,
}

// hiddenSuffixes are file extensions that usually mean a leftover: an editor
// backup, an export, a dump, an archive of the source.
var hiddenSuffixes = []string{
	".bak", ".old", ".orig", ".save", ".swp", ".sql", ".dump", ".log",
	".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
}

// HiddenPath reports whether raw's path looks like a place attackers look for
// rather than a page an operator links to. It never fetches anything.
func HiddenPath(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	if p == "" || p == "/" {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		if hiddenSegments[seg] {
			return true
		}
		// A file name with an extension: config.json, admin.html.
		if i := strings.IndexByte(seg, '.'); i > 0 && hiddenSegments[seg[:i]] {
			return true
		}
		// Dotenv variants carry environment secrets: .env.local, .env.production.
		if strings.HasPrefix(seg, ".env") {
			return true
		}
	}
	for _, suf := range hiddenSuffixes {
		if strings.HasSuffix(p, suf) {
			return true
		}
	}
	return false
}
