package sbom

// sbom.go - deterministic CycloneDX 1.5 JSON.

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

// Hash is a CycloneDX hash entry.
type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// Component is a CycloneDX component.
type Component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl,omitempty"`
	Hashes  []Hash `json:"hashes,omitempty"`
}

// Tool is one entry of metadata.tools.
type Tool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Metadata is the CycloneDX metadata block.
type Metadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     []Tool    `json:"tools"`
	Component Component `json:"component"`
}

// Dependency is one CycloneDX dependency edge.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// BOM is the CycloneDX 1.5 document.
type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

// Generate builds the SBOM from go.mod and go.sum under root, fully offline.
// now pins metadata.timestamp so the output is reproducible.
func Generate(root string, now time.Time) (*BOM, error) {
	modPath, err := modulePath(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	versions, err := goSum(filepath.Join(root, "go.sum"))
	if err != nil {
		return nil, err
	}
	mods := make([]string, 0, len(versions))
	for m := range versions {
		mods = append(mods, m)
	}
	sort.Strings(mods)

	bom := &BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: Metadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools:     []Tool{{Vendor: "Sift", Name: "sift sbom", Version: version.Version}},
			Component: Component{Type: "application", Name: modPath},
		},
	}
	for _, m := range mods {
		v := versions[m]
		bom.Components = append(bom.Components, Component{
			Type: "library", Name: m, Version: v.version,
			PURL:   "pkg:golang/" + m + "@" + v.version,
			Hashes: []Hash{{Alg: "SHA-256", Content: v.sha256}},
		})
	}
	deps := Dependency{Ref: modPath}
	for _, comp := range bom.Components {
		deps.DependsOn = append(deps.DependsOn, comp.PURL)
	}
	bom.Dependencies = append(bom.Dependencies, deps)
	return bom, nil
}

type moduleVersion struct {
	version string
	sha256  string
}

func modulePath(gomod string) (string, error) {
	f, err := os.Open(filepath.Clean(gomod))
	if err != nil {
		return "", fmt.Errorf("sbom: %w", err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "module" {
			return fields[1], nil
		}
	}
	return "", fmt.Errorf("sbom: no module directive in %s", gomod)
}

// goSum returns module -> version + the SHA-256 content of its h1 hash. go.sum's
// h1 line is base64(sha256(dirhash)); CycloneDX wants the hash itself, so it is
// decoded to hex. "module v1 h1:x" and "module v1/go.mod h1:y" share a version;
// the first h1 wins and the /go.mod line is skipped.
func goSum(gosum string) (map[string]moduleVersion, error) {
	f, err := os.Open(filepath.Clean(gosum))
	if err != nil {
		return nil, fmt.Errorf("sbom: %w", err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]moduleVersion{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "h1:") || strings.HasSuffix(fields[1], "/go.mod") {
			continue
		}
		if _, dup := out[fields[0]]; dup {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(fields[2], "h1:"))
		if err != nil {
			continue
		}
		out[fields[0]] = moduleVersion{version: fields[1], sha256: hex.EncodeToString(raw)}
	}
	return out, nil
}
