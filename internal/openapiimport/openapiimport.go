package openapiimport

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxSpecBytes = 4 << 20 // 4 MiB
	MaxEndpoints = 500
)

type Spec struct {
	Paths   map[string]map[string]any `json:"paths" yaml:"paths"`
	Servers []struct {
		URL string `json:"url" yaml:"url"`
	} `json:"servers" yaml:"servers"`
}

type Endpoint struct {
	Method string
	Path   string
	HasID  bool
}

func Load(path string) (*Spec, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return nil, errors.New("openapi: spec path is empty")
	}
	info, err := os.Stat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("openapi: spec file not found: %s", clean)
		}
		return nil, fmt.Errorf("openapi: cannot access spec %s: %w", clean, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("openapi: %s is a directory, expected an OpenAPI .json/.yaml file", clean)
	}
	if info.Size() > maxSpecBytes {
		return nil, fmt.Errorf("openapi: spec %s is too large (%d bytes, max %d bytes)", clean, info.Size(), maxSpecBytes)
	}
	b, err := os.ReadFile(clean) // #nosec G304 -- operator-selected local spec path
	if err != nil {
		return nil, fmt.Errorf("openapi: read %s: %w", clean, err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, fmt.Errorf("openapi: spec %s is empty", clean)
	}

	var s Spec
	ext := strings.ToLower(filepath.Ext(clean))
	var parseErr error
	switch ext {
	case ".yaml", ".yml":
		parseErr = yaml.Unmarshal(b, &s)
		if parseErr != nil {
			return nil, fmt.Errorf("openapi: invalid YAML in %s: %w", clean, parseErr)
		}
	default:
		if err := json.Unmarshal(b, &s); err != nil {
			// Try YAML fallback for extensionless/ambiguous files.
			if err2 := yaml.Unmarshal(b, &s); err2 != nil {
				return nil, fmt.Errorf("openapi: %s is not valid JSON or YAML: %v", clean, err)
			}
		}
	}
	if len(s.Paths) == 0 {
		return nil, fmt.Errorf("openapi: %s has no paths (expected an OpenAPI spec with a top-level paths object)", clean)
	}
	return &s, nil
}

func (s *Spec) Endpoints() []Endpoint {
	methods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true}
	var out []Endpoint
	for p, ops := range s.Paths {
		for m := range ops {
			ml := strings.ToLower(strings.TrimSpace(m))
			if !methods[ml] {
				continue
			}
			path := strings.TrimSpace(p)
			if path == "" {
				continue
			}
			out = append(out, Endpoint{Method: strings.ToUpper(ml), Path: path, HasID: strings.Contains(path, "{")})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path == out[j].Path {
			return out[i].Method < out[j].Method
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func (s *Spec) BaseURL(fallback string) string {
	if s != nil {
		for _, srv := range s.Servers {
			u := strings.TrimSpace(srv.URL)
			if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				return u
			}
		}
	}
	return fallback
}

// SubstitutePathParams replaces {id}-like params with sample values.
func SubstitutePathParams(p string, id string) string {
	out := p
	for {
		a := strings.Index(out, "{")
		b := strings.Index(out, "}")
		if a < 0 || b < a {
			break
		}
		out = out[:a] + id + out[b+1:]
	}
	return out
}
