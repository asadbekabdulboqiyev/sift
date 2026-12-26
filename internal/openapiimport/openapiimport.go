package openapiimport

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Spec struct {
	Paths map[string]map[string]any `json:"paths" yaml:"paths"`
	Servers []struct{ URL string `json:"url" yaml:"url"` } `json:"servers" yaml:"servers"`
}

type Endpoint struct {
	Method string
	Path   string
	HasID  bool
}

func Load(path string) (*Spec, error) {
	b, err := os.ReadFile(path)
	if err != nil { return nil, err }
	var s Spec
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".yaml" || ext == ".yml" {
		if err := yaml.Unmarshal(b, &s); err != nil { return nil, fmt.Errorf("parse openapi yaml: %w", err) }
	} else {
		if err := json.Unmarshal(b, &s); err != nil {
			// try yaml as fallback
			if err2 := yaml.Unmarshal(b, &s); err2 != nil { return nil, fmt.Errorf("parse openapi json: %w", err) }
		}
	}
	if len(s.Paths) == 0 { return nil, fmt.Errorf("openapi spec has no paths") }
	return &s, nil
}

func (s *Spec) Endpoints() []Endpoint {
	methods := map[string]bool{"get":true,"post":true,"put":true,"patch":true,"delete":true}
	var out []Endpoint
	for p, ops := range s.Paths {
		for m := range ops {
			ml := strings.ToLower(m)
			if !methods[ml] { continue }
			out = append(out, Endpoint{Method: strings.ToUpper(ml), Path: p, HasID: strings.Contains(p, "{")})
		}
	}
	sort.Slice(out, func(i,j int) bool { if out[i].Path==out[j].Path { return out[i].Method < out[j].Method }; return out[i].Path < out[j].Path })
	return out
}

func (s *Spec) BaseURL(fallback string) string {
	if len(s.Servers) > 0 && strings.TrimSpace(s.Servers[0].URL) != "" {
		u := strings.TrimSpace(s.Servers[0].URL)
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") { return u }
	}
	return fallback
}

// SubstitutePathParams replaces {id}-like params with sample values.
func SubstitutePathParams(p string, id string) string {
	out := p
	for {
		a := strings.Index(out, "{")
		b := strings.Index(out, "}")
		if a < 0 || b < a { break }
		out = out[:a] + id + out[b+1:]
	}
	return out
}
