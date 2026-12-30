package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/openapiimport"
)

type initOptions struct {
	out   string
	force bool
}

type initDetection struct {
	Kind      string
	Detail    string
	BaseURL   string
	Endpoints int
	Scenario  *config.Scenario
}

func cmdInit() {
	opts := initOptions{out: "sift.yaml"}
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&opts.out, "out", "sift.yaml", "output scenario file")
	fs.BoolVar(&opts.force, "force", false, "overwrite existing output file")
	cliux.Parse(fs, os.Args[2:], func() { printInitHelp(fs) }, cliux.Options{
		Command: "init",
		FlagSet: fs,
		Examples: []string{
			"sift init",
			"sift init --out sift.yaml --force",
		},
	})

	cwd, err := os.Getwd()
	if err != nil {
		fatal(fmt.Errorf("init: get working directory: %w", err))
	}
	det, err := detectInitScenario(cwd)
	if err != nil {
		fatal(err)
	}
	if err := writeInitScenario(opts.out, det.Scenario, opts.force); err != nil {
		fatal(err)
	}
	printInitResult(opts.out, det)
}

func printInitHelp(fs *flag.FlagSet) {
	out := os.Stdout
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Usage:")
	_, _ = fmt.Fprintln(out, "  sift init [flags]")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Description:")
	_, _ = fmt.Fprintln(out, "  Auto-detect your project and generate a ready-to-run sift.yaml scenario.")
	_, _ = fmt.Fprintln(out, "  Detects OpenAPI/Swagger specs first; otherwise infers a local target from project files.")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Flags:")
	cliux.PrintFlagList(out, fs)
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Examples:")
	_, _ = fmt.Fprintln(out, "  sift init")
	_, _ = fmt.Fprintln(out, "  sift init --force")
	_, _ = fmt.Fprintln(out, "  sift init --out my-scenario.yaml")
}

func detectInitScenario(root string) (initDetection, error) {
	if specPath, ok := findOpenAPISpec(root); ok {
		det, err := buildOpenAPIInitScenario(root, specPath)
		if err == nil {
			return det, nil
		}
		return initDetection{}, fmt.Errorf("init: found OpenAPI spec %s but could not generate a scenario: %w", displayPath(root, specPath), err)
	}
	return buildBasicInitScenario(root), nil
}

func findOpenAPISpec(root string) (string, bool) {
	names := []string{
		"openapi.yaml", "openapi.yml", "openapi.json",
		"swagger.yaml", "swagger.yml", "swagger.json",
	}
	// Root first.
	for _, n := range names {
		p := filepath.Join(root, n)
		if isRegularFile(p) {
			return p, true
		}
	}
	// Common subdirs, shallow.
	dirs := []string{"api", "docs", "spec", "specs", "openapi", "swagger"}
	for _, d := range dirs {
		for _, n := range names {
			p := filepath.Join(root, d, n)
			if isRegularFile(p) {
				return p, true
			}
		}
	}
	// One-level scan for openapi/swagger named files.
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", false
	}
	var candidates []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		if strings.Contains(lower, "openapi") || strings.Contains(lower, "swagger") {
			switch strings.ToLower(filepath.Ext(lower)) {
			case ".yaml", ".yml", ".json":
				candidates = append(candidates, filepath.Join(root, e.Name()))
			}
		}
	}
	sort.Strings(candidates)
	if len(candidates) > 0 {
		return candidates[0], true
	}
	return "", false
}

func buildOpenAPIInitScenario(root, specPath string) (initDetection, error) {
	spec, err := openapiimport.Load(specPath)
	if err != nil {
		return initDetection{}, fmt.Errorf("init: %w", err)
	}
	base := spec.BaseURL("")
	if base == "" {
		base = detectBaseURL(root)
	}
	eps := spec.Endpoints()
	if len(eps) == 0 {
		return initDetection{}, fmt.Errorf("init: OpenAPI spec %s was parsed, but no HTTP endpoints were found (check that paths contain methods like get/post/put/delete)", displayPath(root, specPath))
	}
	if len(eps) > openapiimport.MaxEndpoints {
		return initDetection{}, fmt.Errorf("init: OpenAPI spec %s contains %d endpoints (max supported for auto-generation is %d). Please trim the spec or create sift.yaml manually for a focused subset", displayPath(root, specPath), len(eps), openapiimport.MaxEndpoints)
	}
	sc := &config.Scenario{
		Name:    "sift-init",
		BaseURL: strings.TrimRight(base, "/"),
		Profile: config.Profile{Type: config.ProfileSteady, Users: 10, Duration: 30, Timeout: 5},
		SLA:     &config.SLA{MaxP99Ms: 500, MaxAvgMs: 200, MaxErrorRatePct: 1, MinRPS: 1},
	}
	const maxGeneratedSteps = 25
	truncated := false
	for _, ep := range eps {
		if len(sc.Steps) >= maxGeneratedSteps {
			truncated = true
			break
		}
		p := openapiimport.SubstitutePathParams(ep.Path, "1")
		step := config.Step{
			Name:    fmt.Sprintf("%s %s", strings.ToLower(ep.Method), ep.Path),
			Type:    "http",
			Method:  ep.Method,
			URL:     p,
			Timeout: 5,
			Headers: map[string]string{"Accept": "application/json"},
		}
		if ep.Method == "POST" || ep.Method == "PUT" || ep.Method == "PATCH" {
			step.Headers["Content-Type"] = "application/json"
			step.Body = "{}"
		}
		sc.Steps = append(sc.Steps, step)
	}
	if err := sc.Profile.Normalize(); err != nil {
		return initDetection{}, fmt.Errorf("init: generated scenario is invalid: %w", err)
	}
	if err := sc.SLA.Normalize(); err != nil {
		return initDetection{}, fmt.Errorf("init: generated SLA is invalid: %w", err)
	}
	detail := fmt.Sprintf("OpenAPI spec detected: %s", displayPath(root, specPath))
	if truncated {
		detail = fmt.Sprintf("OpenAPI spec detected: %s (%d endpoints found; generated first %d for a focused starter scenario)", displayPath(root, specPath), len(eps), len(sc.Steps))
	}
	return initDetection{
		Kind:      "openapi",
		Detail:    detail,
		BaseURL:   sc.BaseURL,
		Endpoints: len(sc.Steps),
		Scenario:  sc,
	}, nil
}

func buildBasicInitScenario(root string) initDetection {
	base, reason := detectProjectBaseURL(root)
	sc := &config.Scenario{
		Name:    "sift-init",
		BaseURL: base,
		Profile: config.Profile{Type: config.ProfileSteady, Users: 10, Duration: 30, Timeout: 5},
		Steps: []config.Step{
			{
				Name:    "health-check",
				Type:    "http",
				Method:  "GET",
				URL:     "/health",
				Timeout: 5,
				Headers: map[string]string{"Accept": "application/json"},
			},
			{
				Name:    "root",
				Type:    "http",
				Method:  "GET",
				URL:     "/",
				Timeout: 5,
				Headers: map[string]string{"Accept": "*/*"},
			},
		},
		SLA: &config.SLA{MaxP99Ms: 500, MaxAvgMs: 200, MaxErrorRatePct: 1, MinRPS: 1},
	}
	return initDetection{Kind: "basic", Detail: reason, BaseURL: base, Endpoints: len(sc.Steps), Scenario: sc}
}

func detectProjectBaseURL(root string) (string, string) {
	switch {
	case isRegularFile(filepath.Join(root, "go.mod")):
		return "http://127.0.0.1:8080", "Detected Go project (go.mod) — using http://127.0.0.1:8080"
	case isRegularFile(filepath.Join(root, "package.json")):
		return "http://127.0.0.1:3000", "Detected Node.js project (package.json) — using http://127.0.0.1:3000"
	case isRegularFile(filepath.Join(root, "requirements.txt")) || isRegularFile(filepath.Join(root, "pyproject.toml")):
		return "http://127.0.0.1:8000", "Detected Python project — using http://127.0.0.1:8000"
	case isRegularFile(filepath.Join(root, "docker-compose.yml")) || isRegularFile(filepath.Join(root, "docker-compose.yaml")):
		return "http://127.0.0.1:8080", "Detected Docker Compose project — using http://127.0.0.1:8080"
	default:
		return "http://127.0.0.1:8080", "No OpenAPI/spec markers found — generated a local baseline (http://127.0.0.1:8080)"
	}
}

func detectBaseURL(root string) string {
	base, _ := detectProjectBaseURL(root)
	return base
}

func writeInitScenario(path string, sc *config.Scenario, force bool) error {
	if sc == nil {
		return fmt.Errorf("init: scenario is nil")
	}
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("init: %s already exists (use --force to overwrite)", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("init: stat %s: %w", path, err)
		}
	}
	b, err := yaml.Marshal(sc)
	if err != nil {
		return fmt.Errorf("init: marshal scenario: %w", err)
	}
	content := "# Generated by `sift init`. Edit as needed.\n# Run: sift run -c " + filepath.Base(path) + "\n\n" + string(b)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return fmt.Errorf("init: write %s: %w", path, err)
	}
	return nil
}

func printInitResult(outPath string, det initDetection) {
	fmt.Println()
	fmt.Println("Sift init")
	fmt.Printf("  ✓ %s\n", det.Detail)
	if det.Kind == "openapi" {
		fmt.Printf("  ✓ Endpoints added to scenario: %d\n", det.Endpoints)
	} else {
		fmt.Printf("  ✓ Base URL: %s\n", det.BaseURL)
	}
	fmt.Printf("  ✓ Wrote %s\n", outPath)
	fmt.Println()
	fmt.Println("Next:")
	fmt.Printf("  Run load test:     sift run -c %s\n", outPath)
	fmt.Printf("  Quick local scan:  sift scan -target %s --passive\n", det.BaseURL)
	fmt.Println()
}

func isRegularFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

func displayPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return rel
}
