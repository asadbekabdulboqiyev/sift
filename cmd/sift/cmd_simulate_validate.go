package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

// cmd_simulate_validate.go - `Sift simulate validate`: compare a model
// prediction with measured evidence, with leakage verification when a
// canonical manifest is provided.

// simulateValidate implements: Sift simulate validate --model <path> --actual <report.json> [--scenario <name>|--result <sim.json>] [--manifest <path>] [--update-model] [--split-json ... --leakage-json ... --dataset-json ...] [--require-no-leakage] [--strict-validation|--strict-no-leakage] --out <dir>
func simulateValidate(args []string) {
	fs := flag.NewFlagSet("simulate validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	modelPath := fs.String("model", "", "path to twin-model.json (optional if --result provided; required with --update-model)")
	actualPath := fs.String("actual", "", "path to measured actual report JSON (required)")
	resultPath := fs.String("result", "", "path to simulation result JSON (optional; if omitted, simulate from model+scenario)")
	scenario := fs.String("scenario", "normal", "scenario preset/name when simulating from model")
	seed := fs.Int64("seed", 42, "PRNG seed when simulating from model")
	outDir := fs.String("out", defaultTwinOutDir, "directory for validation artifacts")
	updateModel := fs.Bool("update-model", false, "persist derived validation record into the model artifact at --model")
	manifestPath := fs.String("manifest", "", "path to canonical dataset manifest JSON for provenance-based leakage verification")
	splitJSON := fs.String("split-json", "", "JSON object describing split/provenance metadata (caller-provided)")
	leakageJSON := fs.String("leakage-json", "", "JSON object describing leakage guard/proof metadata (caller-provided)")
	datasetJSON := fs.String("dataset-json", "", "JSON object describing dataset/provenance metadata (caller-provided)")
	requireNoLeakage := fs.Bool("require-no-leakage", false, "fail if leakage metadata is not explicitly enforced and proven (legacy metadata gate)")
	strictValidation := fs.Bool("strict-validation", false, "fail if manifest/provenance is missing, verification unverified, overlap detected, or leakage not proven absent")
	strictNoLeakage := fs.Bool("strict-no-leakage", false, "alias of --strict-validation for leakage enforcement")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			simulateUsage()
			return
		}
		simulateUsage()
		exitProcess(1)
	}
	if strings.TrimSpace(*actualPath) == "" || fs.NArg() > 0 {
		simulateUsage()
		exitProcess(1)
	}
	if *updateModel && strings.TrimSpace(*modelPath) == "" {
		fatal(fmt.Errorf("simulate validate: --update-model requires --model"))
	}
	strict := *strictValidation || *strictNoLeakage
	splitMeta, err := parseSplitMetaFlag(*splitJSON)
	if err != nil {
		fatal(fmt.Errorf("simulate validate: --split-json: %w", err))
	}
	datasetMeta, err := parseDatasetMetaFlag(*datasetJSON)
	if err != nil {
		fatal(fmt.Errorf("simulate validate: --dataset-json: %w", err))
	}
	metadataLeakage, err := parseLeakageMetaFlag(*leakageJSON)
	if err != nil {
		fatal(fmt.Errorf("simulate validate: --leakage-json: %w", err))
	}
	manifest, ver, manifestResolvedPath, verr := resolveValidateManifest(*manifestPath, *actualPath, *resultPath, *modelPath, splitMeta, datasetMeta)
	if verr != nil {
		fatal(fmt.Errorf("simulate validate: %w", verr))
	}
	leakageMeta := buildEffectiveLeakageGuard(metadataLeakage, manifest, ver, manifestResolvedPath)
	if strict {
		if err := enforceStrictLeakageVerification(leakageMeta, ver, manifest != nil); err != nil {
			fatal(fmt.Errorf("simulate validate: %w", err))
		}
	} else if *requireNoLeakage {
		// Legacy metadata gate: require explicit enforced+proven flags in caller metadata,
		// but never treat metadata-only claims as verified without manifest/provenance.
		if metadataLeakage == nil || !metadataLeakage.Enforced || !metadataLeakage.Proven {
			reason := "no leakage proof provided"
			if metadataLeakage != nil && strings.TrimSpace(metadataLeakage.Reason) != "" {
				reason = metadataLeakage.Reason
			} else if metadataLeakage != nil {
				reason = "leakage not explicitly enforced+proven by provided metadata"
			}
			fatal(fmt.Errorf("simulate validate: no-leakage requirement not satisfied (%s)", reason))
		}
	}

	actual, err := report.LoadReport(*actualPath)
	if err != nil {
		fatal(fmt.Errorf("simulate validate: load actual report: %w", err))
	}
	var res twin.Result
	var model twin.Model
	haveModel := false
	if strings.TrimSpace(*resultPath) != "" {
		b, rerr := os.ReadFile(*resultPath)
		if rerr != nil {
			fatal(fmt.Errorf("simulate validate: read result: %w", rerr))
		}
		if rerr := json.Unmarshal(b, &res); rerr != nil {
			fatal(fmt.Errorf("simulate validate: decode result: %w", rerr))
		}
	}
	if strings.TrimSpace(*modelPath) != "" {
		m, merr := twin.LoadModel(*modelPath)
		if merr != nil {
			fatal(fmt.Errorf("simulate validate: %w", merr))
		}
		model = m
		haveModel = true
	}
	if strings.TrimSpace(*resultPath) == "" {
		if !haveModel {
			fatal(fmt.Errorf("simulate validate: --model is required when --result is not provided"))
		}
		sc, serr := twin.Preset(strings.ToLower(strings.TrimSpace(*scenario)), model)
		if serr != nil {
			fatal(fmt.Errorf("simulate validate: %w", serr))
		}
		sim, simErr := twin.Simulate(model, sc, *seed)
		if simErr != nil {
			fatal(fmt.Errorf("simulate validate: %w", simErr))
		}
		res = sim
	}
	cmp := twin.ComparePredictionToActual(res, *actual)
	status, driftStatus, statusNote := twin.ComparisonValidationStatus(cmp)
	assumptions := []string{
		"Prediction-vs-actual compares model-based simulated estimates to the provided actual report as validation evidence (actual metrics are not fabricated).",
		"Comparable scenario/metric context is required for meaningful validation; caller must ensure alignment.",
		"Metadata-only leakage claims are not trusted as verified; verification requires manifest/provenance/ID checks when available.",
	}
	modelVersion := ""
	var modelParams map[string]any
	var modelAssumptions []string
	if haveModel && model.ModelInfo != nil {
		modelVersion = model.ModelInfo.Version
		if model.ModelInfo.Parameters != nil {
			modelParams = make(map[string]any, len(model.ModelInfo.Parameters))
			for k, v := range model.ModelInfo.Parameters {
				modelParams[k] = v
			}
		}
		modelAssumptions = model.ModelInfo.Assumptions
	}
	seedVal := res.SimulationSeed
	if seedVal == 0 {
		seedVal = res.Scenario.Seed
	}
	// Populate dataset provenance from actual file when missing.
	if datasetMeta == nil {
		datasetMeta = &twin.DatasetRef{}
	}
	if strings.TrimSpace(datasetMeta.Kind) == "" {
		datasetMeta.Kind = "report"
	}
	if strings.TrimSpace(datasetMeta.Path) == "" {
		if abs, aerr := filepath.Abs(*actualPath); aerr == nil {
			datasetMeta.Path = abs
		} else {
			datasetMeta.Path = *actualPath
		}
	}
	if strings.TrimSpace(datasetMeta.Hash) == "" {
		if h, herr := hashFileSHA256Hex(datasetMeta.Path); herr == nil {
			datasetMeta.Hash = h
		}
	}
	if datasetMeta.Records == 0 {
		// The report counter is uint64 but the provenance field is int. Clamp
		// instead of wrapping: a 32-bit build must not turn a large request
		// count into a negative record count (gosec G115).
		datasetMeta.Records = clampUint64ToInt(actual.TotalRequests)
	}
	if strings.TrimSpace(datasetMeta.ID) == "" {
		datasetMeta.ID = filepath.Base(datasetMeta.Path)
	}
	cmpCopy := cmp
	validationRecord := twin.ValidationRecord{
		SchemaVersion:      "sift.twin-validation/v1",
		Kind:               "compare",
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		ModelVersion:       modelVersion,
		Parameters:         modelParams,
		Assumptions:        append(assumptions, modelAssumptions...),
		Dataset:            datasetMeta,
		Split:              splitMeta,
		Leakage:            leakageMeta,
		Manifest:           manifest,
		ManifestPath:       manifestResolvedPath,
		VerificationStatus: leakageMeta.Status,
		Verification:       &ver,
		Comparison:         &cmpCopy,
		BacktestStatus:     status,
		DriftStatus:        driftStatus,
		ValidationNotes: []string{
			statusNote,
			"Comparison uses provided actual report as validation evidence.",
			"Leakage verification is provenance-based when manifest/data IDs/hashes are available; metadata-only claims are recorded as unverified.",
		},
	}
	record := map[string]any{
		"schema_version":            "sift.twin-validation/v1",
		"generated_at":              validationRecord.GeneratedAt,
		"model_version":             modelVersion,
		"simulation_seed":           seedVal,
		"scenario":                  res.Scenario.Name,
		"parameters":                modelParams,
		"assumptions":               validationRecord.Assumptions,
		"dataset":                   datasetMeta,
		"split":                     splitMeta,
		"leakage":                   leakageMeta,
		"manifest_path":             manifestResolvedPath,
		"verification_status":       leakageMeta.Status,
		"verification":              ver,
		"simulated_not_measured":    true,
		"derived_validation_status": status,
		"derived_drift_status":      driftStatus,
		"comparison":                cmp,
		"validation_record":         validationRecord,
		"actual_report": map[string]any{
			"name": actual.Name, "duration": actual.Duration.String(), "rps": actual.RPS,
			"p95_ms": durationMS(actual.Overall.P95), "p99_ms": durationMS(actual.Overall.P99), "error_rate_pct": actual.ErrorRatePct,
		},
	}
	if manifest != nil {
		record["manifest"] = manifest
	}
	if *updateModel && haveModel {
		model.ApplyValidationRecord(validationRecord)
		saved, serr := twin.SaveModel(*modelPath, model)
		if serr != nil {
			fatal(fmt.Errorf("simulate validate: update model: %w", serr))
		}
		record["updated_model_path"] = saved
		record["updated_model_info"] = model.ModelInfo
	}
	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		fatal(fmt.Errorf("simulate validate: create output dir: %w", err))
	}
	outPath := filepath.Join(*outDir, "validation-compare.json")
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		fatal(fmt.Errorf("simulate validate: encode validation artifact: %w", err))
	}
	if err := atomicWriteFile(outPath, append(data, '\n'), 0o600); err != nil {
		fatal(fmt.Errorf("simulate validate: write %s: %w", outPath, err))
	}
	fmt.Printf("validation artifact: %s\n", outPath)
	fmt.Printf("  scenario: %s (seed %d, model %s)\n", res.Scenario.Name, seedVal, fallback(modelVersion, "unknown"))
	fmt.Printf("  RPS:   actual %.2f vs predicted %.2f (error %.2f%%)\n", cmp.ActualRPS, cmp.PredictedRPS, cmp.RPSErrorPct)
	fmt.Printf("  p95:   actual %.2f ms vs predicted %.2f ms (MAE %.2f, error %.2f%%)\n", cmp.ActualP95, cmp.PredictedP95, cmp.P95MAE, cmp.P95ErrorPct)
	fmt.Printf("  p99:   actual %.2f ms vs predicted %.2f ms (MAE %.2f, error %.2f%%)\n", cmp.ActualP99, cmp.PredictedP99, cmp.P99MAE, cmp.P99ErrorPct)
	fmt.Printf("  derived status: %s (drift=%s)\n", status, driftStatus)
	if leakageMeta != nil {
		fmt.Printf("  leakage: enforced=%t proven=%t status=%s verified=%t\n", leakageMeta.Enforced, leakageMeta.Proven, fallback(leakageMeta.Status, "unverified"), leakageMeta.Verified)
		if strings.TrimSpace(leakageMeta.Reason) != "" {
			fmt.Printf("  leakage reason: %s\n", leakageMeta.Reason)
		}
	}
	if *updateModel && haveModel {
		fmt.Printf("  model updated:  %s\n", *modelPath)
	}
	for _, n := range cmp.Notes {
		fmt.Printf("  note: %s\n", n)
	}
	fmt.Printf("  note: estimates are model-based; actual values come from measured report evidence. metadata-only leakage claims are recorded as unverified.\n")
}

func resolveValidateManifest(manifestPath, actualPath, resultPath, modelPath string, split *twin.SplitSpec, dataset *twin.DatasetRef) (*twin.DatasetManifest, twin.LeakageVerification, string, error) {
	if strings.TrimSpace(manifestPath) != "" {
		abs := manifestPath
		if a, err := filepath.Abs(manifestPath); err == nil {
			abs = a
		}
		m, err := twin.LoadManifest(abs)
		if err != nil {
			return nil, twin.LeakageVerification{Status: twin.LeakageStatusUnverified, Summary: "unverified: failed to load manifest"}, "", err
		}
		ver := twin.VerifyManifestSeparation(m)
		return &m, ver, abs, nil
	}
	// No manifest provided: metadata alone cannot establish verified leakage-free result.
	// Construct a minimal manifest from available provenance hints for transparency but mark unverified.
	trainPath := strings.TrimSpace(resultPath)
	trainKind := "prediction_result"
	trainID := ""
	if trainPath == "" {
		trainPath = strings.TrimSpace(modelPath)
		trainKind = "model_or_prediction_source"
	}
	if split != nil {
		if strings.TrimSpace(split.TrainDataset) != "" {
			trainPath = split.TrainDataset
		}
	}
	opts := twin.ValidateManifestOptions{Strategy: "unknown", TrainPath: trainPath, TrainKind: trainKind, TrainID: trainID}
	if split != nil {
		if strings.TrimSpace(split.Strategy) != "" {
			opts.Strategy = split.Strategy
		}
		opts.TrainEnd = split.TrainEnd
		opts.ValidationStart = split.ValidationStart
		opts.BoundaryOrderField = split.BoundaryOrderField
		opts.SplitNotes = split.Notes
		opts.TrainRecordIDs = split.TrainIDs
		opts.ValidationRecordIDs = split.ValidationIDs
		if strings.TrimSpace(split.TrainDataset) != "" {
			opts.TrainID = split.TrainDataset
		}
		if strings.TrimSpace(split.ValidationSet) != "" {
			opts.ValidationID = split.ValidationSet
		}
	}
	if dataset != nil && opts.ValidationID == "" {
		opts.ValidationID = dataset.ID
	}
	m, err := twin.CreateValidateCompareManifest(actualPath, resultPath, opts)
	if err != nil {
		// Propagate the construction failure so the caller can fail with the
		// real cause instead of a generic "unverified" verdict.
		return nil, twin.LeakageVerification{Status: twin.LeakageStatusUnverified, Summary: "unverified: could not construct provenance manifest from metadata"}, "", err
	}
	ver := twin.VerifyManifestSeparation(m)
	// Force metadata-only path to unverified even if incidental fields looked separable, unless explicitly backed by strong IDs?
	// Keep verification logic result but provenance source is metadata; caller can still inspect. Strict mode will fail on unverified.
	ver.Summary = "unverified: metadata-only provenance (no manifest provided); " + strings.TrimSpace(ver.Summary)
	ver.Verified = false
	if ver.Status == twin.LeakageStatusVerifiedNoLeakage {
		ver.Status = twin.LeakageStatusUnverified
	}
	ver.Reasons = append([]string{"no canonical manifest provided; metadata-only claims cannot establish verified leakage-free result"}, ver.Reasons...)
	return &m, ver, "", nil
}
