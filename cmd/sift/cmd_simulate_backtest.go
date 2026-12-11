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

	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

// cmd_simulate_backtest.go - `Sift simulate backtest`: score a model on
// predicted/actual pairs, with the same leakage discipline as validate.

// simulateBacktest implements: Sift simulate backtest --input <pairs.json> [--model <twin-model.json> --update-model] [--manifest <path>] [--strict-validation|--strict-no-leakage] [--require-no-leakage] --out <dir>
func simulateBacktest(args []string) {
	fs := flag.NewFlagSet("simulate backtest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inputPath := fs.String("input", "", "path to JSON with predicted/actual arrays (required)")
	outDir := fs.String("out", defaultTwinOutDir, "directory for validation artifacts")
	modelPath := fs.String("model", "", "path to twin-model.json to update (optional; requires --update-model)")
	updateModel := fs.Bool("update-model", false, "persist derived backtest/drift status into the model artifact at --model")
	modelVersion := fs.String("model-version", "", "model version label to record")
	manifestPath := fs.String("manifest", "", "path to canonical dataset manifest JSON for provenance-based leakage verification")
	requireNoLeakage := fs.Bool("require-no-leakage", false, "fail if split/leakage metadata is missing or not explicitly enforced+proven (legacy metadata gate)")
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
	if strings.TrimSpace(*inputPath) == "" || fs.NArg() > 0 {
		simulateUsage()
		exitProcess(1)
	}
	if *updateModel && strings.TrimSpace(*modelPath) == "" {
		fatal(fmt.Errorf("simulate backtest: --update-model requires --model"))
	}
	strict := *strictValidation || *strictNoLeakage
	b, err := os.ReadFile(*inputPath)
	if err != nil {
		fatal(fmt.Errorf("simulate backtest: read input: %w", err))
	}
	var req struct {
		Predicted      []float64          `json:"predicted"`
		Actual         []float64          `json:"actual"`
		ModelRangeLow  float64            `json:"model_range_low"`
		ModelRangeHigh float64            `json:"model_range_high"`
		ModelVersion   string             `json:"model_version"`
		Parameters     map[string]any     `json:"parameters"`
		Assumptions    []string           `json:"assumptions"`
		Dataset        *twin.DatasetRef   `json:"dataset,omitempty"`
		Split          *twin.SplitSpec    `json:"split,omitempty"`
		Leakage        *twin.LeakageGuard `json:"leakage,omitempty"`
		Manifest       string             `json:"manifest,omitempty"`
	}
	if err := json.Unmarshal(b, &req); err != nil {
		fatal(fmt.Errorf("simulate backtest: decode input: %w", err))
	}
	if strings.TrimSpace(*manifestPath) == "" && strings.TrimSpace(req.Manifest) != "" {
		*manifestPath = strings.TrimSpace(req.Manifest)
	}
	manifest, ver, manifestResolvedPath, verr := resolveBacktestManifest(*manifestPath, *inputPath, req.Predicted, req.Actual, req.Split, req.Dataset)
	if verr != nil {
		fatal(fmt.Errorf("simulate backtest: %w", verr))
	}
	leakage := buildEffectiveLeakageGuard(req.Leakage, manifest, ver, manifestResolvedPath)
	if strict {
		if err := enforceStrictLeakageVerification(leakage, ver, manifest != nil); err != nil {
			fatal(fmt.Errorf("simulate backtest: %w", err))
		}
	} else if *requireNoLeakage {
		if req.Leakage == nil || !req.Leakage.Enforced || !req.Leakage.Proven {
			reason := "no leakage proof provided"
			if req.Leakage != nil && strings.TrimSpace(req.Leakage.Reason) != "" {
				reason = req.Leakage.Reason
			} else if req.Leakage != nil {
				reason = "leakage not explicitly enforced+proven by provided metadata"
			}
			fatal(fmt.Errorf("simulate backtest: no-leakage requirement not satisfied (%s)", reason))
		}
	}
	bt := twin.BacktestErrors(req.Predicted, req.Actual, req.ModelRangeLow, req.ModelRangeHigh)
	backtestStatus, driftStatus := bt.ValidationStatus()
	mv := strings.TrimSpace(*modelVersion)
	if mv == "" {
		mv = strings.TrimSpace(req.ModelVersion)
	}
	if req.Dataset == nil {
		req.Dataset = &twin.DatasetRef{}
	}
	if strings.TrimSpace(req.Dataset.Kind) == "" {
		req.Dataset.Kind = "pairs"
	}
	if strings.TrimSpace(req.Dataset.Path) == "" {
		if abs, aerr := filepath.Abs(*inputPath); aerr == nil {
			req.Dataset.Path = abs
		} else {
			req.Dataset.Path = *inputPath
		}
	}
	if strings.TrimSpace(req.Dataset.Hash) == "" {
		if h, herr := hashFileSHA256Hex(req.Dataset.Path); herr == nil {
			req.Dataset.Hash = h
		}
	}
	if req.Dataset.Records == 0 {
		n := len(req.Predicted)
		if len(req.Actual) < n {
			n = len(req.Actual)
		}
		req.Dataset.Records = n
	}
	if strings.TrimSpace(req.Dataset.ID) == "" {
		req.Dataset.ID = filepath.Base(req.Dataset.Path)
	}
	assumptions := append([]string{
		"Train/validation separation must be verifiable from manifest/provenance (IDs/hashes/paths/boundaries); metadata-only claims are not trusted as verified.",
		"Predicted and actual samples must represent comparable scenarios/metrics.",
	}, req.Assumptions...)
	btCopy := bt
	validationRecord := twin.ValidationRecord{
		SchemaVersion:      "sift.twin-validation/v1",
		Kind:               "backtest",
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		ModelVersion:       mv,
		Parameters:         req.Parameters,
		Assumptions:        assumptions,
		Dataset:            req.Dataset,
		Split:              req.Split,
		Leakage:            leakage,
		Manifest:           manifest,
		ManifestPath:       manifestResolvedPath,
		VerificationStatus: leakage.Status,
		Verification:       &ver,
		Backtest:           &btCopy,
		BacktestStatus:     backtestStatus,
		DriftStatus:        driftStatus,
	}
	record := map[string]any{
		"schema_version":          "sift.twin-validation/v1",
		"generated_at":            validationRecord.GeneratedAt,
		"model_version":           mv,
		"parameters":              req.Parameters,
		"assumptions":             assumptions,
		"dataset":                 req.Dataset,
		"split":                   req.Split,
		"leakage":                 leakage,
		"manifest_path":           manifestResolvedPath,
		"verification_status":     leakage.Status,
		"verification":            ver,
		"backtest":                bt,
		"validation_status":       backtestStatus,
		"derived_backtest_status": backtestStatus,
		"derived_drift_status":    driftStatus,
		"validation_record":       validationRecord,
	}
	if manifest != nil {
		record["manifest"] = manifest
	}
	if *updateModel {
		model, merr := twin.LoadModel(*modelPath)
		if merr != nil {
			fatal(fmt.Errorf("simulate backtest: load model: %w", merr))
		}
		if mv == "" && model.ModelInfo != nil {
			mv = model.ModelInfo.Version
			record["model_version"] = mv
			validationRecord.ModelVersion = mv
		}
		note := fmt.Sprintf("backtest: status=%s drift=%s samples=%d mae=%.4f rmse=%.4f mape=%.2f%% leakage_status=%s leakage_verified=%t leakage_proven=%t",
			backtestStatus, driftStatus, bt.Samples, bt.MAE, bt.RMSE, bt.MAPE, fallback(leakage.Status, twin.LeakageStatusUnverified), leakage.Verified, leakage.Proven)
		validationRecord.ValidationNotes = append(validationRecord.ValidationNotes, note)
		model.ApplyValidationRecord(validationRecord)
		saved, serr := twin.SaveModel(*modelPath, model)
		if serr != nil {
			fatal(fmt.Errorf("simulate backtest: update model: %w", serr))
		}
		record["updated_model_path"] = saved
		record["updated_model_info"] = model.ModelInfo
	}
	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		fatal(fmt.Errorf("simulate backtest: create output dir: %w", err))
	}
	outPath := filepath.Join(*outDir, "validation-backtest.json")
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		fatal(fmt.Errorf("simulate backtest: encode artifact: %w", err))
	}
	if err := atomicWriteFile(outPath, append(data, '\n'), 0o600); err != nil {
		fatal(fmt.Errorf("simulate backtest: write %s: %w", outPath, err))
	}
	fmt.Printf("backtest artifact: %s\n", outPath)
	fmt.Printf("  samples=%d MAE=%.4f RMSE=%.4f MAPE=%.2f%% drift=%s ood=%t status=%s\n", bt.Samples, bt.MAE, bt.RMSE, bt.MAPE, bt.Drift, bt.OutOfDomain, backtestStatus)
	fmt.Printf("  leakage: status=%s verified=%t proven=%t\n", fallback(leakage.Status, twin.LeakageStatusUnverified), leakage.Verified, leakage.Proven)
	if strings.TrimSpace(leakage.Reason) != "" {
		fmt.Printf("  leakage reason: %s\n", leakage.Reason)
	}
	if *updateModel {
		fmt.Printf("  model updated:  %s\n", *modelPath)
	}
	for _, n := range bt.Notes {
		fmt.Printf("  note: %s\n", n)
	}
}

func resolveBacktestManifest(manifestPath, inputPath string, predicted, actual []float64, split *twin.SplitSpec, dataset *twin.DatasetRef) (*twin.DatasetManifest, twin.LeakageVerification, string, error) {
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
	m, ver, err := twin.ComputeBacktestManifestFromInput(inputPath, predicted, actual, split, dataset)
	if err != nil {
		// Surface the provenance failure: silently returning a nil error here
		// would let a broken manifest fall through as merely "unverified".
		return nil, twin.LeakageVerification{Status: twin.LeakageStatusUnverified, Summary: "unverified: could not compute provenance manifest"}, "", err
	}
	// Metadata-only/computed-without-manifest cannot be trusted as verified.
	ver.Verified = false
	if ver.Status == twin.LeakageStatusVerifiedNoLeakage {
		ver.Status = twin.LeakageStatusUnverified
	}
	ver.Summary = "unverified: metadata-only provenance (no manifest provided); " + strings.TrimSpace(ver.Summary)
	ver.Reasons = append([]string{"no canonical manifest provided; metadata-only claims cannot establish verified leakage-free result"}, ver.Reasons...)
	return &m, ver, "", nil
}
