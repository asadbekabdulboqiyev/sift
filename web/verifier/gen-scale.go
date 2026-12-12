//go:build ignore

// gen-scale.go — produce a large, valid, signed bundle + sidecar for the scale
// check. It is a benchmark instrument, not part of the module: the `ignore`
// build tag keeps it out of `go build ./...`, and it is run explicitly:
//
//	go run web/verifier/gen-scale.go <records> <output-prefix>
//
// The keys and records are fixed, so two runs produce the same bytes and the
// timings in docs/BENCHMARKS.md can be compared across machines and commits.
// It uses the package's own producer API (BuildCommit, AggregateRecords,
// Bundle.Sign), so the fixture is real signed evidence, never a hand-written
// mock.

package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"strconv"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/honesty"
)

func fixedKeypair(seed byte) *attest.Keypair {
	s := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(s)
	pub := priv.Public().(ed25519.PublicKey)
	return &attest.Keypair{Private: priv, Public: pub}
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run web/verifier/gen-scale.go <records> <output-prefix>")
		os.Exit(2)
	}
	total, err := strconv.Atoi(os.Args[1])
	if err != nil || total < 4 {
		fmt.Fprintln(os.Stderr, "gen-scale: records must be an integer >= 4")
		os.Exit(2)
	}
	out := os.Args[2]

	const workers = 4
	per := total / workers
	coord := fixedKeypair(0x11)
	run := attest.Run{
		Target:     "https://demo.sift.dev/api/checkout",
		Profile:    "constant-rps",
		DurationNS: 10_000_000_000,
		PlannedRPS: attest.Decimal("1000.000"),
	}

	var all []attest.Record
	var values []int64
	var count uint64
	var sum uint64
	list := make([]attest.WorkerBundle, 0, workers)
	for wi := 0; wi < workers; wi++ {
		kp := fixedKeypair(byte(0x20 + wi))
		id := fmt.Sprintf("edge-%02d", wi+1)
		recs := make([]attest.Record, per)
		for i := 0; i < per; i++ {
			recs[i] = attest.Record{
				Seq:       uint64(i + 1),
				Worker:    id,
				StartNS:   int64(1_000_000_000 + wi*1_000_000 + i*100_000),
				LatencyNS: int64(1_200_000 + (i%50)*10_000),
				Status:    200,
				Bytes:     4096,
			}
		}
		ordered := attest.SortRecords(recs)
		all = append(all, ordered...)
		commit, err := attest.BuildCommit(kp, recs)
		if err != nil {
			panic(err)
		}
		stats, err := attest.AggregateRecords(ordered, 0, false, 0)
		if err != nil {
			panic(err)
		}
		list = append(list, attest.WorkerBundle{
			ID:        id,
			PublicKey: attest.PublicKeyHex(kp.Public),
			Commit:    commit,
			Aggregate: attest.WorkerAgg{
				Count: stats.Count, SumLatencyNS: stats.SumLatencyNS,
				MinNS: stats.MinNS, MaxNS: stats.MaxNS, Hist: stats.Hist,
			},
		})
		for _, r := range ordered {
			sum += uint64(r.LatencyNS)
			count++
			values = append(values, r.LatencyNS)
		}
	}

	achievedMilli, err := honesty.AchievedRPSMilli(count, run.DurationNS)
	if err != nil {
		panic(err)
	}
	rps, err := attest.DecimalFromMilli(achievedMilli)
	if err != nil {
		panic(err)
	}
	sorted := honesty.SortValues(values)
	b := attest.Bundle{
		Format:    attest.FormatID,
		CreatedAt: "2026-12-01T09:30:00Z",
		Tool:      attest.Tool{Name: "Sift", Version: "1.4.0-scale"},
		Run:       run,
		Workers:   list,
		Aggregate: attest.Aggregate{
			Count: count, SumLatencyNS: sum,
			P50NS: honesty.Percentile(sorted, honesty.PPM50),
			P95NS: honesty.Percentile(sorted, honesty.PPM95),
			P99NS: honesty.Percentile(sorted, honesty.PPM99),
			RPS:   rps, COCorrected: false,
		},
	}
	dropped, err := honesty.DroppedSamples(1000_000, run.DurationNS, count)
	if err != nil {
		panic(err)
	}
	b.Integrity = attest.Integrity{
		ScheduleAccuracyPPM: honesty.ScheduleAccuracyPPM(1000_000, achievedMilli),
		DroppedSamples:      dropped,
		AchievedRPS:         rps,
		PlannedRPS:          run.PlannedRPS,
	}
	if err := b.Sign(coord); err != nil {
		panic(err)
	}
	if err := attest.SaveBundle(b, out+".json"); err != nil {
		panic(err)
	}
	f, err := os.Create(out + ".samples.jsonl") // #nosec G304 -- output prefix is an operator argument of a local benchmark tool
	if err != nil {
		panic(err)
	}
	if err := attest.WriteSamples(f, all); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
	fmt.Printf("gen-scale: %s.json + sidecar, %d signed records\n", out, count)
}
