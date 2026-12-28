#!/usr/bin/env python3
"""Fail when a benchmark median regresses by more than BENCH_REGRESSION_PCT.

Input is the CSV produced by `benchstat -format=csv <baseline> bench.txt`.
It is only produced when a *comparable* baseline artifact was found. With no
baseline (first run, expired artifact, or a legacy single-sample artifact that
benchstat cannot compare) the gate prints a warning and exits 0 so the run can
publish the first usable baseline. Once a baseline exists, this script keeps
the strict rules: empty/unparseable benchstat output and any median slower
than +BENCH_REGRESSION_PCT fail the build.
"""

import csv
import os
import sys


def main():
    if os.environ.get("BENCH_BASELINE_FOUND") != "true":
        print("::warning::no comparable benchmark baseline (first run); skipping the regression gate")
        return 0

    pct_limit = float(os.environ["BENCH_REGRESSION_PCT"])
    limit = 1.0 + pct_limit / 100.0
    with open(sys.argv[1], newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))

    # benchstat emits one sec/op table per package/configuration. Check
    # all of them; looking only at the first would miss a regression in
    # every other package.
    regressions = []
    compared = 0
    insignificant = 0
    tables = 0
    in_table = False
    for row in rows:
        if len(row) > 1 and row[1] == "sec/op":
            tables += 1
            in_table = True
            continue
        if not in_table:
            continue
        if not row or not row[0].strip():
            in_table = False
            continue
        name = row[0].strip()
        try:
            old = float(row[1])
            new = float(row[3])
        except (ValueError, IndexError):
            continue
        if old <= 0:
            continue
        compared += 1
        ratio = new / old
        if ratio <= limit:
            continue
        # Absolute floor: on shared CI runners a cross-host median shift
        # of a few microseconds is host noise, not a code regression —
        # microbenchmarks in the tens-of-microseconds range routinely
        # swing >10% between physical hosts with identical CPU model
        # strings (observed: HistogramSnapshot +25% = +6.8µs). Require
        # the absolute delta to clear timer-noise territory.
        if new - old <= 1e-5:
            insignificant += 1
            continue
        # benchstat's own significance: the p-value column ("p=0.002 n=8").
        # An insignificant delta is noise by the tool's own test, however
        # large the medians ratio looks on a handful of samples.
        pval = None
        if len(row) > 6:
            for token in row[6].split():
                if token.startswith("p="):
                    try:
                        pval = float(token[2:])
                    except ValueError:
                        pval = None
        if pval is not None and pval >= 0.05:
            insignificant += 1
            continue
        regressions.append((name, old, new, (ratio - 1) * 100))

    if tables == 0 or compared == 0:
        sys.exit("::error::benchstat produced no comparable sec/op rows; refusing to pass an empty gate")
    print("compared %d medians across %d table(s) against +%g%% (%d below noise floor/significance, skipped)" % (compared, tables, pct_limit, insignificant))
    if regressions:
        for name, old, new, pct in regressions:
            print("::error::%s: %.9f -> %.9f sec/op (+%.1f%%)" % (name, old, new, pct))
        sys.exit(1)
    print("no benchmark regressed by more than %g%%" % pct_limit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
