# Test fixtures

`quick-test.json` is a small, sanitized load-test report against a local
`127.0.0.1` target. It is tracked here because `internal/baseline` and
`cmd/sift` tests need a stable input on a clean checkout; the top-level
`reports/` directory stays gitignored because it holds generated scan output.

Do not put credentials, tokens or customer data in this directory.
