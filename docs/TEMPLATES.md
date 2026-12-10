# Templates

Sift runs YAML detection templates: its own native format and the common
Nuclei `http:`, `dns:`, `tcp:` and `ssl:` formats. Templates are data, not
code, so they are reviewable and shareable, but they still go through the same
authorization gate as every other probe.

## Two ways to run one

CLI:

```sh
Sift templates --target https://example.com --templates ./my-templates
Sift templates --target https://example.com --templates one.yaml --json
```

Dashboard: Security view -> **Nuclei Templates** panel. Pick a ready example
or load any `.yaml` file from your local `nuclei-templates` checkout with
**Load YAML file...**, then Run. After a run you can issue a certificate that
covers those findings only. Writing YAML by hand is optional.

## Authorization

The same gate as every scan: the target must be in scope and the ticket (when
the policy needs one) is recorded in the audit log.

```sh
# loopback or lab target with a ticket
Sift templates --target http://127.0.0.1:8080 --templates ./t.yaml --authorized TICKET-1

# evaluate the policy without sending anything
Sift templates --target https://example.com --templates ./t.yaml --dry-run
```

Useful gate flags: `--authorized`, `--allow <pattern>` (repeatable),
`--allow-all`, `--policy`, `--audit-log`, `--notify-webhook`, `--rate`,
`--budget`, `--dry-run`.

## Template format

Native example (fires when the target does not send an HSTS header):

```yaml
id: example-missing-hsts
info:
  name: Example - missing Strict-Transport-Security
  severity: low
  cwe: CWE-319
requests:
  - path: /
    matchers:
      - type: word
        words: ["strict-transport-security"]
        part: header
        negative: true
```

Nuclei-format example (same idea, Nuclei keys):

```yaml
id: example-missing-csp
info:
  name: Example - missing Content-Security-Policy
  severity: low
requests:
  - path: /
    matchers:
      - type: word
        words: ["content-security-policy"]
        part: header
        negative: true
```

### Supported subset

- **Protocols**: `http` (default), `dns` (A/AAAA/CNAME/MX/NS/TXT/SRV/PTR),
  `tcp` (inputs with per-step read sizes, `tls`), `ssl` (certificate and TLS
  metadata as JSON plus DSL variables).
- **Matchers**: `status`, `word`, `regex`, `size`, `binary`, `dsl`, `xpath`.
  `condition: and` (default) or `or`, `negative`, `case-insensitive`, and
  `part: header|body|all`.
- **Extractors**: `regex`, `json`, `dsl`, `kval`, `xpath`.
- **Payloads**, including `batteringram` attack type, raw requests and
  per-request headers.

### Deliberately unsupported

`headless`, `javascript`, `code`, `file` and `dast` templates, and workflows.
A template that uses them is rejected with a clear error instead of silently
mis-firing.

## Loading a directory

A directory loads best-effort: every parseable template is kept and each
unsupported file is reported with its reason instead of aborting the run.
Duplicate ids are fatal. Point it at a `nuclei-templates` checkout and only
the unsupported protocols are reported:

```sh
Sift templates --target https://example.com --templates ~/nuclei-templates/http
```

The compat rate can be reproduced with the measuring test (it skips unless the
corpus path is set):

```sh
SIFT_NUCLEI_CORPUS="$HOME/nuclei-templates" go test ./internal/scanner/templates/ \
  -run TestNucleiCorpusCompatRate -v
```

## Certificates

The dashboard's templates panel can issue a findings-only `ss-cert/v3`
certificate (`profile: templates`) for the run's findings, with JSON, HTML and
PDF downloads. The certificate is signed and verifiable like any other Sift
certificate; it covers only what the templates found.
