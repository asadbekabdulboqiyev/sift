# Installation and operations

Install, configure, deploy, build and troubleshoot Sift.

> Moved out of the repository README on 2026-12-22 without changes to the
> content, so the README can stay a short landing page. Links were rewritten
> only to keep resolving from this location.

## System Requirements

### Runtime / Usage
- **Supported OS (source/binaries):** Linux, macOS, Windows (per project tooling and release targets)
- **Go (for source builds / `go install`):** Go **1.26.12+** (the module pins the patch: older 1.26 patches carry reachable stdlib advisories)
- **Network testing permissions:** Explicit authorization for target systems
- **File descriptor limits:** High-concurrency tests may require raising OS limits (e.g. `ulimit -n` on Unix-like systems)

### Optional Dependencies (feature-specific)
- **Node.js:** For verifier tooling/scripts in `web/verifier` and related checks (if you use those workflows)
- **Docker / Docker Compose:** For containerized runs and compose-based deployments
- **kubectl / Helm / Kubernetes cluster:** For Kubernetes/Helm deployments
- **Chrome/Chromium:** For browser-based pentest/crawl/auth features (`--use-browser`, browser auth flows)
- **Caddy/nginx/ingress controller/cert-manager:** For TLS termination and hardened external exposure (deployment-dependent)

---

## Installation

Sift can be installed in multiple ways depending on your environment and operational needs.

### macOS

#### Option A: Build from source (recommended for latest local state)
```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
./scripts/install-local.sh 0.20.2
# or: make install
```
This builds all binaries, installs them to `$(go env GOBIN)` (or `$SIFT_INSTALL_DIR`), and performs macOS signing/launch checks.

#### Option B: Go install
```bash
for pkg in sift sift-replay sift-scan sift-dashboard sift-master sift-worker; do
  go install "github.com/asadbekabdulboqiyev/sift/cmd/${pkg}@latest"
done
export PATH="$PATH:$(go env GOPATH)/bin"
sift version
```
`replay`, `scan`, `dashboard`, `master` and `worker` are separate binaries; install all six.

#### Option C: Release installer script (review before running)
```bash
curl -fsSL -o install.sh https://raw.githubusercontent.com/asadbekabdulboqiyev/sift/v3.0.1-sovereign-apex/scripts/install.sh
less install.sh
./install.sh v3.0.1-sovereign-apex
```
Notes:
- The script downloads release archives, verifies checksums (and can verify signatures if `cosign` is installed), installs binaries, and performs macOS signature/launch validation.
- Use `SIFT_INSTALL_DIR` to control install location.

#### Option D: Build all binaries manually
```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
./scripts/build-all.sh 0.20.2
# binaries in ./bin
```

### Linux

#### Option A: Build from source
```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
./scripts/install-local.sh 0.20.2
# or: make build && copy ./bin/* to a PATH directory
```

#### Option B: Go install
```bash
for pkg in sift sift-replay sift-scan sift-dashboard sift-master sift-worker; do
  go install "github.com/asadbekabdulboqiyev/sift/cmd/${pkg}@latest"
done
export PATH="$PATH:$(go env GOPATH)/bin"
```
All six binaries are required for the `replay`, `scan`, `dashboard`, `master` and `worker` commands.

#### Option C: Release installer script
```bash
curl -fsSL -o install.sh https://raw.githubusercontent.com/asadbekabdulboqiyev/sift/v3.0.1-sovereign-apex/scripts/install.sh
less install.sh
./install.sh v3.0.1-sovereign-apex
```

#### Option D: Release archives (manual)
1. Download the appropriate archive for your OS/architecture from [GitHub Releases](https://github.com/asadbekabdulboqiyev/sift/releases).
2. Verify checksums (`checksums.txt`) and signatures if provided (`cosign`).
3. Extract the archive and place binaries in a directory on your `PATH` (e.g. `/usr/local/bin` or `~/.local/bin`).

### Windows

#### Option A: Go install
```powershell
foreach ($pkg in @('sift','sift-replay','sift-scan','sift-dashboard','sift-master','sift-worker')) {
  go install "github.com/asadbekabdulboqiyev/sift/cmd/$pkg@latest"
}
# Ensure %GOPATH%\bin or Go bin path is in PATH
sift version
```
Install all six binaries: `replay`, `scan`, `dashboard`, `master` and `worker` are separate executables.

#### Option B: Release archives (manual)
1. Download the Windows archive for your architecture from [GitHub Releases](https://github.com/asadbekabdulboqiyev/sift/releases).
2. Verify checksums/signatures if available.
3. Extract (ZIP) and add the extracted directory to your `PATH`.
4. Run `sift.exe version` (or `sift version` if extension resolution is configured).

#### Option C: Build from source
```powershell
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
go build ./cmd/sift
# Build additional binaries as needed (sift-dashboard, sift-master, etc.)
```

### Install from Source

```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift

# Build all binaries for current platform
./scripts/build-all.sh 0.20.2
# or
make build

# Optional: install locally (with macOS signing/launch checks on Darwin)
./scripts/install-local.sh 0.20.2
```

Produced binaries (local build): `Sift`, `Sift-dashboard`, `Sift-master`, `Sift-worker`, `Sift-replay`, `Sift-scan` (canonical names). Build/install scripts also create lowercase aliases: `sift`, `sift-dashboard`, `sift-master`, `sift-worker`, `sift-replay`, `sift-scan` for cross-platform CLI usage.

### Install with Go

```bash
for pkg in sift sift-replay sift-scan sift-dashboard sift-master sift-worker; do
  go install "github.com/asadbekabdulboqiyev/sift/cmd/${pkg}@latest"
done
export PATH="$PATH:$(go env GOPATH)/bin"
```

Alternatively, `./scripts/install.sh --go` installs the same six binaries from the module proxy. `go install .../cmd/sift@latest` alone is now enough for every command: `replay`, `scan`, `dashboard`, `master` and `worker` are embedded in `sift` and run in-process (the standalone executables above remain available and unchanged for existing scripts; set `SIFT_SUBCOMMAND_EXEC=1` to force the legacy sibling-binary dispatch).

### Release Binaries and Verification

Release packaging is configured in `.goreleaser.yaml` and may include:
- Platform archives for multiple binaries and OS/arch targets
- `checksums.txt` (SHA-256)
- SBOM artifacts and signatures (when release pipeline runs with configured tooling)

General verification workflow:
```bash
# Example (adjust artifact names)
sha256sum -c checksums.txt --ignore-missing

# If cosign signatures/certificates are present
cosign verify-blob \
  --certificate <artifact>.pem \
  --signature <artifact>.sig \
  <artifact>
```

Always download from the official repository release page and verify integrity before installation.

### Docker

#### Build images from source
```bash
# Main/all-in-one image (per Dockerfile)
docker build -t sift:0.20.2 .

# Distributed images
docker build -f Dockerfile.master -t sift-master:0.20.2 .
docker build -f Dockerfile.worker -t sift-worker:0.20.2 .
```

#### Run examples
```bash
# CLI help
docker run --rm sift:0.20.2 --help

# Dashboard (bind to localhost on host)
docker run --rm -p 127.0.0.1:8888:8888 sift:0.20.2 dashboard -listen 0.0.0.0:8888 --insecure
```

> Container defaults, entrypoints, and exposed ports may differ by image. Review the corresponding `Dockerfile`/compose configuration before production use.

### Docker Compose (Fleet/Dashboard)

A sample compose file is provided at `deploy/docker-compose.yml`.

```bash
docker compose -f deploy/docker-compose.yml build
docker compose -f deploy/docker-compose.yml up -d
```

A hardened overlay is also provided for TLS-terminating reverse-proxy exposure patterns:
```bash
# Public-style secure overlay (configure domain/TLS first)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.secure.yml up -d

# Local validation overlay (no public DNS/ACME)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.secure.yml -f deploy/docker-compose.secure.local.yml up -d
```

Important notes:
- Review networking, auth, token, and security settings before use.
- Secure overlays require proxy/TLS configuration (see `deploy/reverse-proxy/` and `docs/DEPLOYMENT-HARDENING.md`).
- Some master/worker healthcheck/flag behaviors depend on binary capabilities; validate against your built image/version.

### Kubernetes / Helm

Kubernetes assets are provided under `deploy/`:
- Helm chart: `deploy/charts/sift/`
- Ingress template: `deploy/charts/sift/templates/ingress.yaml` (`ingress.*` values)
- CRD/operator assets: `deploy/crds/`, `deploy/operator/`
- HPA example: `deploy/hpa/worker-hpa.yaml`

Typical workflow (adapt to your cluster and image registry):
```bash
# Example Helm install (local chart)
helm upgrade --install sift deploy/charts/sift \
  --namespace sift --create-namespace
```

Before deploying:
- Review chart values (`deploy/charts/sift/values.yaml`)
- Configure images, resources, security context, networking, and ingress/TLS as needed
- Validate RBAC/CRD/operator requirements for your environment
- Consult `docs/K8S.md`, `docs/DISTRIBUTED.md`, and `docs/DEPLOYMENT-HARDENING.md`

### systemd (Distributed Worker)

A systemd unit and env template are provided for worker nodes:
- `deploy/systemd/sift-worker.service`
- `deploy/systemd/worker.env.example`

High-level setup:
```bash
# Install binary (example path used by unit)
sudo install -m 0755 ./bin/Sift-worker /usr/local/bin/Sift-worker

# Create config directory and env file
sudo mkdir -p /etc/Sift /var/lib/Sift
sudo cp deploy/systemd/worker.env.example /etc/Sift/worker.env
sudoedit /etc/Sift/worker.env

# Install and start service
sudo cp deploy/systemd/sift-worker.service /etc/systemd/system/sift-worker.service
sudo systemctl daemon-reload
sudo systemctl enable --now sift-worker
sudo systemctl status sift-worker
```

Review and harden user/group creation, file permissions, `NOFILE` limits, and network exposure according to your environment.

### Package Manifests

Repository includes packaging manifests/templates under `packaging/`:
- Homebrew formula: `packaging/homebrew/sift.rb`
- Scoop manifest: `packaging/scoop/Sift.json`
- WinGet manifests: `packaging/winget/Sift.yaml`, `packaging/winget/Sift.installer.yaml`

These files are useful for packaging/distribution workflows, but availability in upstream package registries may depend on publication status. Check the repository/release documentation for current distribution channels.

### Verify Installation and Update on macOS

If you do not see new commands (`simulate`, `xray`) or new dashboard views (**Insights**, **Report**), verify the installed binary and running process:

```bash
# 1) Confirm which binary and version you are running
which -a sift
sift version
sift --help | rg "simulate|xray"

# 2) Rebuild and install latest local build (from repo root)
cd /path/to/sift
git pull
./scripts/build-all.sh 0.20.2
SIFT_INSTALL_DIR="$HOME/.local/bin" ./scripts/install-local.sh 0.20.2
./scripts/install-local.sh 0.20.2

# 3) Verify again
sift version
```

If the dashboard UI looks outdated:
```bash
# Restart dashboard with the updated binary
pkill -f "sift dashboard" || true
pkill -f "Sift-dashboard" || true
sift dashboard -listen 127.0.0.1:8888
# or: Sift-dashboard -listen 127.0.0.1:8888
```
Then open `http://127.0.0.1:8888` and **hard refresh** (`Cmd+Shift+R`) to clear cached UI assets.

---

## Reports, Artifacts, SLA Gates, and Exit Codes

### Reports and Artifacts
![Dashboard Report View](images/03-report.png)

- CLI run reports (terminal)
- JSON/TXT report files (commonly under `reports/`)
- Optional timeline CSV and debug/capture artifacts (feature/flag dependent)
- Scan/pentest exports in supported formats (command/flag dependent)
- Evidence bundles and sidecars (VPMP workflows)
- Twin model/simulation outputs (`reports/twin/` by default)
- X-Ray sample/report artifacts

### SLA and Regression Gates
- SLA thresholds (examples): `--expect-p99-ms`, `--expect-error-rate`, `--expect-min-rps`
- Baseline comparison: `--compare <baseline.json>` with `--regress-pct`
- Scenario-level SLA settings are supported in scenario configs
- `simulate run/compare` supports breach-probability gating for planning workflows (see command help)

### Exit Codes (common)
- `0` — Success
- `1` — Runtime/setup/configuration error
- `2` — SLA or regression gate failure (command-dependent)
- Other command-specific non-zero codes may apply (e.g. authorization/policy denial, simulation breach gate, bounty verification states)

Always check command help/output for exact behavior in your workflow.

---

## Configuration and Environment Variables

Sift is primarily CLI/config-file driven. Some scripts and deployment assets also use environment variables.

### Common Examples

| Variable | Used by | Purpose |
|---|---|---|
| `SIFT_INSTALL_DIR` | `scripts/install.sh`, `scripts/install-local.sh` | Override installation directory |
| `VERSION` | build/release scripts, Make targets | Set build/version string |
| `RELEASE` / `DIST_DIR` | `scripts/build-all.sh` | Control release/cross-build output behavior |
| `SIFT_TOKEN` | `deploy/docker-compose.yml` | Shared control-plane secret; Compose maps it to `SIFT_MASTER_TOKEN` and `SIFT_WORKER_TOKEN`. Leave it empty only on an isolated host — empty disables auth. |
| `SIFT_MASTER_TOKEN` / `SIFT_WORKER_TOKEN` | master/worker binaries, generated deploy compose | Preferred secret source for the master and workers. Prefer env over `-token`, which is visible in the process list. |
| `URL`, `USERS`, `DURATION` | `./start.sh` (convenience launcher) | Quick local launcher overrides |

### Notes
- Command-line flags take precedence in most CLI workflows.
- Deployment manifests (compose/helm/systemd) may define additional variables or config files (e.g. `worker.env`).
- Review scripts/manifests before use in production-like environments.

---

## Deployment and Infrastructure Hardening

Sift is self-hosted; operators are responsible for secure deployment, network exposure, TLS termination, and compliance controls.

### Provided Assets
- **Reverse-proxy/TLS configs:** `deploy/reverse-proxy/Caddyfile`, `deploy/reverse-proxy/Caddyfile.local`, `deploy/reverse-proxy/nginx.conf`
- **Secure Compose overlays:** `deploy/docker-compose.secure.yml`, `deploy/docker-compose.secure.local.yml`
- **Kubernetes ingress template:** `deploy/charts/sift/templates/ingress.yaml` with `ingress.*` values in `deploy/charts/sift/values.yaml`
- **Guide:** `docs/DEPLOYMENT-HARDENING.md`

### Hardening Guidance (high level)
- Terminate TLS at a trusted reverse proxy/ingress/load balancer; enforce HTTPS
- Keep dashboard/master/worker/data services on private networks where possible
- Protect control surfaces with strong auth, origin controls, IP allowlists/VPN, and least-privilege networking
- Harden containers/services (non-root, read-only FS where possible, dropped capabilities, resource limits, probes)
- Harden databases (TLS, private access, least-privilege roles, secret rotation, backups/PITR)
- Run authorized re-scans/validation after deployment changes

See `docs/DEPLOYMENT-HARDENING.md` for detailed checklists and examples.

---

## Project Structure

```text
.
├── api/                  # Public Go API
├── cmd/                  # CLI entrypoints and binaries
│   ├── sift/
│   ├── sift-dashboard/
│   ├── sift-master/
│   ├── sift-worker/
│   ├── sift-replay/
│   └── sift-scan/
├── internal/             # Core implementation packages
├── examples/             # Scenarios and demo applications
├── docs/                 # Documentation
├── web/                  # Web/verifier assets
├── website/              # Website/static materials
├── deploy/               # Docker Compose, Helm chart, reverse proxy, systemd, operator/CRD assets
├── migrations/           # PostgreSQL schema migrations (enterprise storage)
├── packaging/            # Homebrew/Scoop/WinGet manifests
├── scripts/              # Build/install/deploy/helper scripts
├── Dockerfile*           # Container build definitions
├── Makefile              # Build/test/dev targets
└── .goreleaser.yaml      # Release packaging/signing/SBOM configuration
```

---

## Build, Test, and Development

### Build
```bash
make build
./scripts/build-all.sh 0.20.2
```

### Test and Validation
```bash
go build ./...
go test ./...
make test
make vet
make lint
make verify
```

`make verify` (when available in your checkout/toolchain) runs the full local gate (build/vet/format/tests/Linux build/security checks as configured).

### Local Run from Source
```bash
go run ./cmd/sift --help
go run ./examples/demo_server.go
```

### Useful Targets
```bash
make help
make version
make demo-verified
make verifier
```

> Some targets/scripts require additional tools (e.g. Node.js, `gosec`, Docker). See the `Makefile` and `scripts/` for details.

---

## Troubleshooting

### `sift: command not found`
- Ensure the install directory is on your `PATH` (e.g. `$(go env GOPATH)/bin` or `$SIFT_INSTALL_DIR`).
- Re-run installation or verify binary names/locations.

### Latest version or new features not visible (macOS/CLI/dashboard)
- Check installed binaries and version: `which -a sift && sift version`.
- Rebuild/reinstall: `./scripts/build-all.sh 0.20.2 && ./scripts/install-local.sh 0.20.2`.
- If another copy is earlier in `PATH` (e.g. `~/go/bin` vs `~/.local/bin`), update/remove the stale one or adjust `PATH`.
- For dashboard UI, restart the dashboard process and hard refresh the browser (`Cmd+Shift+R`).
- Confirm the running dashboard serves latest APIs: `curl -sS http://127.0.0.1:8888/api/version`.

### macOS reports “killed” / code signature issues
- Use `./scripts/install-local.sh` or `make sign` (source repo) to re-sign installed binaries.
- Avoid copying binaries in ways that break executable validation; prefer the provided install scripts.

### Dashboard not reachable
- Confirm listen address/port (`-listen` / flags, default `127.0.0.1:8888`).
- If binding to non-loopback addresses, ensure required auth flags or explicit insecure mode are set as intended.
- Check firewall/container/proxy port mappings.

### Digital Twin fit fails (latency percentiles / unusable data)
- `simulate fit` (and dashboard Twin "Load latest run") requires a report with usable, positive latency percentile evidence (`p50/p95/p99`).
- Runs with no measurable successful latency samples or incompatible/old report data cannot be modeled; use a completed run report with valid latency statistics.
- Current Sift versions record request timing even for failed attempts; if a target is unreachable, latency may still be present but error rate will be high and the run may not be suitable for capacity modeling.

### High load tests produce errors or instability
- Increase OS file descriptor limits (`ulimit -n`).
- Reduce concurrency/rate or increase target capacity.
- Use warmup/pre-warm options and validate target/network constraints.

### Scan/pentest blocked by policy
- Register/verify authorization (`sift authorize`, `sift audit`) and pass the correct ticket/flags.
- Check allowlists/scope/rate/budget/dry-run settings.

### Distributed workers do not connect
- Verify master/worker addresses, ports, and firewall rules.
- Check tokens/TLS settings and advertised addresses.
- Review `docs/DISTRIBUTED.md` and deployment manifests.

---
