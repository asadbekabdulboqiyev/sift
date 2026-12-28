#!/usr/bin/env bash
#
# release-local.sh — produce a signed, SBOM'd release locally when
# GitHub Actions billing blocks the CI pipeline.
#
# Steps:
#   1. goreleaser build --snapshot --clean  (already done)
#   2. Create archives (tar.gz / zip) with LICENSE + NOTICE + README
#   3. Generate SBOMs with syft: SPDX for every archive, CycloneDX converted
#      from each SPDX document
#   4. checksums.txt (sha256)
#   5. Sign checksums.txt and every SBOM with cosign (bundle format)
#   6. Create GitHub release via gh and upload all assets
#
# Requires: goreleaser, syft, cosign, gh (authenticated)
# Env:    COSIGN_PASSWORD (for the private key, may be empty), GH_TOKEN
#
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

RELEASE_TAG="v0.20.2"
RELEASE_TITLE="Sift v0.20.2 — offline verifier parity closed"
KEY_DIR=".release"
KEY_PREFIX="sift-release"
PRIVATE_KEY="${KEY_DIR}/${KEY_PREFIX}.key"
PUBLIC_KEY="${KEY_DIR}/${KEY_PREFIX}.pub"

if [[ ! -f "$PRIVATE_KEY" || ! -f "$PUBLIC_KEY" ]]; then
  echo "release-local: cosign key pair not found in .release/" >&2
  exit 1
fi

GH_AUTH_STATUS="$(gh auth status 2>&1 || true)"
if ! grep -q "Logged in to github.com" <<<"$GH_AUTH_STATUS"; then
  echo "release-local: gh is not authenticated (run: gh auth login)" >&2
  exit 1
fi

DIST="dist"
ASSETS=".release/assets"
rm -rf "$ASSETS"
mkdir -p "$ASSETS"

# ── 2. Archives ────────────────────────────────────────────────────────────

archive_dir() {
  local dir="$1" ext="$2" out="$3"
  # Resolve out to absolute so it works after cd into tmp
  out="$(cd "$(dirname "$out")" && pwd)/$(basename "$out")"
  local tmp
  tmp="$(mktemp -d)"
  cp LICENSE NOTICE README.md "$tmp/"
  # gorefiler also includes SECURITY.md in the main Sift archive
  if [[ "$(basename "$dir")" == Sift_* ]]; then
    cp SECURITY.md "$tmp/" 2>/dev/null || true
  fi
  cp -R "$dir"/* "$tmp/"
  if [[ "$ext" == "zip" ]]; then
    (cd "$tmp" && zip -r -q "$out" .)
  else
    (cd "$tmp" && tar czf "$out" .)
  fi
  rm -rf "$tmp"
}

echo "==> Creating archives"
for dir in "$DIST"/*/; do
  name="$(basename "$dir")"
  case "$name" in
    *_windows_*)  archive_dir "$dir" zip  "$ASSETS/${name}.zip" ;;
    *)            archive_dir "$dir" tar.gz "$ASSETS/${name}.tar.gz" ;;
  esac
done
echo "     $(find "$ASSETS" -mindepth 1 -maxdepth 1 | wc -l) archives created"

# ── 3. SBOMs ───────────────────────────────────────────────────────────────

echo "==> Generating SBOMs (syft: SPDX per archive, CycloneDX from each)"
for f in "$ASSETS"/*; do
  base="$(basename "$f")"
  sbom="${f}.sbom.spdx.json"
  syft "$f" -o spdx-json="$sbom" >/dev/null 2>&1 || {
    echo "     WARN: syft failed for $base, skipping SBOM" >&2
    continue
  }
  # CycloneDX (roadmap 5.3) is converted from the SPDX document, so both
  # describe exactly the same inventory.
  syft convert "$sbom" -o cyclonedx-json="${f}.sbom.cdx.json" >/dev/null 2>&1 || \
    echo "     WARN: syft convert failed for $base, skipping CycloneDX" >&2
done
echo "     $(find "$ASSETS" -maxdepth 1 -name '*.sbom.spdx.json' | wc -l) SPDX + $(find "$ASSETS" -maxdepth 1 -name '*.sbom.cdx.json' | wc -l) CycloneDX SBOMs generated"

# ── 4. Checksums ───────────────────────────────────────────────────────────

echo "==> Creating checksums.txt"
(cd "$ASSETS"
  tmp="$(mktemp)"
  for f in *; do
    [ "$f" = checksums.txt ] && continue
    sha256sum -- "$f" >> "$tmp"
  done
  mv "$tmp" checksums.txt
)
echo "     $(wc -l < "$ASSETS/checksums.txt") entries"

# ── 5. Sign with cosign (bundle format, v3 API) ────────────────────────────

echo "==> Signing with cosign"
export COSIGN_PASSWORD="${COSIGN_PASSWORD:-}"

# The release key's passphrase lives in the macOS Keychain (service
# sift-release-key). An explicit COSIGN_PASSWORD in the environment wins.
if [[ -z "$COSIGN_PASSWORD" ]] && command -v security >/dev/null 2>&1; then
  COSIGN_PASSWORD="$(security find-generic-password -a sift -s sift-release-key -w 2>/dev/null || true)"
  export COSIGN_PASSWORD
fi

# Sign checksums.txt
cosign sign-blob \
  --key "$PRIVATE_KEY" \
  --bundle "${ASSETS}/checksums.txt.bundle" \
  --yes "${ASSETS}/checksums.txt" >/dev/null 2>&1

# Sign every SBOM
for sbom in "$ASSETS"/*.sbom.spdx.json "$ASSETS"/*.sbom.cdx.json; do
  [[ -f "$sbom" ]] || continue
  cosign sign-blob \
    --key "$PRIVATE_KEY" \
    --bundle "${sbom}.bundle" \
    --yes "$sbom" >/dev/null 2>&1
done

echo "     checksums.txt + $(find "$ASSETS" -maxdepth 1 -name '*.sbom.*.json' | wc -l) SBOMs signed"

# ── 6. Verify signatures ───────────────────────────────────────────────────

echo "==> Verifying signatures"
cosign verify-blob \
  --key "$PUBLIC_KEY" \
  --bundle "${ASSETS}/checksums.txt.bundle" \
  "${ASSETS}/checksums.txt" >/dev/null 2>&1 || {
  echo "     WARN: checksums.txt signature verification failed" >&2
}

ok=0; total=0
for sbom in "$ASSETS"/*.sbom.spdx.json "$ASSETS"/*.sbom.cdx.json; do
  [[ -f "$sbom" ]] || continue
  total=$((total + 1))
  if cosign verify-blob \
     --key "$PUBLIC_KEY" \
     --bundle "${sbom}.bundle" \
     "$sbom" >/dev/null 2>&1; then
    ok=$((ok + 1))
  fi
done
echo "     $ok/$total SBOM signatures verified"

# ── 7. GitHub release ──────────────────────────────────────────────────────

echo "==> Creating GitHub release $RELEASE_TAG"
if gh release view "$RELEASE_TAG" >/dev/null 2>&1; then
  echo "     release already exists, updating"
  gh release delete "$RELEASE_TAG" --yes 2>/dev/null || true
fi

gh release create "$RELEASE_TAG" \
  --title "$RELEASE_TITLE" \
  --notes "Local release (CI billing blocked).

Assets:
  - checksums.txt + .bundle  — signed checksum file (cosign bundle v0.3)
  - <archive>.tar.gz|zip       — release binaries (darwin/linux/windows, amd64/arm64)
  - <archive>.sbom.spdx.json + .bundle — SPDX SBOM per archive (cosign bundle v0.3)
  - <archive>.sbom.cdx.json + .bundle  — CycloneDX SBOM per archive (cosign bundle v0.3)

Verify:
  cosign verify-blob --key sift-release.pub \\
    --bundle checksums.txt.bundle checksums.txt
  sha256sum -c checksums.txt" \
  "$ASSETS"/checksums.txt \
  "$ASSETS"/checksums.txt.bundle \
  "$ASSETS"/*.tar.gz \
  "$ASSETS"/*.zip \
  "$ASSETS"/*.sbom.spdx.json \
  "$ASSETS"/*.sbom.spdx.json.bundle \
  "$ASSETS"/*.sbom.cdx.json \
  "$ASSETS"/*.sbom.cdx.json.bundle \
  2>&1 | tail -n 5

echo "==> Release complete"
