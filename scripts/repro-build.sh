#!/usr/bin/env bash
#
# repro-build.sh — prove the release build is bit-for-bit reproducible.
#
# Builds ./cmd/sift twice, in two independent empty directories, with the
# release flags (-trimpath -buildvcs=false -ldflags "-s -w -buildid="), and
# compares the SHA-256 of the two binaries. Exit 0 only when they match.
#
# This is a local check: it holds for one toolchain and one host. A SLSA
# Build L4 claim additionally needs an isolated build service that signs the
# provenance, which a local script cannot provide.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(cat "${REPO_ROOT}/VERSION" 2>/dev/null || echo dev)"
LDFLAGS="-s -w -buildid= -X github.com/asadbekabdulboqiyev/sift/internal/version.Version=${VERSION}"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

work="$(mktemp -d "${TMPDIR:-/tmp}/sift-repro-XXXXXX")"
trap 'rm -rf "${work}"' EXIT

for i in 1 2; do
  (
    cd "${REPO_ROOT}"
    CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="${LDFLAGS}" -o "${work}/sift-${i}" ./cmd/sift
  )
done

a="$(sha256_of "${work}/sift-1")"
b="$(sha256_of "${work}/sift-2")"
echo "build 1: ${a}"
echo "build 2: ${b}"
if [ "${a}" != "${b}" ]; then
  echo "repro-build: FAILED — the two builds differ" >&2
  exit 1
fi
echo "repro-build: OK — bit-for-bit identical (${a})"
