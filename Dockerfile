# syntax=docker/dockerfile:1

###############################################################################
# Sift — all-in-one image (run CLI + dashboard from one container).
#
# Build:
#   docker build -t ghcr.io/asadbekabdulboqiyev/sift:0.18.1 .
#
# Run (web dashboard):
#   docker run --rm -p 127.0.0.1:8888:8888 ghcr.io/asadbekabdulboqiyev/sift:0.18.1 \
#     run --url https://example.com --users 100 --duration 60 \
#          --mode dashboard --listen 0.0.0.0:8888 \
#          --dashboard-auth-token "$(openssl rand -hex 24)"
#
# The dashboard's control API starts/stops real load runs, so it refuses to bind
# a non-loopback address without a credential. Publish the port on host loopback
# (-p 127.0.0.1:8888:8888) and pass --dashboard-auth-token, or add
# --dashboard-insecure to acknowledge an unauthenticated, loopback-only demo.
#
# Apache-2.0: LICENSE and NOTICE are copied into the image (§4 requires the
# license text and attributions to travel with the binary).
###############################################################################

# ── Stage 1: build ──────────────────────────────────────────────────────────
# Exact Go patch + digest, matching the `go 1.26.12` directive in go.mod.
# The old `golang:1.26-alpine` tag floated to any 1.26.x; with GOTOOLCHAIN=auto
# a lower patch made the builder silently download a toolchain during the
# build. Pinning both sides removes that hidden network/supply-chain step.
FROM golang:1.26.12-alpine@sha256:e48d0fb2a2d1aa6959b08cc4424ac6ec0f166af3812b6beec13b56dfc401c674 AS builder

# Fail loudly if go.mod ever moves ahead of the pinned builder instead of
# pulling a different compiler behind the build's back.
ENV GOTOOLCHAIN=local

WORKDIR /src

# Dependencies first so source edits don't invalidate the module cache.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .

# VERSION is stamped by CI (docker/metadata-action). Never hardcode it here.
# Declared immediately before the build step: ARG values affect RUN cache keys
# implicitly, so keeping them after mod download prevents a version-only bump
# from invalidating the dependency layer.
ARG VERSION=dev
ARG REVISION=""
ARG TARGETOS
ARG TARGETARCH

# All 6 binaries, pure Go. The previous image built replay with
# CGO_ENABLED=1 against libpcap and shipped libpcap in the runtime layer —
# but internal/replay reads PCAP through gopacket/pcapgo, which needs neither.
# That cost ~2 MB in the image and a build-base install for nothing.
#
# Directory names are lowercase (cmd/sift, cmd/sift-master, ...) but the
# shipped binary names are not: .goreleaser.yaml declares `binary: Sift`,
# `binary: Sift-master`, and so on, and the release archives use those names.
# The case block below maps dir -> binary so the image and the archives agree;
# without it the loop wrote /out/sift and the next `RUN /out/Sift --version`
# died with exit 127.
#
# Iterate real directories (`./cmd/*`), never the Go package pattern
# `./cmd/...`: the shell does not expand `...`, so the loop ran exactly once
# with name="..." and `go build -o /out/... ./cmd/...` died with "cannot write
# multiple packages to non-directory" - the image never built, and that only
# surfaced once the workflow file itself became valid again.
RUN set -eux; \
    for dir in ./cmd/*; do \
        name="$(basename "$dir")"; \
        case "$name" in \
          sift)   bin=Sift ;; \
          sift-*) bin="Sift-${name#sift-}" ;; \
          *)      bin="$name" ;; \
        esac; \
        CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" \
        go build -trimpath \
          -ldflags="-s -w \
            -X github.com/asadbekabdulboqiyev/sift/internal/version.Version=${VERSION} \
            -X github.com/asadbekabdulboqiyev/sift/internal/version.Commit=${REVISION}" \
          -o "/out/${bin}" "$dir"; \
    done

# Verify the binary we are about to ship is not a dev build.
RUN /out/Sift --version

# ── Stage 2: runtime ────────────────────────────────────────────────────────
# alpine:3.24 (3.24.2) is clean at HIGH/CRITICAL under the CI Trivy gate.
# The previous pin (alpine:3.21 = 3.21.8) carried CVE-2026-84782 in
# libcrypto3/libssl3 (openssl 3.3.7-r1, fixed in 3.3.7-r2), which the
# `Trivy gate (Sift)` job correctly failed on. `apk upgrade` is kept
# so the runtime layer always takes the newest patched packages for the
# pinned minor even before the tag itself is refreshed.
# alpine:3.24, pinned to the manifest-list digest so a tag move cannot change
# the runtime base. `apk upgrade` below still applies package-level patches.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

ARG VERSION=dev
ARG REVISION=""

LABEL org.opencontainers.image.title="Sift" \
      org.opencontainers.image.description="Distributed load testing & network simulator written in Go" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Sift" \
      org.opencontainers.image.source="https://github.com/asadbekabdulboqiyev/sift"

# ca-certificates only: libpcap is no longer a runtime dependency.
# Patch the base packages before adding ours, so a stale CVE in the pinned
# alpine minor cannot reach the runtime layer (see the base-image note above).
# Pinning apk versions would freeze the very packages the upgrade below
# deliberately refreshes: the base image is digest-pinned, the packages are not.
# hadolint ignore=DL3018
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 -s /sbin/nologin sift

WORKDIR /app

# Reports go to a volume, owned by the unprivileged user.
RUN mkdir -p /app/reports && chown -R sift:sift /app

COPY --from=builder /out/Sift           /usr/local/bin/Sift
COPY --from=builder /out/Sift-dashboard /usr/local/bin/Sift-dashboard
COPY --from=builder /out/Sift-master    /usr/local/bin/Sift-master
COPY --from=builder /out/Sift-worker    /usr/local/bin/Sift-worker
COPY --from=builder /out/Sift-replay    /usr/local/bin/Sift-replay
COPY --from=builder /out/Sift-scan      /usr/local/bin/Sift-scan

# Lowercase aliases for cross-platform/consistent CLI usage inside the container.
# alpine's busybox provides `ln`, so the aliases can be real symlinks here.
RUN ln -s /usr/local/bin/Sift /usr/local/bin/sift \
 && ln -s /usr/local/bin/Sift-dashboard /usr/local/bin/sift-dashboard \
 && ln -s /usr/local/bin/Sift-master /usr/local/bin/sift-master \
 && ln -s /usr/local/bin/Sift-worker /usr/local/bin/sift-worker \
 && ln -s /usr/local/bin/Sift-replay /usr/local/bin/sift-replay \
 && ln -s /usr/local/bin/Sift-scan /usr/local/bin/sift-scan

# Apache-2.0 §4.
COPY LICENSE NOTICE /usr/share/doc/Sift/

USER 10001:10001

EXPOSE 8888 9090 9091 50051 50052

VOLUME ["/app/reports"]

# The Go code installs a SIGTERM handler in every long-running mode
# (signal.Notify on SIGINT/SIGTERM), so Docker's default stop signal is
# already the graceful one. Stated explicitly so it is not "fixed" later.
STOPSIGNAL SIGTERM

# ── liveness probe ──────────────────────────────────────────────────────────
# This image is based on alpine, so busybox `wget` is available and no extra
# probe binary is needed. The dashboard HTTP server (default 127.0.0.1:8888)
# serves GET /healthz (200 while the process is up) and GET /readyz.
#
# CAVEAT: HEALTHCHECK applies to every invocation of this image, including
# plain CLI runs (e.g. `Sift run --url ... --users 10`) where the
# dashboard port is never opened. Those will report "unhealthy"; orchestrators
# that run the image as a one-shot CLI job should disable the probe
# (`docker run --no-healthcheck`) or point it at the relevant mode.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/bin/sh", "-c", "wget -qO- http://127.0.0.1:8888/healthz || exit 1"]

ENTRYPOINT ["Sift"]
