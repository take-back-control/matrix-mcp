# syntax=docker/dockerfile:1.7

# Multi-stage build → distroless runtime.
# Final image ~25-35 MiB (Rust release binary + glibc-shared libraries).
# Compatible with our existing PSS-restricted namespace conventions.

# The MSRV (`rust-version` in Cargo.toml), exactly: matrix-sdk 0.20.1
# declares 1.96 (as 0.19.1 did), so a builder on 1.96.0 is what makes
# that floor a gate.
# The patch-level tag, not `1.96-bookworm`, which floats (it was 1.96.1
# when this was pinned).
ARG RUST_VERSION=1.96.0
# Digest pinned to rust:1.96.0-bookworm (OCI index). Update with:
#   TOKEN=$(curl -s "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/rust:pull" | jq -r .token)
#   curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" -H "Authorization: Bearer $TOKEN" \
#     "https://registry-1.docker.io/v2/library/rust/manifests/${RUST_VERSION}-bookworm" | grep docker-content-digest
FROM rust:${RUST_VERSION}-bookworm@sha256:5e2214abe154fe26e39f64488952e5c991eeed1d6d6da7cc8381ae83927f0cfc AS builder

# Empty directory copied into the runtime image as the data directory.
RUN mkdir /empty

WORKDIR /build

# `opus` (via opusic-sys) builds libopus from C source via CMake.
# The rust:1.96.0-bookworm image has gcc but not cmake; install it here
# so the build script can produce libopus.a for static linking. We
# don't need cmake at runtime — only during `cargo build`.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*

# libopus is linked statically, which the distroless runtime (no
# libopus.so) depends on. Since `opus` 0.4 that comes from `opusic-sys`'s
# default `bundled` feature, which builds libopus with CMake and emits
# `rustc-link-lib=static=opus` unconditionally.

# Cache dependencies separately from source: copy manifest first, build a
# stub, then copy real source. This means `cargo build` only re-runs the
# slow dependency compile if Cargo.toml / Cargo.lock change.
COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && \
    echo 'fn main() { println!("dep stub"); }' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src target/release/deps/matrix_mcp* target/release/matrix-mcp*

# Release identity, compiled in by `src/build_info.rs` through `option_env!`
# (an ARG is in the environment of every RUN below it). Declared after the
# dependency layer so a new tag does not rebuild every crate. CI passes the
# tag and the commit; a local `docker build` passes neither and the binary
# says `unstamped`.
ARG MATRIX_MCP_VERSION=""
ARG MATRIX_MCP_REVISION=""

# Now the real source.
COPY src ./src
COPY ui ./ui
RUN cargo build --release --locked

# Ask the binary what it was stamped with and refuse to ship it unless that
# is exactly what was passed in. This is the stale-binary guard: a cached
# layer, a malformed tag or a stamp that never reached rustc all end here
# rather than in a pod that reports someone else's release.
RUN expected="matrix-mcp ${MATRIX_MCP_VERSION:-unstamped} ${MATRIX_MCP_REVISION:-unstamped}" \
    && actual="$(./target/release/matrix-mcp --version)" \
    && if [ "$actual" != "$expected" ]; then \
         echo "binary identity mismatch: built '$actual', expected '$expected'" >&2; \
         exit 1; \
       fi \
    && echo "binary identity: $actual"

# Distroless runtime: no shell, no apt, no package manager. Smaller surface.
# `cc` variant includes glibc + ca-certs which we need for HTTPS to MAS / Synapse.
# Digest pinned to gcr.io/distroless/cc-debian13:nonroot (OCI index). Update via:
#   curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" \
#     "https://gcr.io/v2/distroless/cc-debian13/manifests/nonroot" | grep docker-content-digest
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

# Standard OCI annotations. `image.source` is what makes a registry link the
# package back to its repository — without it the GHCR package page shows no
# code, no README and no licence, which is a poor front door for something
# people are meant to self-host.
LABEL org.opencontainers.image.source="https://github.com/take-back-control/matrix-mcp" \
      org.opencontainers.image.url="https://github.com/take-back-control/matrix-mcp" \
      org.opencontainers.image.documentation="https://github.com/take-back-control/matrix-mcp#readme" \
      org.opencontainers.image.title="matrix-mcp" \
      org.opencontainers.image.description="Remote MCP server exposing Matrix — including E2EE rooms — to AI clients, with a Claude Code channel surface" \
      org.opencontainers.image.licenses="MIT"

# The same identity the binary reports on `/version` and in `serverInfo`, so
# a registry manifest can be checked against a running pod without pulling.
# ARGs do not cross stages, hence declared again.
ARG MATRIX_MCP_VERSION=""
ARG MATRIX_MCP_REVISION=""
LABEL org.opencontainers.image.version="${MATRIX_MCP_VERSION:-unstamped}" \
      org.opencontainers.image.revision="${MATRIX_MCP_REVISION:-unstamped}"

WORKDIR /app
COPY --from=builder /build/target/release/matrix-mcp /app/matrix-mcp

# Non-root by default (distroless `nonroot` user, UID 65532). Matches
# a typical PSS-restricted Kubernetes security context (no privilege
# escalation, drop ALL capabilities, read-only root filesystem).
# A new named volume takes over this ownership, so the non-root user can write to it.
COPY --from=builder --chown=65532:65532 /empty /var/lib/matrix-mcp

USER nonroot:nonroot

EXPOSE 3000
ENTRYPOINT ["/app/matrix-mcp"]
