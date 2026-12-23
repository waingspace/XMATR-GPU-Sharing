# syntax=docker/dockerfile:1
# XMATR control plane image (API 8090 + mTLS node channel 8091 + Scheduler).
# The binary is self-contained: templates are embedded at compile time
# (include_str!) and PostgreSQL migrations run from the embedded sqlx migrator,
# so the runtime image carries only the binary plus TLS tooling.
#
# Both stages are pinned by image digest (reproducible builds, S3). The builder
# toolchain is fixed at Rust 1.89 to match rust-toolchain.toml / CI; 1.80 cannot
# build the current Cargo.lock (edition2024 deps). `--locked` rejects a stale
# lockfile. The runtime runs as a non-root user.

# --- builder ----------------------------------------------------------------
FROM rust@sha256:d7fc7de78bb8c1469933aeecbf801314d30d7d6e9f0578bba4cfa285bfa37fe6 AS builder
WORKDIR /app

# Build deps for aws-lc-sys (ring provider): a C toolchain + cmake; nasm for
# x86_64 assembly. ca-certificates/git let cargo fetch the registry over HTTPS.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential cmake pkg-config nasm ca-certificates git \
 && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY xmatr-protocol ./xmatr-protocol
COPY xmatr-control-plane ./xmatr-control-plane
COPY xmatr-templates ./xmatr-templates
COPY xmatr-node ./xmatr-node
COPY xmatr-certgen ./xmatr-certgen
COPY templates ./templates
COPY infra ./infra

RUN cargo build --release --locked -p xmatr-control-plane

# --- runtime ----------------------------------------------------------------
FROM debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app
COPY --from=builder /app/target/release/xmatr-control-plane /usr/local/bin/xmatr-control-plane
RUN chmod 0755 /usr/local/bin/xmatr-control-plane

USER appuser
EXPOSE 8090 8091
ENTRYPOINT ["/usr/local/bin/xmatr-control-plane"]
