# syntax=docker/dockerfile:1
# XMATR control plane image (API 8090 + mTLS node channel 8091 + Scheduler).
# The binary is self-contained: templates are embedded at compile time
# (include_str!) and PostgreSQL migrations run from the embedded sqlx migrator,
# so the runtime image carries only the binary plus TLS tooling.

# --- builder ----------------------------------------------------------------
FROM rust:1.80-slim-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY xmatr-protocol ./xmatr-protocol
COPY xmatr-control-plane ./xmatr-control-plane
COPY xmatr-templates ./xmatr-templates
COPY xmatr-node ./xmatr-node
COPY templates ./templates
COPY infra ./infra

RUN cargo build --release -p xmatr-control-plane

# --- runtime ----------------------------------------------------------------
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app/target/release/xmatr-control-plane /usr/local/bin/xmatr-control-plane

EXPOSE 8090 8091
ENTRYPOINT ["/usr/local/bin/xmatr-control-plane"]
