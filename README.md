# XMATR GPU Sharing

XMATR is an open, distributed GPU computing network. This repository contains the
artifacts that can be used directly by external adopters: the control plane, the
node client, task template SDKs, protocol specifications, examples, and public
documentation.

## Repository layout

```
xmatr-control-plane/   Rust control plane (Task API, Scheduler, node mTLS channel)
```

## Status

Early P0 walking skeleton. See the issue tracker for the current work packages.

## Building

Requires a recent stable Rust toolchain (see `rust-toolchain.toml`).

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Running the control plane locally

The control plane needs PostgreSQL and Redis. A convenience compose file is
provided for local development:

```sh
docker compose up -d postgres redis
./scripts/gen_certs.sh
cargo run -p xmatr-control-plane
```

Then:

```sh
curl -s http://127.0.0.1:8090/health
```

Configuration is read from environment variables (see `xmatr-control-plane/.env.example`).
