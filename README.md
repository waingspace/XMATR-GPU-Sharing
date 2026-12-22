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
curl -s http://127.0.0.1:8090/health/ready
```

Configuration is read from environment variables (see `xmatr-control-plane/.env.example`).

### Health and readiness semantics (S3)

- `/health` is a liveness probe and always returns `200 {"status":"ok"}` while the
  process is up.
- `/health/ready` is a readiness probe and returns `200` only when **both** the
  task queue (`queue`) and PostgreSQL (`db`) are reachable; otherwise `503`.
  - `db` is `false` (and the endpoint returns `503`) when no `DATABASE_URL` is
    configured — the data plane is intentionally disabled in the WP-1 skeleton
    until DB-backed persistence lands (WP-2). Configure `DATABASE_URL` (e.g. via
    the compose file) for `db` to report `true`.
  - When Redis is unreachable and `XMATR_ALLOW_QUEUE_FALLBACK=true`, the control
    plane starts on a non-durable, non-shared in-memory queue and reports
    `queue_degraded: true` with `queue: false`.

## Skeleton subset and deferred work

This P0 skeleton is a forward-compatible subset of the `08` protocol schema:
optional `LeaseAssign` / `NodeRegister` fields are accepted and echoed but not
yet semantically modeled. Known deferrals tracked for later work packages:

- **S4 / WP-5**: `POST /v1/tasks` does not yet validate `template_id` against a
  template catalog (`TODO(WP-5)` in `xmatr-control-plane/src/api.rs`).
- **S6 / WP-6**: `scripts/gen_certs.sh` enforces `CA:FALSE` and random serials on
  leaf certs for local dev; production node-cert issuance (real CA, ed25519
  `node_id` bound to cert CN) is hardened in WP-6.

