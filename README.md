<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo.svg">
  <img src="assets/logo-dark.svg" alt="XMATR GPU Sharing" width="380">
</picture>

<br><br>

**An open, distributed GPU computing network.**

Turn scattered GPUs into a network you can actually submit work to —
signed task templates, isolated execution, verifiable results.

[![CI](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml/badge.svg)](https://github.com/waingspace/XMATR-GPU-Sharing/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)
![Status](https://img.shields.io/badge/status-P0%20walking%20skeleton-8dc21f)
![Node channel](https://img.shields.io/badge/node%20channel-mTLS-2f81f7)

<br>

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

</div>

---

## What is XMATR?

XMATR is an open, distributed GPU computing network. Instead of renting a whole
cluster, you connect idle GPUs across machines into a single queue and submit
batch work to it. The network runs signed task templates in isolated
environments and records the results so useful work can be verified after the
fact.

This repository is the **public home** of the project. It holds only the
artifacts external adopters can use directly: the control plane, the node
client, task template SDKs, protocol specifications, examples and public
documentation.

> The sections below describe the target shape of these artifacts. See
> [Status](#status) for what has actually landed.

## Why it feels different

<table>
  <tr>
    <td align="center" width="33%"><br>🌐<br><br><b>Open by design</b><br><br>Built from public artifacts — a control plane, a node client, SDKs and protocol specs — that anyone can inspect, build and run.<br><br></td>
    <td align="center" width="33%"><br>🧩<br><br><b>Signed task templates</b><br><br>Submit fixed, signed templates rather than arbitrary containers. The work the network accepts stays explicit and reviewable.<br><br></td>
    <td align="center" width="33%"><br>🔐<br><br><b>Mutually authenticated nodes</b><br><br>Nodes join over an mTLS channel, with hardware fingerprints and lease-based resource limits on the registry side.<br><br></td>
  </tr>
  <tr>
    <td align="center" width="33%"><br>⚙️<br><br><b>A real scheduler</b><br><br>Lease-based dispatch, timeouts and idempotent retries keep a queue of batch jobs moving across heterogeneous machines.<br><br></td>
    <td align="center" width="33%"><br>📦<br><br><b>Isolated execution</b><br><br>Each task gets its own sandbox with least privilege and signed inputs and outputs, so a node never has to trust the workload.<br><br></td>
    <td align="center" width="33%"><br>🧾<br><br><b>Verifiable results</b><br><br>An append-only audit trail makes it possible to check what ran, where it ran and what came back.<br><br></td>
  </tr>
</table>

## How it works

<div align="center">

| ① Submit | ② Schedule | ③ Execute | ④ Verify | ⑤ Record |
| :---: | :---: | :---: | :---: | :---: |
| Signed template | Queue + lease dispatch | Isolated run on a node | Result check | Audit trail |

</div>

1. **Submit** a signed task template through the Task API.
2. **Schedule** it: the queue leases the task to a suitable registered node.
3. **Execute** inside a per-task sandbox over the mTLS node channel.
4. **Verify** the returned result against the template's expectations.
5. **Record** the outcome in the audit trail.

## What's in this repository

| Path | What lives here |
| :--- | :--- |
| `xmatr-control-plane/` | Rust control plane — Task API, scheduler, node mTLS channel |
| `xmatr-templates/` | Rust crate: signed template manifests, catalog, sign/verify CLI |
| `templates/` | Shipped task templates (`gpu.benchmark.v1`, `image.transform.v1`) + runtimes |
| `sdk/` | `xmatr-sdk` Python client (TLS verification enforced) + cross-language manifest verifier |
| `xmatr-node/` | Rust node client + WP-4 Win32 supervisor isolation |
| `xmatr-protocol/` | Shared protocol types |
| `assets/` | Brand identity: `logo.svg`, `logo-dark.svg`, `icon.svg` |
| `.github/workflows/` | CI — fmt, clippy, build, test |
| `rust-toolchain.toml` | Pinned stable Rust toolchain |

The node client, task template SDKs, protocol specifications, examples and
public documentation are published here as they land.

## Quick start

Requires a recent stable Rust toolchain (see `rust-toolchain.toml`).

```sh
git clone https://github.com/waingspace/XMATR-GPU-Sharing.git
cd XMATR-GPU-Sharing
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### Testing

`cargo test` runs the full suite. The mTLS node-channel integration tests
(`tests/mtls.rs`) and revocation regression tests (`tests/node_registration_db.rs`)
require a real PostgreSQL and are gated on `XMATR_TEST_DATABASE_URL` — they
auto-skip locally when it is unset (CI provisions a Postgres service). To run
them locally, point the variable at a throwaway database:

```sh
XMATR_TEST_DATABASE_URL=postgres://xmatr:xmatr@127.0.0.1:5432/xmatr cargo test
```

### Database migrations

Schema migrations live in `infra/migrations/` and are applied automatically on
boot by `sqlx` (versions are recorded in `_sqlx_migrations`). The P0 schema is
idempotent — every object uses `IF NOT EXISTS` — so re-applying is a no-op.

Discipline:

- **Append-only after the first persistent deploy.** Once a migration file has
  run against a persistent database, do not edit it. `sqlx` checksum-verifies
  applied versions, so editing an applied migration makes the control plane
  fail-fast at boot with a checksum mismatch until the database is rebuilt or
  `_sqlx_migrations` is reset. Put subsequent changes in a **new** timestamped
  file (`infra/migrations/<YYYYMMDDHHMMSS>_<name>.sql`).
- **`IF NOT EXISTS` does not fix drift.** It only skips objects that do not
  exist yet; an object that already exists with a different definition is
  silently left alone. To change an existing object, add a new migration that
  `ALTER`s it — never repoint an existing `CREATE`.
- A regression suite (`tests/sql_schema.rs`, gated on `XMATR_TEST_DATABASE_URL`)
  verifies the eight core tables, idempotent re-runs, and the single-active-lease
  invariant (`uq_attempts_single_active`, including `VERIFYING`).

### Running the control plane locally

For a quick local run, bring up only the data-plane dependencies and run the
binary directly:

```sh
docker compose up -d postgres redis
./scripts/gen_certs.sh
cargo run -p xmatr-control-plane
```

For the full P0 stack (control plane + PostgreSQL 16 + Redis 7 + RustFS object
store) in one command, use the complete compose file:

```sh
cp .env.example .env            # fill in the REQUIRED values
./scripts/gen_certs.sh
docker compose up -d
docker compose ps
```

`docker-compose.yml` uses `${VAR:?required}` for every required variable, so
starting with a missing value fails loudly instead of booting an insecure stack.
See `RUNBOOK.md` for one-click bring-up, certificates, and the 8-category
incident runbook.

Then:

```sh
curl -s http://127.0.0.1:8090/health
curl -s http://127.0.0.1:8090/health/ready
```

### Registering a node locally (smoke)

`gen_certs.sh` also writes a sample node identity (`certs/node-identity.key`,
PKCS#8 DER) and a node client cert (`certs/node.crt` / `certs/node.key`) whose
CN is the full-length `node_id` the control plane binds to. With the control
plane running and `DATABASE_URL` configured, a node can register against it:

```sh
./scripts/gen_certs.sh                 # writes certs/{ca,server,node}.{crt,key} + node-identity.key
cargo run -p xmatr-control-plane       # terminal 1
XMATR_CA_CERT=certs/ca.crt \
XMATR_SECRETS_DIR=certs \
  cargo run -p xmatr-node               # terminal 2 — connects on 8091 and registers
```

The mTLS channel rejects the connection unless the cert CN equals the node's
`node_id`, the cert carries `clientAuth`, and the `NODE_REGISTER` signature
verifies against the ed25519 public key embedded in `node_id` — all satisfied by
the certs `gen_certs.sh` produces.

Configuration is read from environment variables (see `.env.example` for the
compose stack and `xmatr-control-plane/.env.example` for the binary).

### Health and readiness semantics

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

## Status

Early **P0 walking skeleton**. The public repository is being seeded artifact by
artifact; the issue tracker carries the current work packages. Expect rough
edges, small APIs and frequent changes while the first end-to-end path is
being proven.

### Skeleton subset and deferred work

This P0 skeleton is a forward-compatible subset of the `08` protocol schema:
optional `LeaseAssign` / `NodeRegister` fields are accepted and echoed but not
yet semantically modeled. Known deferrals tracked for later work packages:

- **WP-5 (done)**: `POST /v1/tasks` validates `template_id` against a signed,
  publisher-trusted template catalog and validates task input against the
  manifest `input_schema`; unknown/missing templates and invalid input are
  rejected with `TASK_TEMPLATE_NOT_FOUND` / `TASK_TEMPLATE_REQUIRED` /
  `TASK_INPUT_INVALID_SCHEMA`. Two signed templates ship under `templates/`
  and the `xmatr-sdk` Python client verifies their signatures cross-language.
- **S6 / WP-6**: `scripts/gen_certs.sh` enforces `CA:FALSE` and random serials on
  leaf certs for local dev, and now issues the node client cert through the
  `xmatr-certgen` binary (rcgen) so its CN can be the full-length `node_id`
  (`node-ed25519-pubkey-` + 64 hex = 84 chars) that `NODE_REGISTER` requires —
  the `openssl` CLI cannot issue it because X.520 caps `ub-common-name` at 64.
  Production issuance from a real CA remains out of scope for this dev script.

### Verification status (WP-5)

What is verified locally on `aarch64-apple-darwin` vs. what still requires an
A2000 Windows node (run on a real Windows node):

| Area | Local (macOS) | A2000 node required |
| :--- | :--- | :--- |
| `cargo fmt` / `clippy` / `test` / `build` | pass (RC=0) | — |
| `xmatr-sdk` tests (incl. cross-language manifest verify, `verify_ssl=False` rejected) | pass | — |
| E2E submit → verify → execute → report (`scripts/e2e_wp5.py`) | pass (skeleton smoke; scheduler/node bypassed) | — |
| Template runtime command execution | pass (CPU fallback for `gpu.benchmark.v1`; Pillow transform for `image.transform.v1`) | — |
| `#[cfg(windows)]` supervisor code compile + run | not compiled (no Windows target) | required (Windows node) |
| `verify_w01_w10.ps1` W-01..W-10 behavior, WFP mTLS 8091, CUDA soft-limit | not run | required (Windows node) |
| Real GPU throughput metrics from `gpu.benchmark.v1` | not available (`gpu_available: false`) | required (Windows node) |

## Contributing

This is an early-stage project and we would love your input.

- 🐛 **Found a bug?** [Open an issue](https://github.com/waingspace/XMATR-GPU-Sharing/issues).
- 💡 **Have an idea?** Start a [discussion](https://github.com/waingspace/XMATR-GPU-Sharing/discussions).
- 🔧 **Want to build?** Fork, keep `cargo fmt` / `cargo clippy` clean, and send a PR.

Please keep proposals, plans and internal design decisions out of this public
repository — it is reserved for artifacts that adopters can use directly.

---

<div align="center">

<img src="assets/icon.svg" alt="XMATR" width="32">

<sub>Made for an open compute network. · XMATR GPU Sharing</sub>

</div>
