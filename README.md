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

### Running the control plane locally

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

## Status

Early **P0 walking skeleton**. The public repository is being seeded artifact by
artifact; the issue tracker carries the current work packages. Expect rough
edges, small APIs and frequent changes while the first end-to-end path is
being proven.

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
