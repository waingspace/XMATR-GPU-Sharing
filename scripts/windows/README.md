# Windows WP-4 Isolation Verification (W-01 ~ W-10)

This directory holds the one-click verification harness for the **WP-4 Supervisor /
Runtime 隔离** deliverable (per `19-Windows节点隔离实现规范.md` §4 acceptance W-01~W-10).

The Supervisor compiles on every platform, but every Win32 enforcement primitive
lives behind `#[cfg(windows)]`:

- Restricted token / login SID (`token.rs`)
- Job Object limits (`job.rs`)
- SDDL ACL application (`acl.rs`)
- WFP filters (`wfp.rs`)
- Watchdog disk/VRAM enforcement (`watchdog.rs`)
- Process launch + cleanup (`runtime.rs`)

**None of that Windows-specific code is compiled or executed on the macOS dev box
or on Linux CI.** The table below states exactly what was verified locally and
what must be run on the Windows A2000 node. Items not run locally are **not**
reported as passed.

## Run matrix

| Item | What it asserts | Verified locally (macOS) | Must run on A2000 |
|------|-----------------|--------------------------|-------------------|
| Unit suite — policy | `Endpoint::parse` (IPv4 / bracketed IPv6 / domain-CIDR-wildcard rejection), `TaskLimits` validate+JSON, `NetworkPolicy` fail-closed + exact match, `EnvPolicy` credential strip | ✅ `cargo test` — 7 tests pass | — |
| Unit suite — acl | SDDL string builders for temp/secrets/control/task pipe; `validate_sid` | ✅ `cargo test` — 5 tests pass | — |
| Unit suite — job | `JobConfig::from_limits` (MB→bytes, 100ns, validation) | ✅ `cargo test` — 2 tests pass | — |
| Unit suite — token | `task_sid_string` determinism + uniqueness | ✅ `cargo test` — 2 tests pass | — |
| Unit suite — wfp | `build_task_filters` fail-closed, permit/block shape, IPv4→u32 byte order | ✅ `cargo test` — 4 tests pass | — |
| Unit suite — watchdog | `dir_size_bytes`, `parse_nvidia_smi_vram_mb`, `vram_exceeds` | ✅ `cargo test` — 3 tests pass | — |
| Unit suite — runtime | `TaskLaunch::validate`, command-line quoting | ✅ `cargo test` — 2 tests pass | — |
| `cargo fmt --check` | formatting | ✅ RC=0 | — |
| `cargo clippy -D warnings` | non-Windows build warnings | ✅ RC=0 | run `cargo clippy --target x86_64-pc-windows-msvc -- -D warnings` on/for Windows |
| `cargo build` Windows target | `#[cfg(windows)]` actually compiles | ❌ not run (no Windows target installed locally) | ✅ required |
| W-01 low-priv token | no Administrators SID, Medium integrity | ❌ not run | ✅ harness (auto) |
| W-02 no elevation | schtasks/runas denied | ❌ not run | ✅ harness (auto) |
| W-03 dir boundary | temp dir ACL = task SID + SYSTEM; cross-task denied | ❌ not run | ✅ harness (auto) |
| W-04 secrets invisible | secrets dir ACL = xmatr-worker only; task SID denied | ❌ not run | ✅ harness (auto, secrets part) |
| W-04 no WFP handle | task process cannot open BFE/WFP engine | ❌ not run | ⚠️ manual (handle inspector) |
| W-05 outbound block | default-deny; only explicit allowlist + 8091 reachable; MinIO 9000 direct blocked | ❌ not run | ✅ harness (auto, needs a listener or connectivity) |
| W-06 process/memory | Job active-process + committed-memory caps | ❌ not run | ✅ harness (auto) |
| W-07 CPU/duration | Job CPU rate + wall-clock kill | ❌ not run | ✅ harness (auto, duration part) |
| W-08 disk limit | watchdog terminates job (exit 101) over temp-dir size | ❌ not run | ✅ harness (auto) |
| W-09 GPU soft limit | watchdog terminates job (exit 102) over VRAM | ❌ not run | ⚠️ manual (needs CUDA workload) |
| W-10 cleanup | no leftover processes/pipes/temp dirs/handles | ❌ not run | ✅ harness (auto) |

## Running on the A2000 node

```powershell
# 1. Build the node binary (Windows, release)
cargo build --release -p xmatr-node

# 2. Register the XMATR WFP sublayer (elevated, install-time, ONE TIME)
#    Run from an elevated shell.
.\target\release\xmatr-node.exe supervisor install-sublayer

# 3. Run the full W-01..W-10 harness (also elevated — needed for Job/WFP/ACL asserts)
.\scripts\windows\verify_w01_w10.ps1 -Build
```

The harness prints a `W-01 .. W-10` PASS/FAIL/MANUAL table and exits 0 only when
every auto-asserted item passes. MANUAL items (W-04 WFP-handle, W-09 GPU) are
listed with the exact manual procedure; they are **not** counted as passed until
a human/operator confirms them.

### Manual items

- **W-04 (no WFP handle)**: while a task probe is running, inspect the task
  process with Process Hacker / `handle.exe` and confirm it has no handle to
  `\Device\Bfp` and no `FwpmEngine*` handle. Alternatively run
  `netsh wfp show filters` as the task SID and confirm access is denied.
- **W-09 (GPU soft limit)**: run a CUDA workload (e.g. the CUDA samples
  `simpleMalloc`/device-alloc probe) that allocates > `max_vram_mb` (default
  256 MB in the harness) as the task; confirm the supervisor terminates it with
  exit code `102`. A pure PowerShell probe cannot allocate GPU memory, so this
  assertion is not automated here.
