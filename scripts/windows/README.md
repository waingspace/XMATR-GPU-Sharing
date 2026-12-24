# Windows WP-4 Isolation Verification (W-01 ~ W-10)

This directory holds the one-click verification harness for the Windows Supervisor / Runtime isolation features (acceptance items W-01 through W-10).

The Supervisor compiles on every platform, but every Win32 enforcement primitive
lives behind `#[cfg(windows)]`:

- Restricted token / login SID (`token.rs`)
- Job Object limits (`job.rs`)
- SDDL ACL application (`acl.rs`)
- WFP filters (`wfp.rs`)
- Watchdog disk/VRAM/duration enforcement (`watchdog.rs`)
- Process launch + cleanup (`runtime.rs`)

**None of that Windows-specific code is executed on the macOS dev box or on
Linux CI.** A Windows-target cross-compile checks compilation only, never
runtime behavior. The table below states exactly what was verified locally and
what must be run on the Windows A2000 node. Items not run locally are **not**
reported as passed.

## Fixes applied (PR #8 review, 5 blocking + 4 suggestions)

- `install-sublayer` now opens the Fwpm engine with a **persistent**
  (non-dynamic) session so the sublayer survives the installer exit, and passes a
  **delegated SD** (`SYSTEM` + worker SID) to `FwpmSubLayerAdd0`. The runtime
  still uses a dynamic session for per-task filters.
- every WFP filter (permit **and** block) is scoped to the task via an
  `FWPM_CONDITION_ALE_USER_ID` condition (SD granting only the task SID) at the
  `ALE_AUTH_CONNECT_V4` layer, so filters never apply machine-wide or across
  tasks. A PERMIT with no remote conditions is refused. **IPv6 endpoints are
  rejected at `Endpoint::parse`** (P0 WFP is IPv4-only) rather than silently
  producing a 0-condition permit.
- the watchdog enforces a **wall-clock deadline** (exit `103`)
  independent of the Job's `PerJobUserTimeLimit` (which only counts CPU time and
  would let a sleeping task run past its cap).
- the W-03 harness keeps task A alive while task B attempts access
  and distinguishes "access denied (target exists)" from "target not found" via
  distinct exit codes — `ItemNotFound` no longer counts as PASS.
- `Drop for TaskProcess` stops the watchdog thread **first**, before
  any job/process handle is released, eliminating the use-after-close window.
- **S1**: the secrets-dir ACL and the sublayer delegated SD use the resolved
  `xmatr-worker` SID (no longer `BUILTIN\Users`).
- **S2**: the harness can run probes as the non-admin worker via
  `-WorkerCredential`; `install-sublayer` is the only elevated step.
- **S4**: `task_id` is validated as a safe single path component before it is used
  for the temp-dir / pipe / filter-tag names.
- **S6**: `TaskLimits::from_json` rejects invalid (wrong-type / negative /
  out-of-range) values instead of silently falling back to defaults.

S3 / S5 / S7 were tracked separately after PR #8.

## DEV-37 follow-up

- `CreateNamedPipeW` receives the task security descriptor in
  `SECURITY_ATTRIBUTES`; there is no default-ACL window before a second API call.
  The protected DACL grants the trusted worker (including the creator), the own
  task SID, and SYSTEM. The token keeps the worker user SID enabled for the
  normal access check and uses only the task SID as a restricting SID, so the
  own task passes both checks while another task fails the restricting check.
- Temp and secrets directories remain protected from ancestor inheritance, but
  their explicit ACEs carry `OICI`: new files and subdirectories inherit only
  the same trustees. Tasks can therefore reread their own artifacts, workers can
  collect outputs, and new secrets files retain worker read access. Pipe ACEs do
  not carry directory-inheritance flags.
- The per-task pipe name is injected as `XMATR_TASK_PIPE` after inherited-
  environment sanitization. The separate node-service control pipe remains
  worker SID + SYSTEM. The current pipe implementation proves ACL connectivity
  only; Supervisor `ConnectNamedPipe` and request/response framing are not yet
  implemented.
- Windows command-line quoting preserves backslashes except those adjacent to a
  quote, and doubles trailing backslashes inside a quoted argument. Regression
  tests cover PowerShell regex text, embedded quotes, empty arguments, and paths.
- W-02 checks `schtasks` and a UAC `RunAs` request, unwrapping nested
  `Win32Exception` values. The same-user, empty-input `runas` process has a 5s
  bound and is only a no-silent-launch check, not an elevation-denial proof.
  If Windows displays an interactive UAC prompt, cancel it; approving it fails
  the assertion.
- W-04c is split into a synchronous own-temp/own-pipe probe and a separate
  cross-task probe. The self probe rereads a new file and requires exactly three
  inherited ACEs. The cross-task probe keeps A's pipe listening without an A
  client, requires B to receive AccessDenied on that unoccupied instance, and
  distinguishes timeout and IO/busy failures. B holds its diagnostic for 10s;
  the worker reader has a 3s bound per attempt, at most 12 attempts with 500ms
  spacing, and records start/wait/ExitCode/read errors in the result note.
- W-05 runs concurrent allow/deny tasks with live 8091/9000 listeners and host
  controls. Acceptance of A's 8091 connection by the host listener is the ready
  signal; the harness does not probe ACL-protected task directories for readiness.
- W-10 launches a real 60s child with a unique script marker and discovers its
  PID and parent PID via `Win32_Process`. The child must remain alive while its
  5s task parent is alive, then disappear after the Job closes; an early child
  exit cannot count as Job reclamation. Pipes and temp directories must also be
  absent.
- `TaskProcess::Drop` closes the Job (killing the process tree) before deleting
  the temp directory, retries removal up to 5 times at 100ms intervals for
  asynchronous child teardown, and logs failures that remain.
- Default `xmatr-worker` SID resolution now emits a warning on failure; an
  explicitly supplied unresolved `-WorkerAccount` remains fatal.

## Run matrix

| Item | What it asserts | Verified locally (macOS) | Must run on A2000 |
|------|-----------------|--------------------------|-------------------|
| Unit suite — policy | `Endpoint::parse` (IPv4 accept; **IPv6 rejected**; domain/CIDR/wildcard rejection), `TaskLimits` validate + **strict** JSON, `NetworkPolicy` fail-closed + exact match, `EnvPolicy` credential strip, **`validate_task_id`** | ✅ `cargo test` — 11 tests pass | — |
| Unit suite — acl | Exact SDDL strings: protected temp/secrets ACEs carry `OICI`, pipe ACEs do not; `validate_sid` | ✅ `cargo test` — 5 tests pass | — |
| Unit suite — job | `JobConfig::from_limits` (MB→bytes, 100ns, validation) | ✅ `cargo test` — 2 tests pass | — |
| Unit suite — token | `task_sid_string` determinism + uniqueness | ✅ `cargo test` — 2 tests pass | — |
| Unit suite — wfp | `build_task_filters` fail-closed, permit/block shape, IPv4→u32 byte order, **wildcard permit rejected**, **no PERMIT without an IPv4 remote (0-condition PERMIT impossible)** | ✅ `cargo test` — 5 tests pass | — |
| Unit suite — watchdog | `dir_size_bytes`, `parse_nvidia_smi_vram_mb`, `vram_exceeds`, **`wall_clock_exceeded`**, config carries duration | ✅ `cargo test` — 5 tests pass | — |
| Unit suite — runtime | `TaskLaunch::validate` (incl. task_id), CommandLineToArgvW-compatible quoting incl. backslash regressions, own-task pipe environment injection | ✅ `cargo test` — 5 tests pass | — |
| `cargo fmt --check` | formatting | ✅ RC=0 | — |
| `cargo clippy -D warnings` | non-Windows build warnings | ✅ RC=0 | run `cargo clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings` on/for Windows |
| `cargo check` Windows target | `#[cfg(windows)]` actually compiles (incl. ALE layer / self-relative SD / persistent session / pipe creation SD) | ❌ not reached: the container cannot download MinGW (`apt` RC=100); no Windows-target compilation result is claimed | ✅ required |
| PowerShell parser | syntax-only parse of `verify_w01_w10.ps1`, not execution | ⚠️ not completed: the cached ARM PowerShell runtime aborts under QEMU and the latest container reached its 90s timeout (RC=124); the corrected full script still needs a parser run | ✅ required |
| W-01 low-priv token | no Administrators SID, Medium integrity | ❌ not run | ✅ harness (auto) |
| W-02 no elevation | schtasks + UAC denied; same-user empty-input runas cannot silently launch within 5s (supporting evidence only) | ❌ not run | ✅ harness (auto; cancel any interactive UAC prompt) |
| W-03 dir boundary | A alive; B denied with target present (exit 0); not-found (exit 2) is FAIL | ❌ not run | ✅ harness (auto) |
| W-04 secrets invisible | secrets dir ACL = worker SID + SYSTEM; task SID denied | ❌ not run | ✅ harness (auto, secrets part) |
| W-04 own/cross-task pipe | Self probe rereads a new file and checks three inherited ACEs; B is denied A's unoccupied listening pipe with distinct timeout/IO outcomes; bounded worker-reader diagnostics preserve errors; no request/response framing asserted | ❌ not run | ✅ harness (auto, W-04c-self + W-04c-cross) |
| W-04 no WFP handle | task process cannot open BFE/WFP engine | ❌ not run | ⚠️ manual (handle inspector) |
| W-05 outbound block | concurrent task allowlist isolation; direct 9000 denied; host controls unaffected; live 8091/9000 listeners | ❌ not run | ✅ harness (auto) |
| W-06 process/memory | Job active-process + committed-memory caps | ❌ not run | ✅ harness (auto) |
| W-07 duration | watchdog wall-clock kill with exit 103 (independent of CPU-time limit) | ❌ not run | ✅ harness (auto) |
| W-08 disk limit | watchdog terminates job (exit 101) over temp-dir size | ❌ not run | ✅ harness (auto) |
| W-09 GPU soft limit | watchdog terminates job (exit 102) over VRAM | ❌ not run | ⚠️ manual (needs CUDA workload) |
| W-10 cleanup | unique-marked child and parent PIDs discovered via CIM; child survives until its task parent exits, then is reaped by Job close; no leftover pipes/temp dirs | ❌ not run | ✅ harness (auto) |

## Running on the A2000 node

The harness runs elevated (needed for Job/WFP/ACL asserts). For faithful S2
coverage, pass `-WorkerCredential` so the probes execute as the non-admin
`xmatr-worker`; without it, probes run as the current elevated user and S2 is
only partially exercised.

```powershell
# 1. Build the node binary (Windows, release)
cargo build --release -p xmatr-node

# 2. Register the XMATR WFP sublayer (elevated, install-time, ONE TIME).
#    --worker-sid is the SID of the xmatr-worker service account that the
#    runtime runs as; it is delegated add/remove rights on the sublayer.
$workerSid = ([System.Security.Principal.NTAccount]'xmatr-worker').Translate([System.Security.Principal.SecurityIdentifier]).Value
.\target\release\xmatr-node.exe supervisor install-sublayer --worker-sid $workerSid

# 3. Run the full W-01..W-10 harness (elevated). Use -InstallSublayer to fold
#    step 2 into the harness, and -WorkerCredential to run probes as worker.
$cred = Get-Credential -UserName xmatr-worker -Message "Run probes as xmatr-worker"
.\scripts\windows\verify_w01_w10.ps1 -Build -WorkerAccount xmatr-worker -WorkerCredential $cred
```

### Reinstalling the sublayer after a worker-SID change

`install-sublayer` is idempotent: it registers the XMATR sublayer with a
delegated SD granting the `xmatr-worker` SID add/remove rights. If the sublayer
already exists (`FwpmSubLayerAdd0` returns `FWP_E_ALREADY_EXISTS`, which does
**not** update an existing object's delegated SD), `install-sublayer` deletes it
by key (`FwpmSubLayerDeleteByKey0`) and re-adds it, so the corrected delegated
SD — including a changed worker SID — always applies. (`netsh wfp delete
sublayer` does not exist on Windows, so this is handled inside the binary.)

To change the worker account (or its SID), just re-run the install step with the
new SID:

```powershell
# Elevated. Reinstalls (deletes + re-adds) the sublayer with the new worker SID.
.\target\release\xmatr-node.exe supervisor install-sublayer --worker-sid $newWorkerSid
```

The harness prints a `W-01 .. W-10` PASS/FAIL/MANUAL table and exits 0 only when
every auto-asserted item passes. MANUAL items (W-04b WFP-handle, W-09 GPU) are
listed with the exact manual procedure; they are **not** counted as passed until
a human/operator confirms them.

### Manual items

- **W-04b (no WFP handle)**: while a task probe is running, inspect the task
  process with Process Hacker / `handle.exe` and confirm it has no handle to
  `\Device\Bfp` and no `FwpmEngine*` handle. Alternatively run
  `netsh wfp show filters` as the task SID and confirm access is denied.
- **W-09 (GPU soft limit)**: run a CUDA workload (e.g. the CUDA samples
  `simpleMalloc`/device-alloc probe) that allocates > `max_vram_mb` (default
  256 MB in the harness) as the task; confirm the supervisor terminates it with
  exit code `102`. A pure PowerShell probe cannot allocate GPU memory, so this
  assertion is not automated here.

## WFP rule audit export

`export-wfp-rules.ps1` exports the live XMATR WFP filters for audit. It dumps
the WFP state with `netsh wfp show state`, extracts every filter in the XMATR
sublayer (`{9f3c2a1b-7e4d-4a6c-8b01-2d5e8f0a3c77}`), writes `wfp-filters.json`
and `wfp-filters.csv`, and verifies the policy invariants from `wfp.rs`:

- every XMATR filter has an `FWPM_CONDITION_ALE_USER_ID` scoping condition
  (never machine-wide);
- every `PERMIT` filter also has `FWPM_CONDITION_IP_REMOTE_ADDRESS` and
  `FWPM_CONDITION_IP_REMOTE_PORT` (no 0-condition / wildcard permit).

```powershell
# Elevated. Run on a real Windows node (elevated).
.\export-wfp-rules.ps1 -OutDir .\audit
```

It exits 0 only when no anomaly is found; any missing scoping condition or
over-broad PERMIT fails the audit with a non-zero exit code. The script is
read-only — it never adds, deletes, or modifies a filter.
