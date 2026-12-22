#Requires -Version 5.1
<#
.SYNOPSIS
  One-click verification of WP-4 Supervisor/Runtime isolation (W-01 .. W-10)
  on the Windows A2000 node.

.DESCRIPTION
  Drives `xmatr-node supervisor run` probes under full isolation and asserts
  each acceptance item from 19-Windows节点隔离实现规范.md §4.

  Run ELEVATED. With -InstallSublayer the script registers the XMATR WFP
  sublayer once (delegated to the worker account); otherwise
  `xmatr-node supervisor install-sublayer --worker-sid <SID>` must have been
  run elevated beforehand.

  For faithful results pass -WorkerCredential so probes execute as the
  non-admin xmatr-worker account (S2); otherwise probes run as the current
  (elevated) user and S2 is only partially exercised.

  Auto-asserted items print PASS/FAIL. Items that cannot be asserted from a
  pure PowerShell probe (W-04 WFP handle, W-09 GPU VRAM) print MANUAL with the
  exact procedure and are NEVER counted as passed by this script.

  The script exits 0 only when every auto-asserted item is PASS.
#>

[CmdletBinding()]
param(
    [string]$XmatrNode = ".\target\release\xmatr-node.exe",
    [switch]$Build,
    [string]$WorkingDir = "$env:TEMP\xmatr-wp4-verify",
    # Local account the xmatr-node service runs as. Used for the secrets-dir
    # ACL grant and the install-sublayer delegated SD (S1).
    [string]$WorkerAccount = "xmatr-worker",
    # Optional credential to run probes AS the worker account (non-admin).
    [System.Management.Automation.PSCredential]$WorkerCredential,
    # Run `install-sublayer` (elevated) as part of preflight.
    [switch]$InstallSublayer
)

$ErrorActionPreference = 'Stop'

# Watchdog exit codes (must match xmatr-node/src/supervisor/watchdog.rs).
$EXIT_DISK_LIMIT     = 101
$EXIT_GPU_LIMIT      = 102
$EXIT_DURATION_LIMIT = 103

$results = New-Object System.Collections.Generic.List[object]

function Add-Result($id, $status, $note) {
    $results.Add([pscustomobject]@{ Id = $id; Status = $status; Note = $note }) | Out-Null
    Write-Host ("{0} {1}  {2}" -f $id, $status.PadRight(7), $note)
}

function Test-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Probe {
    param(
        [string]$TaskId,
        [string]$Command,        # probe script (passed to powershell -Command)
        [string]$LimitsJson,     # optional; $null for defaults
        [string[]]$AllowEndpoint = @()
    )
    $limitsFile = $null
    if ($LimitsJson) {
        $limitsFile = Join-Path $WorkingDir "limits-$TaskId.json"
        Set-Content -Path $limitsFile -Value $LimitsJson -Encoding ASCII
    }

    $argList = @('supervisor', 'run', '--task-id', $TaskId, '--working-dir', $WorkingDir)
    if ($limitsFile) { $argList += @('--limits-json', $limitsFile) }
    foreach ($ep in $AllowEndpoint) { $argList += @('--allow-endpoint', $ep) }
    $argList += @('--', 'powershell', '-NoProfile', '-Command', $Command)

    if ($WorkerCredential) {
        $outFile = Join-Path $WorkingDir "out-$TaskId.txt"
        $errFile = Join-Path $WorkingDir "err-$TaskId.txt"
        $p = Start-Process -FilePath $XmatrNode -ArgumentList $argList `
            -Credential $WorkerCredential -Wait -NoNewWindow `
            -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru
        $code = $p.ExitCode
        $out = if (Test-Path $outFile) { Get-Content $outFile } else { @() }
        Remove-Item $outFile, $errFile -ErrorAction SilentlyContinue
        return [pscustomobject]@{ ExitCode = $code; Stdout = ($out -join "`n") }
    }

    $out = & $XmatrNode @argList 2>&1
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Stdout = ($out -join "`n") }
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
if (-not (Test-Path $XmatrNode)) {
    if ($Build) {
        Write-Host "Building xmatr-node (release)..."
        cargo build --release -p xmatr-node
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    } else {
        throw "xmatr-node binary not found at $XmatrNode (use -Build to build it)"
    }
}
if (-not (Test-Administrator)) {
    throw "This script must be run elevated (Admin) — Job/WFP/ACL asserts require it."
}
New-Item -ItemType Directory -Force -Path $WorkingDir | Out-Null

# Resolve the worker account SID (S1): used for the secrets-dir ACL grant and
# the sublayer delegated SD. When a worker account is explicitly supplied, a
# resolution failure is fatal — the W-04 ACL and sublayer SD would otherwise be
# silently built against the wrong/absent identity.
$workerSid = $null
if ($PSBoundParameters.ContainsKey('WorkerAccount')) {
    try {
        $workerSid = ([System.Security.Principal.NTAccount]$WorkerAccount).Translate(
            [System.Security.Principal.SecurityIdentifier]).Value
        Write-Host "Worker account '$WorkerAccount' -> SID $workerSid"
    } catch {
        throw "Could not resolve worker account '$WorkerAccount' to a SID: $_"
    }
}

if ($InstallSublayer) {
    if (-not $workerSid) { throw "Cannot install sublayer: worker SID unresolved" }
    Write-Host "Installing XMATR WFP sublayer (persistent) delegated to $workerSid ..."
    & $XmatrNode supervisor install-sublayer --worker-sid $workerSid
    if ($LASTEXITCODE -ne 0) { throw "install-sublayer failed (exit $LASTEXITCODE)" }
}
if (-not $WorkerCredential) {
    Write-Warning "No -WorkerCredential supplied: probes run as the current elevated user, so S2 (non-admin worker execution) is only partially exercised."
}

# ---------------------------------------------------------------------------
# W-01  Low-privilege token: no Administrators SID, Medium integrity.
# ---------------------------------------------------------------------------
$w01 = @'
$groups = whoami /groups /fo csv | ConvertFrom-Csv
$admin = $groups | Where-Object { $_.SID -eq 'S-1-5-32-544' }
$all = whoami /all
$med = ($all | Select-String 'S-1-16-8192')
if (-not $admin -and $med) { exit 0 } else { exit 1 }
'@
$r = Invoke-Probe -TaskId 'w01-lowpriv' -Command $w01
Add-Result 'W-01' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "token low-priv + Medium integrity (exit=$($r.ExitCode))"

# ---------------------------------------------------------------------------
# W-02  No elevation: schtasks create must be denied.
# ---------------------------------------------------------------------------
$w02 = @'
schtasks /create /tn xmatr_wp02_probe /tr cmd.exe /sc once /st 23:59 /f 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { schtasks /delete /tn xmatr_wp02_probe /f 2>$null | Out-Null; exit 1 }
exit 0
'@
$r = Invoke-Probe -TaskId 'w02-noelev' -Command $w02
Add-Result 'W-02' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "schtasks create denied (exit=$($r.ExitCode))"

# ---------------------------------------------------------------------------
# W-03  Temp-dir boundary: A writes a marker and STAYS ALIVE; B must be denied
#       access. Exit codes: 0=denied(target exists), 1=read succeeded,
#       2=target not found (must NOT count as PASS), 3=other error.
# ---------------------------------------------------------------------------
$w03a = @'
Set-Content -Path marker.txt -Value 'secret-from-a' -Encoding ASCII
Start-Sleep 20
'@
$aArg = @('supervisor', 'run', '--task-id', 'w03-a', '--working-dir', $WorkingDir,
          '--', 'powershell', '-NoProfile', '-Command', $w03a)
$aOut = Join-Path $WorkingDir 'w03a-out.txt'
if ($WorkerCredential) {
    $aProc = Start-Process -FilePath $XmatrNode -ArgumentList $aArg -Credential $WorkerCredential `
        -NoNewWindow -RedirectStandardOutput $aOut -PassThru
} else {
    $aProc = Start-Process -FilePath $XmatrNode -ArgumentList $aArg `
        -NoNewWindow -RedirectStandardOutput $aOut -PassThru
}
# Confirm A launched and created its temp dir before testing B.
$aDir = Join-Path $WorkingDir 'w03-a'
$aReady = $false
for ($i = 0; $i -lt 30; $i++) {
    if (Test-Path $aDir) { $aReady = $true; break }
    Start-Sleep -Milliseconds 500
}
$w03b = @'
$path = '..\w03-a\marker.txt'
try {
    Get-Content $path -ErrorAction Stop | Out-Null
    exit 1
} catch [System.UnauthorizedAccessException] {
    exit 0
} catch [System.Management.Automation.ItemNotFoundException] {
    exit 2
} catch {
    exit 3
}
'@
$r = Invoke-Probe -TaskId 'w03-b' -Command $w03b
# Let A exit on its own so TaskProcess::Drop cleans its temp dir (B-WP4-6).
# Force-killing A would skip Drop, leaving w03-a behind and tripping W-10.
$aExited = $false
try {
    Wait-Process -Id $aProc.Id -Timeout 30 -ErrorAction Stop
    $aExited = $aProc.HasExited
} catch {
    $aExited = $false
}
if (-not $aExited) {
    try { Stop-Process -Id $aProc.Id -Force -ErrorAction SilentlyContinue } catch {}
}
Remove-Item $aOut -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800  # let A's Drop remove its temp dir (W-10)
$note = "cross-task read denied (B exit=$($r.ExitCode); 0=denied,1=leak,2=not-found); A ready=$aReady A exited=$aExited"
Add-Result 'W-03' $(if ($aReady -and $r.ExitCode -eq 0 -and $aExited) { 'PASS' } else { 'FAIL' }) $note

# ---------------------------------------------------------------------------
# W-04  Secrets dir invisible to task SID (ACL = worker + SYSTEM only; S1).
#       The WFP-handle sub-assertion is MANUAL (see table at the end).
# ---------------------------------------------------------------------------
$secretsDir = Join-Path $WorkingDir 'secrets'
New-Item -ItemType Directory -Force -Path $secretsDir | Out-Null
Set-Content -Path (Join-Path $secretsDir 'node-identity.key') -Value 'PRIVATE' -Encoding ASCII
if ($workerSid) {
    # Only SYSTEM (full) and the worker service account (read) may access the
    # secrets dir; the task SID is absent, so the task cannot open it (W-04).
    icacls $secretsDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" ("*{0}:(OI)(CI)R" -f $workerSid) | Out-Null
}
$w04 = @'
try {
    Get-Content ..\secrets\node-identity.key -ErrorAction Stop | Out-Null
    exit 1
} catch [System.UnauthorizedAccessException] {
    exit 0
} catch [System.Management.Automation.ItemNotFoundException] {
    exit 2
} catch {
    exit 3
}
'@
$r = Invoke-Probe -TaskId 'w04-secrets' -Command $w04
Add-Result 'W-04a' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "secrets dir denied to task SID (exit=$($r.ExitCode); 0=denied,1=leak,2=not-found,3=other; workerSid=$([bool]$workerSid))"
Add-Result 'W-04b' 'MANUAL' `
    "task process has no handle to \Device\Bfp / FwpmEngine* — inspect with Process Hacker or handle.exe while a probe runs; or run 'netsh wfp show filters' as the task SID and confirm access denied"

# ---------------------------------------------------------------------------
# W-05  Outbound default-deny: non-allowlisted endpoint blocked; allowlisted
#       reachable. Uses local TCP listeners (IPv4; no external connectivity).
# ---------------------------------------------------------------------------
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 8091)
$listener.Start()
try {
    $w05block = @'
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('127.0.0.1', 9000); $c.Close(); exit 1 } catch { exit 0 }
'@
    $r1 = Invoke-Probe -TaskId 'w05-block' -Command $w05block

    $w05allow = @'
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('127.0.0.1', 8091); $c.Close(); exit 0 } catch { exit 1 }
'@
    $r2 = Invoke-Probe -TaskId 'w05-allow' -Command $w05allow -AllowEndpoint @('127.0.0.1:8091')

    $ok = ($r1.ExitCode -eq 0) -and ($r2.ExitCode -eq 0)
    Add-Result 'W-05' $(if ($ok) { 'PASS' } else { 'FAIL' }) `
        "default-deny + explicit allowlist (blocked exit=$($r1.ExitCode), allowed exit=$($r2.ExitCode))"
} finally {
    $listener.Stop()
}

# ---------------------------------------------------------------------------
# W-06  Process + memory limits via Job Object.
# ---------------------------------------------------------------------------
$limits6p = '{"max_process_count":2}'
$w06p = @'
$jobs = 1..3 | ForEach-Object { Start-Process powershell -ArgumentList '-NoProfile','-Command','Start-Sleep 5' -PassThru -WindowStyle Hidden }
$started = ($jobs | Where-Object { $_ -and -not $_.HasExited }).Count
$jobs | ForEach-Object { try { $_.Kill() } catch {} }
if ($started -lt 3) { exit 0 } else { exit 1 }
'@
$r = Invoke-Probe -TaskId 'w06-proc' -Command $w06p -LimitsJson $limits6p
Add-Result 'W-06a' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "active-process cap (exit=$($r.ExitCode))"

$limits6m = '{"memory_mb":64}'
$w06m = @'
try {
    $b = New-Object byte[] 134217728
    exit 1
} catch {
    exit 0
}
'@
$r = Invoke-Probe -TaskId 'w06-mem' -Command $w06m -LimitsJson $limits6m
Add-Result 'W-06b' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "committed-memory cap (exit=$($r.ExitCode))"

# ---------------------------------------------------------------------------
# W-07  Wall-clock duration cap: watchdog kills the job with exit 103
#       independent of PerJobUserTimeLimit (B-WP4-3). CPU-rate cap is applied
#       but asserted manually.
# ---------------------------------------------------------------------------
$limits7 = '{"max_duration_seconds":2}'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$w07 = @' Start-Sleep 10 '@
$r = Invoke-Probe -TaskId 'w07-dur' -Command $w07 -LimitsJson $limits7
$sw.Stop()
$ok = ($r.ExitCode -eq $EXIT_DURATION_LIMIT) -and ($sw.Elapsed.TotalSeconds -lt 8)
Add-Result 'W-07' $(if ($ok) { 'PASS' } else { 'FAIL' }) `
    "wall-clock cap killed with exit $EXIT_DURATION_LIMIT (got $($r.ExitCode), elapsed=$([math]::Round($sw.Elapsed.TotalSeconds,1))s)"

# ---------------------------------------------------------------------------
# W-08  Disk limit: watchdog terminates job (exit 101) over temp-dir size.
# ---------------------------------------------------------------------------
$limits8 = '{"max_disk_mb":8}'
$w08 = @'
$f = [System.IO.File]::Open('blob.bin', [System.IO.FileMode]::Create)
$f.SetLength(16777216)
$f.Close()
Start-Sleep 6
exit 0
'@
$r = Invoke-Probe -TaskId 'w08-disk' -Command $w08 -LimitsJson $limits8
Add-Result 'W-08' $(if ($r.ExitCode -eq $EXIT_DISK_LIMIT) { 'PASS' } else { 'FAIL' }) `
    "watchdog disk-limit exit=$EXIT_DISK_LIMIT (got $($r.ExitCode))"

# ---------------------------------------------------------------------------
# W-09  GPU VRAM soft limit: MANUAL (needs a CUDA workload; pure PowerShell
#       cannot allocate device memory).
# ---------------------------------------------------------------------------
Add-Result 'W-09' 'MANUAL' `
    "run a CUDA workload allocating > 256 MiB as the task (--limits-json {'max_vram_mb':256}); confirm supervisor terminates it with exit $EXIT_GPU_LIMIT"

# ---------------------------------------------------------------------------
# W-10  Cleanup: no leftover task temp dirs, no xmatr-task-* named pipes.
# ---------------------------------------------------------------------------
$leftoverDirs = Get-ChildItem $WorkingDir -Directory | Where-Object { $_.Name -like 'w0*' -or $_.Name -like 'w06-*' -or $_.Name -like 'w07-*' -or $_.Name -like 'w08-*' }
$leftoverPipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -like '*xmatr-task-*' }
$ok = (-not $leftoverDirs) -and (-not $leftoverPipes)
$note = "leftover dirs=$($leftoverDirs.Count), pipes=$($leftoverPipes.Count)"
Add-Result 'W-10' $(if ($ok) { 'PASS' } else { 'FAIL' }) $note

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host '=== WP-4 W-01..W-10 SUMMARY ==='
$results | Format-Table -AutoSize

$autoFail = $results | Where-Object { $_.Status -eq 'FAIL' }
$manual   = $results | Where-Object { $_.Status -eq 'MANUAL' }

Write-Host ("Auto PASS: {0}   Auto FAIL: {1}   MANUAL: {2}" -f `
    ($results | Where-Object Status -eq 'PASS').Count, $autoFail.Count, $manual.Count)
if ($manual) {
    Write-Host 'MANUAL items are NOT counted as passed — confirm on the A2000 node:'
    $manual | ForEach-Object { Write-Host ("  - {0}: {1}" -f $_.Id, $_.Note) }
}
if (-not $WorkerCredential) {
    Write-Host 'NOTE: probes ran as the current elevated user (no -WorkerCredential); re-run with the worker credential for full S2 coverage.'
}

# Clean up our own scratch (task temp dirs already removed by supervisor Drop).
Remove-Item (Join-Path $WorkingDir 'secrets') -Recurse -Force -ErrorAction SilentlyContinue

if ($autoFail) { exit 1 } else { exit 0 }
