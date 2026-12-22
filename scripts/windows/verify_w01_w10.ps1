#Requires -Version 5.1
<#
.SYNOPSIS
  One-click verification of WP-4 Supervisor/Runtime isolation (W-01 .. W-10)
  on the Windows A2000 node.

.DESCRIPTION
  Drives `xmatr-node supervisor run` probes under full isolation and asserts
  each acceptance item from 19-Windows节点隔离实现规范.md §4.

  Run ELEVATED. `xmatr-node supervisor install-sublayer` must have been run
  once (elevated) before this script.

  Auto-asserted items print PASS/FAIL. Items that cannot be asserted from a
  pure PowerShell probe (W-04 WFP handle, W-09 GPU VRAM) print MANUAL with the
  exact procedure and are NEVER counted as passed by this script.

  The script exits 0 only when every auto-asserted item is PASS.
#>

[CmdletBinding()]
param(
    [string]$XmatrNode = ".\target\release\xmatr-node.exe",
    [switch]$Build,
    [string]$WorkingDir = "$env:TEMP\xmatr-wp4-verify"
)

$ErrorActionPreference = 'Stop'

# Watchdog exit codes (must match xmatr-node/src/supervisor/watchdog.rs).
$EXIT_DISK_LIMIT = 101
$EXIT_GPU_LIMIT  = 102

$results = New-Object System.Collections.Generic.List[object]

function Add-Result($id, $status, $note) {
    $results.Add([pscustomobject]@{ Id = $id; Status = $status; Note = $note }) | Out-Null
    Write-Host ("{0} {1}  {2}" -f $id, $status.PadRight(7), $note)
}

function Invoke-Probe {
    param(
        [string]$TaskId,
        [string]$Command,        # the probe script (passed to powershell -Command)
        [string]$LimitsJson,     # optional; $null for defaults
        [string[]]$AllowEndpoint = @()
    )
    $limitsFile = $null
    if ($LimitsJson) {
        $limitsFile = Join-Path $WorkingDir "limits-$TaskId.json"
        Set-Content -Path $limitsFile -Value $LimitsJson -Encoding ASCII
    }

    $args = @('supervisor', 'run', '--task-id', $TaskId, '--working-dir', $WorkingDir)
    if ($limitsFile) { $args += @('--limits-json', $limitsFile) }
    foreach ($ep in $AllowEndpoint) { $args += @('--allow-endpoint', $ep) }
    $args += @('--', 'powershell', '-NoProfile', '-Command', $Command)

    $out = & $XmatrNode @args 2>&1
    $code = $LASTEXITCODE
    [pscustomobject]@{ ExitCode = $code; Stdout = ($out -join "`n") }
}

function Test-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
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
# W-03  Temp-dir boundary: task A writes marker; task B must not read it.
# ---------------------------------------------------------------------------
$w03a = @'
Set-Content -Path marker.txt -Value 'secret-from-a' -Encoding ASCII
exit 0
'@
$null = Invoke-Probe -TaskId 'w03-a' -Command $w03a

$w03b = @'
try {
    Get-Content ..\w03-a\marker.txt -ErrorAction Stop | Out-Null
    exit 1
} catch {
    exit 0
}
'@
$r = Invoke-Probe -TaskId 'w03-b' -Command $w03b
Add-Result 'W-03' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "cross-task temp-dir read denied (exit=$($r.ExitCode))"

# ---------------------------------------------------------------------------
# W-04  Secrets dir invisible to task SID (ACL = xmatr-worker + SYSTEM only).
#       The WFP-handle sub-assertion is MANUAL (see table at the end).
# ---------------------------------------------------------------------------
$secretsDir = Join-Path $WorkingDir 'secrets'
New-Item -ItemType Directory -Force -Path $secretsDir | Out-Null
Set-Content -Path (Join-Path $secretsDir 'node-identity.key') -Value 'PRIVATE' -Encoding ASCII
# Grant only SYSTEM + current (xmatr-worker) identity; remove inheritance so the
# task SID has no path in.
icacls $secretsDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)R" | Out-Null

$w04 = @'
try {
    Get-Content ..\secrets\node-identity.key -ErrorAction Stop | Out-Null
    exit 1
} catch {
    exit 0
}
'@
$r = Invoke-Probe -TaskId 'w04-secrets' -Command $w04
Add-Result 'W-04a' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "secrets dir denied to task SID (exit=$($r.ExitCode))"
Add-Result 'W-04b' 'MANUAL' `
    "task process has no handle to \Device\Bfp / FwpmEngine* — inspect with Process Hacker or handle.exe while a probe runs; or run 'netsh wfp show filters' as the task SID and confirm access denied"

# ---------------------------------------------------------------------------
# W-05  Outbound default-deny: non-allowlisted endpoint blocked; allowlisted
#       reachable. Uses local TCP listeners (no external connectivity needed).
# ---------------------------------------------------------------------------
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 8091)
$listener.Start()
try {
    # Blocked: nothing allowlisted, connect to 127.0.0.1:9000 must fail.
    $w05block = @'
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('127.0.0.1', 9000); $c.Close(); exit 1 } catch { exit 0 }
'@
    $r1 = Invoke-Probe -TaskId 'w05-block' -Command $w05block

    # Allowed: 127.0.0.1:8091 permit → connect must succeed.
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
# W-07  Wall-clock duration cap (CPU-rate cap is applied but asserted manually).
# ---------------------------------------------------------------------------
$limits7 = '{"max_duration_seconds":2}'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$w07 = @' Start-Sleep 10 '@
$r = Invoke-Probe -TaskId 'w07-dur' -Command $w07 -LimitsJson $limits7
$sw.Stop()
$ok = ($r.ExitCode -ne 0) -and ($sw.Elapsed.TotalSeconds -lt 8)
Add-Result 'W-07' $(if ($ok) { 'PASS' } else { 'FAIL' }) `
    "wall-clock cap killed before sleep (exit=$($r.ExitCode), elapsed=$([math]::Round($sw.Elapsed.TotalSeconds,1))s)"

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

# Clean up our own scratch (task temp dirs already removed by supervisor Drop).
Remove-Item (Join-Path $WorkingDir 'secrets') -Recurse -Force -ErrorAction SilentlyContinue

if ($autoFail) { exit 1 } else { exit 0 }
