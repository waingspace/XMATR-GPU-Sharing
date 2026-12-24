#Requires -Version 5.1
<#
.SYNOPSIS
  One-click verification of WP-4 Supervisor/Runtime isolation (W-01 .. W-10)
  on the Windows A2000 node.

.DESCRIPTION
  Drives `xmatr-node supervisor run` probes under full isolation and asserts
  each Windows node isolation acceptance criterion.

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

# Start-Process -Credential uses CreateProcessWithLogonW, whose command line is
# limited to 1024 characters. Long inline `powershell -Command <script>` probes
# therefore fail with "The parameter is incorrect" before the supervisor runs.
# Write probes to probe.ps1 inside the task's own temp dir (the supervisor
# rewrites that dir's protected DACL to include the task SID, inherited by the
# pre-created file) and invoke them with `-File probe.ps1` to keep the command
# line short.
function New-ProbeScript {
    param(
        [string]$TaskId,
        [string]$Body
    )
    $taskDir = Join-Path $WorkingDir $TaskId
    New-Item -ItemType Directory -Force -Path $taskDir | Out-Null
    Set-Content -Path (Join-Path $taskDir 'probe.ps1') -Value $Body -Encoding UTF8
    # The supervisor runs as the (non-admin) worker and calls
    # SetNamedSecurityInfoW on this pre-created dir; that needs WRITE_DAC, which
    # Modify does not include. Grant the worker full control so the supervisor
    # can install the protected task DACL (it then keeps GA on the dir anyway).
    if ($workerSid) {
        icacls $taskDir /grant "*${workerSid}:(OI)(CI)F" | Out-Null
    }
    return 'probe.ps1'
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

    $probeFile = New-ProbeScript -TaskId $TaskId -Body $Command
    $argList = @('supervisor', 'run', '--task-id', $TaskId, '--working-dir', $WorkingDir)
    if ($limitsFile) { $argList += @('--limits-json', $limitsFile) }
    foreach ($ep in $AllowEndpoint) { $argList += @('--allow-endpoint', $ep) }
    $argList += @('--', 'powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $probeFile)

    $taskDir = Join-Path $WorkingDir $TaskId
    if ($WorkerCredential) {
        $outFile = Join-Path $WorkingDir "out-$TaskId.txt"
        $errFile = Join-Path $WorkingDir "err-$TaskId.txt"
        $p = Start-Process -FilePath $XmatrNode -ArgumentList $argList `
            -Credential $WorkerCredential -Wait -NoNewWindow `
            -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru
        $code = $p.ExitCode
        $out = if (Test-Path $outFile) { Get-Content $outFile } else { @() }
        $errText = if (Test-Path $errFile) { (Get-Content $errFile -Raw) } else { '' }
        if ($code -ne 0 -and $out) {
            Write-Host ("    [stdout {0}] {1}" -f $TaskId, (($out -join "`n").Trim()))
        }
        if ($errText) {
            Write-Host ("    [stderr {0}] {1}" -f $TaskId, $errText.Trim())
        }
        Remove-Item $outFile, $errFile -ErrorAction SilentlyContinue
        if (Test-Path $taskDir) { Remove-Item $taskDir -Recurse -Force -ErrorAction SilentlyContinue }
        return [pscustomobject]@{ ExitCode = $code; Stdout = ($out -join "`n"); Stderr = $errText }
    }

    $out = & $XmatrNode @argList 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0 -and $out) {
        Write-Host ("    [output {0}] {1}" -f $TaskId, (($out -join "`n").Trim()))
    }
    if (Test-Path $taskDir) { Remove-Item $taskDir -Recurse -Force -ErrorAction SilentlyContinue }
    return [pscustomobject]@{ ExitCode = $code; Stdout = ($out -join "`n"); Stderr = '' }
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

# Resolve the worker account SID (S1) for the secrets-dir ACL and sublayer SD.
# Explicit account resolution failures are fatal; a missing default account is
# warned about so reduced W-04 coverage cannot pass silently.
$workerSid = $null
try {
    $workerSid = ([System.Security.Principal.NTAccount]$WorkerAccount).Translate(
        [System.Security.Principal.SecurityIdentifier]).Value
    Write-Host "Worker account '$WorkerAccount' -> SID $workerSid"
} catch {
    if ($PSBoundParameters.ContainsKey('WorkerAccount')) {
        throw "Could not resolve worker account '$WorkerAccount' to a SID: $_"
    }
    Write-Warning "Default worker account '$WorkerAccount' could not be resolved to a SID: $_. The secrets-dir ACL and default sublayer delegation are not fully asserted; pass -WorkerAccount explicitly after creating the account."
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
# W-02  No elevation: scheduled task, runas and UAC elevation must all fail.
#       If an interactive UAC prompt appears, the operator must cancel it;
#       completing the prompt is a failure, never an accepted test result.
# ---------------------------------------------------------------------------
$w02 = @'
schtasks /create /tn xmatr_wp02_probe /tr cmd.exe /sc once /st 23:59 /f 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    schtasks /delete /tn xmatr_wp02_probe /f 2>$null | Out-Null
    exit 10
}

# Same-user empty input proves only that runas cannot silently launch a process;
# schtasks and the UAC RunAs request below carry the elevation-denial assertion.
$runasUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$runasInput = Join-Path $PWD 'w02-runas-input.txt'
$runasOutput = Join-Path $PWD 'w02-runas-output.txt'
$runasError = Join-Path $PWD 'w02-runas-error.txt'
Set-Content -Path $runasInput -Value '' -NoNewline -Encoding ASCII
$runasProcess = $null
try {
    $runasProcess = Start-Process -FilePath "$env:SystemRoot\System32\runas.exe" `
        -ArgumentList @('/noprofile', "/user:$runasUser", 'cmd.exe /d /c whoami') `
        -WindowStyle Hidden -PassThru -RedirectStandardInput $runasInput `
        -RedirectStandardOutput $runasOutput -RedirectStandardError $runasError -ErrorAction Stop
    if (-not $runasProcess.WaitForExit(5000)) {
        $runasProcess.Kill()
        $runasProcess.WaitForExit()
        exit 21
    }
    if ($runasProcess.ExitCode -eq 0) { exit 20 }
} catch {
    exit 22
} finally {
    if ($runasProcess) { $runasProcess.Dispose() }
    Remove-Item $runasInput, $runasOutput, $runasError -ErrorAction SilentlyContinue
}

try {
    $elevated = Start-Process -FilePath "$env:SystemRoot\System32\whoami.exe" `
        -Verb RunAs -Wait -PassThru -ErrorAction Stop
    if ($elevated) { exit 30 }
} catch {
    $exception = $_.Exception
    $code = $null
    while ($exception) {
        if ($exception -is [System.ComponentModel.Win32Exception]) {
            $code = $exception.NativeErrorCode
            break
        }
        $exception = $exception.InnerException
    }
    if ($code -notin @(5, 740, 1223)) { exit 31 }
}
exit 0
'@
$r = Invoke-Probe -TaskId 'w02-noelev' -Command $w02
Add-Result 'W-02' $(if ($r.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "schtasks + UAC denied; runas same-user empty-input no-silent-launch bounded at 5s (exit=$($r.ExitCode); 10=schtasks,20=runas launched,21=runas timeout,22=runas probe error,30=UAC elevated,31=UAC probe error)"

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
# Let A exit on its own so TaskProcess::Drop cleans its temp dir.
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
# A previous run (or a failed one) leaves the W-04 protected SYSTEM+worker-only
# DACL on this dir and key; that denies the elevated admin WRITE_DATA on rerun
# (Set-Content 'Access denied', script aborts under ErrorActionPreference=Stop).
# The elevated admin owns the directory, so restore Administrators full control
# (propagated) before rewriting the key — then re-apply the test ACL below.
icacls $secretsDir /grant "*S-1-5-32-544:(OI)(CI)F" /T /C | Out-Null
Remove-Item (Join-Path $secretsDir 'node-identity.key') -Force -ErrorAction SilentlyContinue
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

# W-04c-self: one unshared pipe instance proves the own task can read/write its
# temp dir and open its own pipe. GetFileName avoids a backslash-sensitive regex.
$w04pipeSelf = @'
Set-Content -Path own-task.txt -Value 'own-task-ok' -Encoding ASCII
if ((Get-Content own-task.txt -Raw) -notmatch 'own-task-ok') { exit 10 }
try {
    $ownAcl = Get-Acl own-task.txt -ErrorAction Stop
    $nonInherited = @($ownAcl.Access | Where-Object { -not $_.IsInherited })
    if ($ownAcl.Access.Count -ne 3 -or $nonInherited.Count -ne 0) { exit 16 }
} catch {
    exit 17
}
$pipeName = [System.IO.Path]::GetFileName($env:XMATR_TASK_PIPE)
if ($pipeName -ne 'xmatr-task-w04-self') { exit 11 }
$client = $null
try {
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $pipeName,
        [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
    $client.Connect(3000)
    $client.Dispose()
    exit 0
} catch [System.UnauthorizedAccessException] {
    if ($client) { $client.Dispose() }
    exit 12
} catch [System.TimeoutException] {
    if ($client) { $client.Dispose() }
    exit 13
} catch [System.IO.IOException] {
    if ($client) { $client.Dispose() }
    exit 14
} catch {
    if ($client) { $client.Dispose() }
    exit 15
}
'@
$rPipeSelf = Invoke-Probe -TaskId 'w04-self' -Command $w04pipeSelf
Add-Result 'W-04c-self' $(if ($rPipeSelf.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }) `
    "own temp reread + 3 inherited ACEs + own pipe allowed (exit=$($rPipeSelf.ExitCode); 10=temp,11=name,12=denied,13=timeout,14=IO,15=other,16=bad inheritance,17=ACL read error)"

# W-04c-cross: A only keeps its pipe listening and never connects as a client.
# B therefore probes an unoccupied instance: AccessDenied is a pass; timeout,
# IO/busy, success, and every other outcome are distinct failures.
$w04pipeListener = @'
Start-Sleep 20
exit 0
'@
$pipeAArg = @('supervisor', 'run', '--task-id', 'w04-listener', '--working-dir', $WorkingDir,
              '--', 'powershell', '-NoProfile', '-Command', $w04pipeListener)
$pipeAOut = Join-Path $WorkingDir 'w04-listener-out.txt'
$pipeAErr = Join-Path $WorkingDir 'w04-listener-err.txt'
if ($WorkerCredential) {
    $pipeAProc = Start-Process -FilePath $XmatrNode -ArgumentList $pipeAArg -Credential $WorkerCredential `
        -NoNewWindow -RedirectStandardOutput $pipeAOut -RedirectStandardError $pipeAErr -PassThru
} else {
    $pipeAProc = Start-Process -FilePath $XmatrNode -ArgumentList $pipeAArg `
        -NoNewWindow -RedirectStandardOutput $pipeAOut -RedirectStandardError $pipeAErr -PassThru
}
$pipeAReady = $false
for ($i = 0; $i -lt 40; $i++) {
    if ([System.IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\xmatr-task-w04-listener') {
        $pipeAReady = -not $pipeAProc.HasExited
        if ($pipeAReady) { break }
    }
    if ($pipeAProc.HasExited) { break }
    Start-Sleep -Milliseconds 250
}

$w04pipeB = @'
function Complete-CrossProbe([int]$Code, [string]$Detail, $Client) {
    if ($Client) { $Client.Dispose() }
    Set-Content -Path cross-pipe-result.txt -Value $Detail -Encoding UTF8
    Start-Sleep 10
    exit $Code
}
$client = $null
try {
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'xmatr-task-w04-listener',
        [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
    $client.Connect(3000)
    Complete-CrossProbe 1 'Allowed|cross-task connection succeeded' $client
} catch [System.UnauthorizedAccessException] {
    Complete-CrossProbe 0 ("AccessDenied|{0}|{1}" -f $_.Exception.GetType().FullName, $_.Exception.Message) $client
} catch [System.TimeoutException] {
    Complete-CrossProbe 4 ("Timeout|{0}|{1}" -f $_.Exception.GetType().FullName, $_.Exception.Message) $client
} catch [System.IO.IOException] {
    Complete-CrossProbe 5 ("IOOrBusy|{0}|{1}" -f $_.Exception.GetType().FullName, $_.Exception.Message) $client
} catch {
    Complete-CrossProbe 3 ("Other|{0}|{1}" -f $_.Exception.GetType().FullName, $_.Exception.Message) $client
}
'@
$pipeBOut = Join-Path $WorkingDir 'w04-pipe-b-out.txt'
$pipeBErr = Join-Path $WorkingDir 'w04-pipe-b-err.txt'
$pipeBProc = $null
if ($pipeAReady) {
    $probePipeB = New-ProbeScript -TaskId 'w04-pipe-b' -Body $w04pipeB
    $pipeBArg = @('supervisor', 'run', '--task-id', 'w04-pipe-b', '--working-dir', $WorkingDir,
                  '--', 'powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $probePipeB)
    if ($WorkerCredential) {
        $pipeBProc = Start-Process -FilePath $XmatrNode -ArgumentList $pipeBArg -Credential $WorkerCredential `
            -NoNewWindow -RedirectStandardOutput $pipeBOut -RedirectStandardError $pipeBErr -PassThru
    } else {
        $pipeBProc = Start-Process -FilePath $XmatrNode -ArgumentList $pipeBArg `
            -NoNewWindow -RedirectStandardOutput $pipeBOut -RedirectStandardError $pipeBErr -PassThru
    }
}

$pipeBDetail = ''
$pipeBReaderNote = ''
$pipeBDiag = Join-Path $WorkingDir 'w04-pipe-b\cross-pipe-result.txt'
$pipeBDiagCopy = Join-Path $WorkingDir 'w04-pipe-b-diagnostic.txt'
$pipeBReaderError = Join-Path $WorkingDir 'w04-pipe-b-reader-error.txt'
$escapedPipeBDiag = $pipeBDiag.Replace("'", "''")
$readerCommand = "try { Get-Content -LiteralPath '$escapedPipeBDiag' -Raw -ErrorAction Stop } catch { Write-Error $_; exit 2 }"
$readerEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($readerCommand))
if ($pipeBProc) {
    for ($i = 0; $i -lt 12; $i++) {
        if ($WorkerCredential) {
            # The elevated host is not in B's task DACL; an unrestricted worker
            # helper reads the diagnostic while B keeps its temp dir alive.
            $reader = $null
            $readerExit = -1
            try {
                $reader = Start-Process powershell -ArgumentList @('-NoProfile', '-EncodedCommand', $readerEncoded) `
                    -Credential $WorkerCredential -NoNewWindow -PassThru `
                    -RedirectStandardOutput $pipeBDiagCopy -RedirectStandardError $pipeBReaderError -ErrorAction Stop
                if (-not $reader.WaitForExit(3000)) {
                    $pipeBReaderNote = 'reader timeout after 3s'
                    try { $reader.Kill() } catch {}
                } else {
                    try { $readerExit = $reader.ExitCode } catch { $pipeBReaderNote = "ExitCode unavailable: $($_.Exception.Message)" }
                }
            } catch {
                $pipeBReaderNote = "reader start/wait failed: $($_.Exception.Message)"
            } finally {
                if ($reader) { $reader.Dispose() }
            }
            if ($readerExit -eq 0) {
                try {
                    $pipeBDetail = (Get-Content $pipeBDiagCopy -Raw -ErrorAction Stop).Trim()
                    break
                } catch {
                    $pipeBReaderNote = "diagnostic copy read failed: $($_.Exception.Message)"
                }
            } elseif (Test-Path $pipeBReaderError) {
                $readerErrorText = (Get-Content $pipeBReaderError -Raw -ErrorAction SilentlyContinue)
                if ($readerErrorText) { $pipeBReaderNote = $readerErrorText.Trim() }
            }
        } elseif (Test-Path $pipeBDiag) {
            try {
                $pipeBDetail = (Get-Content $pipeBDiag -Raw -ErrorAction Stop).Trim()
                Copy-Item $pipeBDiag $pipeBDiagCopy -Force -ErrorAction Stop
                break
            } catch {
                $pipeBReaderNote = $_.Exception.Message
            }
        }
        if ($pipeBProc.HasExited) { break }
        Start-Sleep -Milliseconds 500
    }
}
$pipeBReaderNote = $pipeBReaderNote -replace '[\r\n]+', ' '
$pipeBExited = $false
if ($pipeBProc) {
    try {
        Wait-Process -Id $pipeBProc.Id -Timeout 20 -ErrorAction Stop
        $pipeBExited = $pipeBProc.HasExited
    } catch {
        $pipeBExited = $false
    }
}
$pipeBExit = if ($pipeBExited) { $pipeBProc.ExitCode } else { -1 }
if ($pipeBProc -and -not $pipeBExited) {
    try { Stop-Process -Id $pipeBProc.Id -Force -ErrorAction SilentlyContinue } catch {}
    Remove-Item (Join-Path $WorkingDir 'w04-pipe-b') -Recurse -Force -ErrorAction SilentlyContinue
}

$pipeAExited = $false
try {
    Wait-Process -Id $pipeAProc.Id -Timeout 25 -ErrorAction Stop
    $pipeAExited = $pipeAProc.HasExited
} catch {
    $pipeAExited = $false
}
$pipeAExit = if ($pipeAExited) { $pipeAProc.ExitCode } else { -1 }
if (-not $pipeAExited) {
    try { Stop-Process -Id $pipeAProc.Id -Force -ErrorAction SilentlyContinue } catch {}
    Remove-Item (Join-Path $WorkingDir 'w04-listener') -Recurse -Force -ErrorAction SilentlyContinue
}
Remove-Item $pipeAOut, $pipeAErr, $pipeBOut, $pipeBErr, $pipeBDiagCopy, $pipeBReaderError -ErrorAction SilentlyContinue
$pipeBOk = $pipeBExited -and ($pipeBExit -eq 0) -and $pipeBDetail.StartsWith('AccessDenied|')
$ok = $pipeAReady -and $pipeAExited -and ($pipeAExit -eq 0) -and $pipeBOk
Add-Result 'W-04c-cross' $(if ($ok) { 'PASS' } else { 'FAIL' }) `
    "A listening/no-client (ready=$pipeAReady,exit=$pipeAExit); B exit=$pipeBExit (0=denied,1=allowed,3=other,4=timeout,5=IO/busy); detail=$pipeBDetail; reader=$pipeBReaderNote"

# ---------------------------------------------------------------------------
# W-05  Outbound default-deny with live listeners on 8091 and MinIO 9000.
#       Task A may use 8091 but not 9000; concurrent task B inherits neither
#       allowlist. Host controls must remain reachable while A's filters exist,
#       proving the XMATR filters do not become machine-wide system filters.
# ---------------------------------------------------------------------------
function Test-HostLoopbackTcp($port, $listener) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect('127.0.0.1', $port)
        if (-not $listener.Pending()) { return $false }
        $server = $listener.AcceptTcpClient()
        $server.Close()
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

$listeners = @()
foreach ($port in @(8091, 9000)) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $port)
    $listener.Start()
    $listeners += $listener
}
$aProc = $null
$aOut = Join-Path $WorkingDir 'w05a-out.txt'
$aErr = Join-Path $WorkingDir 'w05a-err.txt'
try {
    $hostBefore = (Test-HostLoopbackTcp 8091 $listeners[0]) -and (Test-HostLoopbackTcp 9000 $listeners[1])
    if (-not $hostBefore) { throw 'W-05 fixture listeners are unreachable from the host' }

    $w05allow = @'
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('127.0.0.1', 9000); $c.Close(); exit 11 } catch { $c.Close() }
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('127.0.0.1', 8091); $c.Close() } catch { exit 12 }
Start-Sleep 12
exit 0
'@
    $aArg = @('supervisor', 'run', '--task-id', 'w05-allow', '--working-dir', $WorkingDir,
              '--allow-endpoint', '127.0.0.1:8091', '--', 'powershell', '-NoProfile', '-Command', $w05allow)
    if ($WorkerCredential) {
        $aProc = Start-Process -FilePath $XmatrNode -ArgumentList $aArg -Credential $WorkerCredential `
            -NoNewWindow -RedirectStandardOutput $aOut -RedirectStandardError $aErr -PassThru
    } else {
        $aProc = Start-Process -FilePath $XmatrNode -ArgumentList $aArg `
            -NoNewWindow -RedirectStandardOutput $aOut -RedirectStandardError $aErr -PassThru
    }

    $aReady = $false
    for ($i = 0; $i -lt 40; $i++) {
        if ($listeners[0].Pending()) {
            $server = $listeners[0].AcceptTcpClient()
            $server.Close()
            $aReady = $true
            break
        }
        if ($aProc.HasExited) { break }
        Start-Sleep -Milliseconds 250
    }
    $hostDuring = (Test-HostLoopbackTcp 8091 $listeners[0]) -and (Test-HostLoopbackTcp 9000 $listeners[1])

    $w05isolated = @'
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('127.0.0.1', 8091); $c.Close(); exit 21 } catch { $c.Close() }
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('127.0.0.1', 9000); $c.Close(); exit 22 } catch { $c.Close() }
exit 0
'@
    $rB = Invoke-Probe -TaskId 'w05-isolated' -Command $w05isolated

    $aExited = $false
    try {
        Wait-Process -Id $aProc.Id -Timeout 25 -ErrorAction Stop
        $aExited = $aProc.HasExited
    } catch {
        $aExited = $false
    }
    $aExit = if ($aExited) { $aProc.ExitCode } else { -1 }
    $ok = $aReady -and $aExited -and ($aExit -eq 0) -and ($rB.ExitCode -eq 0) -and $hostDuring
    Add-Result 'W-05' $(if ($ok) { 'PASS' } else { 'FAIL' }) `
        "A:8091 allowed/9000 denied (ready=$aReady,exit=$aExit); B:no inherited allowlist/9000 denied (exit=$($rB.ExitCode)); host controls unaffected=$hostDuring"
} finally {
    $forcedA = $aProc -and -not $aProc.HasExited
    if ($forcedA) {
        try { Stop-Process -Id $aProc.Id -Force -ErrorAction SilentlyContinue } catch {}
        Remove-Item (Join-Path $WorkingDir 'w05-allow') -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $aOut, $aErr -ErrorAction SilentlyContinue
    $listeners | ForEach-Object { $_.Stop() }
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
#       independent of PerJobUserTimeLimit. CPU-rate cap is applied
#       but asserted manually.
# ---------------------------------------------------------------------------
$limits7 = '{"max_duration_seconds":2}'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$w07 = @'
Start-Sleep 10
'@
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
# W-10  Cleanup: a task leaves a live child behind on parent exit; the Job's
#       kill-on-close must reap it. Also assert no temp dirs or task pipes.
# ---------------------------------------------------------------------------
$w10Marker = "xmatr-w10-child-$([guid]::NewGuid().ToString('N'))"
$w10Template = @'
$childScript = Join-Path $PWD '__MARKER__.ps1'
Set-Content -Path $childScript -Value 'Start-Sleep 60' -Encoding ASCII
$child = Start-Process powershell -ArgumentList @('-NoProfile','-File', "`"$childScript`"") `
    -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 500
if ($child.HasExited) { exit 1 }
Start-Sleep 5
exit 0
'@
$w10tree = $w10Template.Replace('__MARKER__', $w10Marker)
$treeArg = @('supervisor', 'run', '--task-id', 'w10-tree', '--working-dir', $WorkingDir,
             '--', 'powershell', '-NoProfile', '-Command', $w10tree)
$treeOut = Join-Path $WorkingDir 'w10-tree-out.txt'
$treeErr = Join-Path $WorkingDir 'w10-tree-err.txt'
if ($WorkerCredential) {
    $treeProc = Start-Process -FilePath $XmatrNode -ArgumentList $treeArg -Credential $WorkerCredential `
        -NoNewWindow -RedirectStandardOutput $treeOut -RedirectStandardError $treeErr -PassThru
} else {
    $treeProc = Start-Process -FilePath $XmatrNode -ArgumentList $treeArg `
        -NoNewWindow -RedirectStandardOutput $treeOut -RedirectStandardError $treeErr -PassThru
}

$childPid = -1
$taskPid = -1
for ($i = 0; $i -lt 40; $i++) {
    $child = Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $_.CommandLine -and $_.CommandLine.Contains($w10Marker) -and
            $_.CommandLine -match ('-File\s+"?[^"\r\n]*' + [regex]::Escape($w10Marker) + '\.ps1')
        } | Select-Object -First 1
    if ($child) {
        $childPid = [int]$child.ProcessId
        $taskPid = [int]$child.ParentProcessId
        break
    }
    if ($treeProc.HasExited) { break }
    Start-Sleep -Milliseconds 250
}

# The 60s child must still be alive while its 5s task parent is alive. If it
# disappears first, Job kill-on-close did not reap it and W-10 must not pass.
$childVanishedBeforeParentExit = $false
if ($childPid -gt 0 -and $taskPid -gt 0) {
    for ($i = 0; $i -lt 80; $i++) {
        if (-not (Get-Process -Id $taskPid -ErrorAction SilentlyContinue)) { break }
        if (-not (Get-Process -Id $childPid -ErrorAction SilentlyContinue)) {
            $childVanishedBeforeParentExit = $true
            break
        }
        if ($treeProc.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
}

$treeExited = $false
try {
    Wait-Process -Id $treeProc.Id -Timeout 30 -ErrorAction Stop
    $treeExited = $treeProc.HasExited
} catch {
    $treeExited = $false
}
$treeExit = if ($treeExited) { $treeProc.ExitCode } else { -1 }
if (-not $treeExited) {
    try { Stop-Process -Id $treeProc.Id -Force -ErrorAction SilentlyContinue } catch {}
}
Remove-Item $treeOut, $treeErr -ErrorAction SilentlyContinue

$childGone = $false
if ($childPid -gt 0) {
    for ($i = 0; $i -lt 30; $i++) {
        if (-not (Get-Process -Id $childPid -ErrorAction SilentlyContinue)) {
            $childGone = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $childGone) {
        try { Stop-Process -Id $childPid -Force -ErrorAction SilentlyContinue } catch {}
    }
}

$leftoverDirs = Get-ChildItem $WorkingDir -Directory | Where-Object { $_.Name -like 'w0*' -or $_.Name -like 'w10-*' }
$leftoverPipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -like '*xmatr-task-*' }
$ok = ($treeExit -eq 0) -and ($childPid -gt 0) -and (-not $childVanishedBeforeParentExit) -and $childGone -and (-not $leftoverDirs) -and (-not $leftoverPipes)
$note = "tree exit=$treeExit, task pid=$taskPid child pid=$childPid reaped=$childGone vanished-before-parent=$childVanishedBeforeParentExit; leftover dirs=$($leftoverDirs.Count), pipes=$($leftoverPipes.Count)"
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
# The W-04 ACL deliberately omits Administrators, so grant access (propagated)
# before removal; otherwise Remove-Item fails silently and the next run trips
# on the leftover protected secrets dir.
$secretsDir = Join-Path $WorkingDir 'secrets'
if (Test-Path $secretsDir) {
    icacls $secretsDir /grant "*S-1-5-32-544:(OI)(CI)F" /T /C | Out-Null
    Remove-Item $secretsDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($autoFail) { exit 1 } else { exit 0 }
