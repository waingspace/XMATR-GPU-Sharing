<#
.SYNOPSIS
  Export the active XMATR WFP filters for audit.

.DESCRIPTION
  The node supervisor (Windows, #[cfg(windows)]) enforces per-task outbound
  network isolation with WFP filters inside the fixed XMATR sublayer
  ({9f3c2a1b-7e4d-4a6c-8b01-2d5e8f0a3c77}). This script dumps the live WFP state
  via `netsh wfp show state`, extracts every filter in that sublayer, and writes
  a JSON + CSV audit artifact plus a summary of policy invariants.

  Audit invariants checked (matches the supervisor's WFP policy guarantees):
    * every XMATR filter carries an FWPM_CONDITION_ALE_USER_ID condition
      (filters are scoped to a task SID, never machine-wide);
    * every PERMIT filter also carries FWPM_CONDITION_IP_REMOTE_ADDRESS and
      FWPM_CONDITION_IP_REMOTE_PORT (no 0-condition / wildcard permit);
    * every BLOCK filter carries ONLY the ALE_USER_ID condition (default-deny is
      scoped to the task, never machine-wide).

  Field keys emitted by `netsh` may be symbolic names or GUIDs; both are
  normalized before comparison.

  The script runs `netsh wfp show state`, which requires Administrator. It does
  NOT modify any filter. It fails closed: zero XMATR filters (sublayer absent or
  no active policy) or any invariant violation exits non-zero. Real-machine
  execution on the Windows node is tracked separately; this path is not
  exercised on the macOS dev box.

.PARAMETER OutDir
  Directory to write wfp-state.xml, wfp-filters.json, wfp-filters.csv and the
  audit summary. Defaults to the current directory. Created if missing.

.PARAMETER KeepStateXml
  Keep the raw netsh wfp-state.xml after parsing. By default it is removed
  after the JSON/CSV artifacts are written.

.EXAMPLE
  .\export-wfp-rules.ps1 -OutDir .\audit
#>

[CmdletBinding()]
param(
    [string]$OutDir = ".",
    [switch]$KeepStateXml
)

$ErrorActionPreference = "Stop"

# Fixed XMATR sublayer GUID (matches XMATR_SUBLAYER_GUID in
# xmatr-node/src/supervisor/wfp.rs). Filters outside this sublayer are ignored.
$XmatrSublayer = "{9f3c2a1b-7e4d-4a6c-8b01-2d5e8f0a3c77}"

# Canonical symbolic names -> SDK GUIDs (from windows-sys
# Win32::NetworkManagement::WindowsFilteringPlatform, verified against the
# upstream FWPM_CONDITION_* constants). netsh may emit either form; normalize
# so the invariant checks never silently pass on a GUID-vs-symbol mismatch.
$ConditionMap = [ordered]@{
    "FWPM_CONDITION_ALE_USER_ID"       = "{AF043A0A-B34D-4F86-979C-C90371AF6E66}"
    "FWPM_CONDITION_IP_REMOTE_ADDRESS" = "{B235AE9A-1D64-49B8-A44C-5FF3D9095045}"
    "FWPM_CONDITION_IP_REMOTE_PORT"    = "{C35A604D-D22B-4E1A-91B4-68F674EE674B}"
}

function Normalize-FieldKey {
    param([string]$Key)
    if ([string]::IsNullOrWhiteSpace($Key)) { return "" }
    # Trim whitespace and surrounding braces (netsh emits both `{GUID}` and
    # `GUID`), then compare case-insensitively against the symbolic name and
    # the canonical GUID.
    $k = $Key.Trim().TrimStart('{').TrimEnd('}')
    foreach ($sym in $ConditionMap.Keys) {
        $guid = $ConditionMap[$sym].TrimStart('{').TrimEnd('}')
        if ($k -ieq $sym -or $k -ieq $guid) { return $sym }
    }
    return $k.ToUpperInvariant()
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    throw "export-wfp-rules requires Administrator (netsh wfp show state reads the full WFP store)."
}

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path

$stateXml = Join-Path $OutDir "wfp-state.xml"
$filtersJson = Join-Path $OutDir "wfp-filters.json"
$filtersCsv = Join-Path $OutDir "wfp-filters.csv"
$summaryTxt = Join-Path $OutDir "wfp-audit-summary.txt"

Write-Host "Dumping WFP state to $stateXml ..."
& netsh wfp show state file="$stateXml" | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $stateXml)) {
    throw "netsh wfp show state failed (exit $LASTEXITCODE)."
}

Write-Host "Parsing WFP state and extracting XMATR sublayer filters ..."
[xml]$xml = Get-Content -LiteralPath $stateXml -Raw

# netsh wfp state schema:
#   <wfpstate><layers><item>...<filters><item>...<subLayerKey>...</subLayerKey>
#     <filterCondition><item><fieldKey>...</fieldKey>...</item></filterCondition>
#     <weight><uint32>...</uint32></weight></item></filters></item></layers></wfpstate>
$xmatr = @()
foreach ($layer in $xml.wfpstate.layers.item) {
    foreach ($f in $layer.filters.item) {
        $slk = [string]$f.subLayerKey
        if ($slk -ne $XmatrSublayer) { continue }

        $filterId = [string]$f.filterKey
        if ([string]::IsNullOrWhiteSpace($filterId)) { $filterId = [string]$f.filterId }

        $action = ([string]$f.action.type).ToUpperInvariant()
        $conditions = @()
        $fieldKeys = @()
        foreach ($c in $f.filterCondition.item) {
            $fk = Normalize-FieldKey ([string]$c.fieldKey)
            $fieldKeys += $fk
            $val = ""
            if ($c.conditionValue.uint16 -ne $null) { $val = [string]$c.conditionValue.uint16 }
            elseif ($c.conditionValue.uint32 -ne $null) { $val = [string]$c.conditionValue.uint32 }
            elseif ($c.conditionValue.byteBlob -ne $null) { $val = "<blob>" }
            elseif ($c.conditionValue.sd -ne $null) { $val = "<security-descriptor>" }
            $conditions += [pscustomobject]@{ fieldKey = $fk; matchType = [string]$c.matchType; value = $val }
        }

        $weight = ""
        if ($f.weight.uint32 -ne $null) { $weight = [string]$f.weight.uint32 }
        elseif ($f.weight.uint64 -ne $null) { $weight = [string]$f.weight.uint64 }
        elseif ($f.weight.uint8 -ne $null) { $weight = [string]$f.weight.uint8 }

        $xmatr += [pscustomobject]@{
            filterId = $filterId
            name = [string]$f.displayData.name
            description = [string]$f.displayData.description
            action = $action
            layerKey = [string]$f.layerKey
            subLayerKey = $slk
            weight = $weight
            conditions = $conditions
            conditionFields = $fieldKeys
        }
    }
}

# --- Audit invariants -------------------------------------------------------
$anomalies = @()
$permitCount = 0
$blockCount = 0

# Fail closed: no XMATR filters means the sublayer / policy is absent.
if ($xmatr.Count -eq 0) {
    $anomalies += "no XMATR filters found in sublayer $XmatrSublayer (policy not installed?)"
}

foreach ($f in $xmatr) {
    if ($f.action -eq "FWP_ACTION_PERMIT") { $permitCount++ }
    elseif ($f.action -eq "FWP_ACTION_BLOCK") { $blockCount++ }

    if ($f.conditionFields -notcontains "FWPM_CONDITION_ALE_USER_ID") {
        $anomalies += "filter $($f.filterId) ($($f.name)) is MISSING ALE_USER_ID scoping condition"
    }
    if ($f.action -eq "FWP_ACTION_PERMIT") {
        if ($f.conditionFields -notcontains "FWPM_CONDITION_IP_REMOTE_ADDRESS") {
            $anomalies += "PERMIT filter $($f.filterId) ($($f.name)) is MISSING IP_REMOTE_ADDRESS (0-condition permit)"
        }
        if ($f.conditionFields -notcontains "FWPM_CONDITION_IP_REMOTE_PORT") {
            $anomalies += "PERMIT filter $($f.filterId) ($($f.name)) is MISSING IP_REMOTE_PORT (0-condition permit)"
        }
    }
    if ($f.action -eq "FWP_ACTION_BLOCK") {
        $nonUser = @($f.conditionFields | Where-Object { $_ -ne "FWPM_CONDITION_ALE_USER_ID" })
        if ($nonUser.Count -ne 0) {
            $anomalies += "BLOCK filter $($f.filterId) ($($f.name)) carries extra conditions: $($nonUser -join ',') (must be user-id only)"
        }
    }
}

# --- Emit artifacts ---------------------------------------------------------
# Skip artifact writes when there are no XMATR filters (fail-closed path: an
# anomaly is already recorded above and the script exits 1 below); avoid
# emitting null JSON or a header-only CSV.
if ($xmatr.Count -gt 0) {
    $xmatr | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $filtersJson -Encoding utf8

    $flat = foreach ($f in $xmatr) {
        [pscustomobject]@{
            filterId = $f.filterId
            name = $f.name
            action = $f.action
            layerKey = $f.layerKey
            weight = $f.weight
            conditionFields = ($f.conditionFields -join ";")
        }
    }
    $flat | Export-Csv -LiteralPath $filtersCsv -NoTypeInformation -Encoding utf8
}

$summary = @(
    "XMATR WFP audit export"
    "sublayer:       $XmatrSublayer"
    "generated at:   $(Get-Date -Format s)"
    "total filters:  $($xmatr.Count)"
    "  PERMIT:       $permitCount"
    "  BLOCK:        $blockCount"
    "anomalies:      $($anomalies.Count)"
)
if ($anomalies.Count -gt 0) {
    $summary += ""
    $summary += "ANOMALIES:"
    $summary += $anomalies
}
$summary | Set-Content -LiteralPath $summaryTxt -Encoding utf8
$summary | ForEach-Object { Write-Host $_ }

if (-not $KeepStateXml) {
    Remove-Item -LiteralPath $stateXml -Force
}

if ($anomalies.Count -gt 0) {
    Write-Error -Message "WFP audit found $($anomalies.Count) anomalies; see $summaryTxt" -ErrorAction Continue
    exit 1
}
Write-Host "OK: no policy anomalies. Artifacts in $OutDir"
exit 0
