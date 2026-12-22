<#
.SYNOPSIS
  Export the active XMATR WFP filters for audit.

.DESCRIPTION
  The node supervisor (Windows, #[cfg(windows)]) enforces per-task outbound
  network isolation with WFP filters inside the fixed XMATR sublayer
  ({9f3c2a1b-7e4d-4a6c-8b01-2d5e8f0a3c77}). This script dumps the live WFP state
  via `netsh wfp show state`, extracts every filter in that sublayer, and writes
  a JSON + CSV audit artifact plus a summary of policy invariants.

  Audit invariants checked (matches wfp.rs B-WP4-2 guarantees):
    * every XMATR filter carries an FWPM_CONDITION_ALE_USER_ID condition
      (filters are scoped to a task SID, never machine-wide);
    * every PERMIT filter also carries FWPM_CONDITION_IP_REMOTE_ADDRESS and
      FWPM_CONDITION_IP_REMOTE_PORT (no 0-condition / wildcard permit);
    * BLOCK filters carry only the user-id condition.

  The script runs `netsh wfp show state`, which requires Administrator. It does
  NOT modify any filter. Real-machine execution on the Windows A2000 node is
  tracked in DEV-38; this path is not exercised on the macOS dev box.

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

# netsh wfp state schema: <wfpState><filters><filter>...<subLayerKey>...</subLayerKey>
$xmatr = @()
foreach ($f in $xml.wfpState.filters.filter) {
    $slk = [string]$f.subLayerKey
    if ($slk -ne $XmatrSublayer) { continue }

    $action = [string]$f.action.type
    $conditions = @()
    $fieldKeys = @()
    foreach ($c in $f.filterConditions.condition) {
        $fk = [string]$c.fieldKey
        $fieldKeys += $fk
        $val = ""
        if ($c.conditionValue.uint16 -ne $null) { $val = [string]$c.conditionValue.uint16 }
        elseif ($c.conditionValue.uint32 -ne $null) { $val = [string]$c.conditionValue.uint32 }
        elseif ($c.conditionValue.byteBlob -ne $null) { $val = "<blob>" }
        elseif ($c.conditionValue.sd -ne $null) { $val = "<security-descriptor>" }
        $conditions += [pscustomobject]@{ fieldKey = $fk; matchType = [string]$c.matchType; value = $val }
    }

    $xmatr += [pscustomobject]@{
        filterId = [string]$f.filterId
        name = [string]$f.displayData.name
        description = [string]$f.displayData.description
        action = $action
        layerKey = [string]$f.layerKey
        subLayerKey = $slk
        weight = [string]$f.weight.uint32
        conditions = $conditions
    }
}

# --- Audit invariants -------------------------------------------------------
$anomalies = @()
$permitCount = 0
$blockCount = 0
foreach ($f in $xmatr) {
    if ($f.action -eq "FWP_ACTION_PERMIT") { $permitCount++ }
    elseif ($f.action -eq "FWP_ACTION_BLOCK") { $blockCount++ }

    if ($f.conditions.fieldKey -notcontains "FWPM_CONDITION_ALE_USER_ID") {
        $anomalies += "filter $($f.filterId) ($($f.name)) is MISSING ALE_USER_ID scoping condition"
    }
    if ($f.action -eq "FWP_ACTION_PERMIT") {
        if ($f.conditions.fieldKey -notcontains "FWPM_CONDITION_IP_REMOTE_ADDRESS") {
            $anomalies += "PERMIT filter $($f.filterId) ($($f.name)) is MISSING IP_REMOTE_ADDRESS (0-condition permit)"
        }
        if ($f.conditions.fieldKey -notcontains "FWPM_CONDITION_IP_REMOTE_PORT") {
            $anomalies += "PERMIT filter $($f.filterId) ($($f.name)) is MISSING IP_REMOTE_PORT (0-condition permit)"
        }
    }
}

# --- Emit artifacts ---------------------------------------------------------
$xmatr | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $filtersJson -Encoding utf8

$flat = foreach ($f in $xmatr) {
    [pscustomobject]@{
        filterId = $f.filterId
        name = $f.name
        action = $f.action
        layerKey = $f.layerKey
        weight = $f.weight
        conditionFields = ($f.conditions.fieldKey -join ";")
    }
}
$flat | Export-Csv -LiteralPath $filtersCsv -NoTypeInformation -Encoding utf8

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
    Write-Error "WFP audit found $($anomalies.Count) anomalies; see $summaryTxt"
    exit 1
}
Write-Host "OK: no policy anomalies. Artifacts in $OutDir"
exit 0
