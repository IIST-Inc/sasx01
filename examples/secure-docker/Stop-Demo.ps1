param([switch]$BridgeOnly)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$recordPath = Join-Path $PSScriptRoot 'work\hardware-service.json'
$record = if (Test-Path -LiteralPath $recordPath) { Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json } else { $null }
$project = if ($record.project) { $record.project } elseif ($env:COMPOSE_PROJECT_NAME) { $env:COMPOSE_PROJECT_NAME } elseif (Test-Path -LiteralPath '.demo/runtime/image.json') { 'ankhor-' + (Get-Content -LiteralPath '.demo/runtime/image.json' -Raw | ConvertFrom-Json).image_uid } else { 'ankhor-secure-docker' }
if (!$BridgeOnly) {
    & docker compose -p $project -f compose.customer.yaml down --remove-orphans
    if ($LASTEXITCODE) { throw 'Container shutdown failed.' }
}
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (Test-Path -LiteralPath $recordPath) {
    $candidate = Get-CimInstance Win32_Process -Filter "ProcessId = $($record.processId)"
    if ($candidate -and $candidate.ExecutablePath -eq $python -and $candidate.CommandLine -like '*ankhor_secure.desktop_service*') {
        $children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($candidate.ProcessId)"
        foreach ($child in $children) {
            if ($child.Name -like 'python*' -and $child.CommandLine -like '*ankhor_secure.desktop_service*') {
                Stop-Process -Id $child.ProcessId -ErrorAction SilentlyContinue
            }
        }
        Stop-Process -Id $candidate.ProcessId -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $recordPath
}
if (!$BridgeOnly) { Write-Host 'Demo stopped. Enrollment, licensed image and USB key data were preserved.' }
