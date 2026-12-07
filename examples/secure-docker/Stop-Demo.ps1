$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
& docker compose -f compose.simulator.yaml -f compose.desktop.yaml down
if ($LASTEXITCODE) { throw 'Container shutdown failed.' }
$recordPath = Join-Path $PSScriptRoot 'work\hardware-service.json'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (Test-Path -LiteralPath $recordPath) {
    $record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
    $candidate = Get-CimInstance Win32_Process -Filter "ProcessId = $($record.processId)"
    if ($candidate -and $candidate.ExecutablePath -eq $python -and $candidate.CommandLine -like '*ankhor_secure.desktop_service*') {
        Stop-Process -Id $record.processId
    }
    Remove-Item -LiteralPath $recordPath
}
Write-Host 'Demo stopped. Enrollment, setup code and USB key data were preserved. Reconnect the key before restarting if its secure CDC session was active.'
