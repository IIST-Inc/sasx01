param([string]$Port = 'COM220', [switch]$Build)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$recordPath = Join-Path $PSScriptRoot 'work\hardware-service.json'
$secretPath = Join-Path $PSScriptRoot '.demo\runtime\hardware-api-token.txt'
if (!(Test-Path -LiteralPath $python) -or !(Test-Path -LiteralPath $secretPath)) {
    throw 'Prepare the Python environment and .demo files as described in README.md first.'
}
if ($Build) {
    & docker build -t ankhor-runtime:0.1.0 .
    if ($LASTEXITCODE) { throw 'Runtime image build failed.' }
    & docker build -t ankhor-delivery:demo .demo/delivery
    if ($LASTEXITCODE) { throw 'Delivery image build failed.' }
}
$running = $null
if (Test-Path -LiteralPath $recordPath) {
    $record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
    $candidate = Get-CimInstance Win32_Process -Filter "ProcessId = $($record.processId)"
    if ($candidate -and $candidate.ExecutablePath -eq $python -and $candidate.CommandLine -like '*ankhor_secure.desktop_service*') {
        $running = $candidate
    }
}
if (!$running) {
    $arguments = @('-m', 'ankhor_secure.desktop_service', 'serve', '--port', $Port,
        '--directory', '.demo/runtime/hardware', '--payload', 'work/compiled/libworkload.so',
        '--vendor-key', '.demo/vendor/vendor.key', '--access-token-file', '.demo/runtime/hardware-api-token.txt')
    $process = Start-Process -FilePath $python -ArgumentList $arguments -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $PSScriptRoot 'work\hardware-service.out.log') `
        -RedirectStandardError (Join-Path $PSScriptRoot 'work\hardware-service.err.log')
    @{processId=$process.Id;port=$Port} | ConvertTo-Json | Set-Content -LiteralPath $recordPath
}
& docker compose -f compose.simulator.yaml -f compose.desktop.yaml up -d --remove-orphans
if ($LASTEXITCODE) { throw 'Container startup failed. See the Docker Desktop logs.' }
Write-Host 'Open http://localhost:8080 — choose your BYO password during first-time setup, then use your security key.'
Write-Host 'The initial setup code is in .demo/runtime/enrollment-token.txt. After Reset demo, use the new code you saved. Neither is the daily password.'
