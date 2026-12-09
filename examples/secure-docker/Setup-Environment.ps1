$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (!(Test-Path -LiteralPath '.venv\Scripts\python.exe')) {
    & py -3.12 -m venv .venv
    if ($LASTEXITCODE) { throw 'Install Python 3.12 with its Windows launcher, then run this script again.' }
}
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (Test-Path -LiteralPath 'tools\wheels') {
    & $python -m pip install --no-index --find-links tools/wheels -r requirements.lock
    if ($LASTEXITCODE) { throw 'Offline dependency installation failed.' }
    $bridgeWheels = @(Get-ChildItem -LiteralPath tools/wheels -Filter 'ankhor_secure_docker-*.whl')
    if ($bridgeWheels.Count -ne 1) { throw 'The customer bundle must contain exactly one bridge wheel.' }
    & $python -m pip install --no-deps --force-reinstall $bridgeWheels[0].FullName
} else {
    & $python -m pip install -r requirements.lock
    if ($LASTEXITCODE) { throw 'Dependency installation failed.' }
    & $python -m pip install --no-deps -e .
}
if ($LASTEXITCODE) { throw 'Environment setup failed. For an airgapped customer, request the full offline bundle.' }
Write-Host 'Environment ready. No USB key operation was performed.'
