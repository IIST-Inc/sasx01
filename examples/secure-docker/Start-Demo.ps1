[CmdletBinding(PositionalBinding=$false)]
param([Parameter(Position=0)][string]$Port = '/dev/ttyUSB0', [string]$Image = '', [switch]$Build, [Parameter(ValueFromRemainingArguments=$true)][string[]]$Remaining)
$ErrorActionPreference = 'Stop'
if ($Port -eq '--port') {
    if ($Remaining.Count -ne 1 -or [string]::IsNullOrWhiteSpace($Remaining[0]) -or $Remaining[0].StartsWith('-')) {
        throw 'Provide a serial port, for example .\Start-Demo.ps1 --port COM4'
    }
    $Port = $Remaining[0]
} elseif ($Remaining.Count -gt 0 -or [string]::IsNullOrWhiteSpace($Port) -or $Port.StartsWith('-')) {
    throw 'Provide a serial port, for example .\Start-Demo.ps1 --port COM4'
}
if ($env:OS -eq 'Windows_NT' -and !$PSBoundParameters.ContainsKey('Port')) {
    Write-Warning 'Plug in the licensed Ankhor key, find its COM port in Device Manager under Ports (COM & LPT), then run .\Start-Demo.ps1 --port COM4 using that port.'
    return
}
if ($Build) { throw 'Customer startup does not manufacture images. Use Build-Demo.ps1 on the manufacturer computer.' }
Set-Location -LiteralPath $PSScriptRoot
if (!$Image -and (Test-Path -LiteralPath '.env')) {
    $imageLine = Get-Content -LiteralPath '.env' | Where-Object { $_ -match '^ANKHOR_CUSTOMER_IMAGE=' } | Select-Object -First 1
    if ($imageLine) { $Image = $imageLine.Substring('ANKHOR_CUSTOMER_IMAGE='.Length).Trim() }
}
if (!$Image) { $Image = 'ankhor-delivery:licensed' }
Write-Warning 'DEMO ONLY. DO NOT USE IN PRODUCTION.'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) { throw 'Run .\Setup-Environment.ps1 first.' }
& docker image inspect $Image --format '{{.Id}}' | Out-Null
if ($LASTEXITCODE) { throw 'Load the supplied customer image with docker load --input customer-image.tar before starting.' }
& (Join-Path $PSScriptRoot 'Stop-Demo.ps1') -BridgeOnly
$work = Join-Path $PSScriptRoot 'work'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$release = Join-Path $work 'customer-release'
New-Item -ItemType Directory -Path $release -Force | Out-Null
$container = 'ankhor-export-' + [guid]::NewGuid().ToString('N')
& docker create --name $container $Image | Out-Null
if ($LASTEXITCODE) { throw 'Could not inspect the customer image.' }
try {
    foreach ($name in @('release.ankhor', 'license.json', 'vendor.pub')) {
        & docker cp ($container + ':/release/' + $name) (Join-Path $release $name)
        if ($LASTEXITCODE) { throw "Image is missing $name. Use a manufacturer customer release." }
    }
} finally { & docker rm $container | Out-Null }
& $python -m ankhor_secure.customer_tools --release-directory $release --runtime .demo/runtime
if ($LASTEXITCODE) { throw 'Signed customer release validation failed.' }
$imageState = Get-Content -LiteralPath .demo/runtime/image.json -Raw | ConvertFrom-Json
$project = if ($env:COMPOSE_PROJECT_NAME) { $env:COMPOSE_PROJECT_NAME } else { 'ankhor-' + $imageState.image_uid }
$arguments = @('-m', 'ankhor_secure.desktop_service', 'serve', '--port', $Port, '--directory', '.demo/runtime/hardware', '--release-directory', 'work/customer-release', '--access-token-file', '.demo/runtime/hardware-api-token.txt')
$process = Start-Process -FilePath $python -ArgumentList $arguments -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $work 'hardware-service.out.log') -RedirectStandardError (Join-Path $work 'hardware-service.err.log')
@{processId=$process.Id; port=$Port; image=$Image; project=$project} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $work 'hardware-service.json')
$env:ANKHOR_CUSTOMER_IMAGE = $Image
& docker compose -p $project -f compose.customer.yaml up -d --remove-orphans
if ($LASTEXITCODE) { throw 'Container startup failed. Check Docker Desktop and work/hardware-service.err.log.' }
Write-Host 'Open http://localhost:8080. Enter the setup code from .demo/runtime/enrollment-token.txt and the existing BYO PIN, then register with FIDO2.'
Write-Host 'FIDO2 settings are never changed. After signing in, Change BYO PIN lets the customer choose their own BYO PIN.'
Write-Host 'If reconnect is requested, unplug the key, reconnect it and click Refresh. No automatic PIN retry is made.'
