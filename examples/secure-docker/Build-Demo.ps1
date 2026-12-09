[CmdletBinding(PositionalBinding=$false)]
param([Parameter(Position=0)][string]$Port, [int]$Slot = -1, [string]$Output = '.demo/customer', [string]$Image = 'ankhor-delivery:licensed', [int]$Hours = 8760, [string]$Mac, [Parameter(ValueFromRemainingArguments=$true)][string[]]$Remaining)
$ErrorActionPreference = 'Stop'
if ($Port -eq '--port' -and $Remaining.Count -eq 1) { $Port = $Remaining[0] }
elseif ($Remaining.Count -gt 0) { throw 'Provide a serial port, for example .\Build-Demo.ps1 --port COM4' }
if ([string]::IsNullOrWhiteSpace($Port) -or $Port.StartsWith('-')) { throw 'Connect the key and pass --port COM4 using its actual port.' }
Set-Location -LiteralPath $PSScriptRoot
Write-Warning 'DEMO ONLY. DO NOT USE IN PRODUCTION.'
if (Test-Path -LiteralPath $Output) { throw 'Use a new output directory. Existing releases are preserved.' }
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) { throw 'Run .\Setup-Environment.ps1 first.' }
& (Join-Path $PSScriptRoot 'Stop-Demo.ps1') -BridgeOnly
& docker build -t ankhor-runtime:0.1.0 .
if ($LASTEXITCODE) { throw 'Runtime image build failed.' }
& docker build -f Dockerfile.manufacturer -t ankhor-manufacturer:demo .
if ($LASTEXITCODE) { throw 'Manufacturer image build failed.' }
New-Item -ItemType Directory -Path work/compiled -Force | Out-Null
$export = 'ankhor-manufacturer-export-' + [guid]::NewGuid().ToString('N')
& docker create --name $export ankhor-manufacturer:demo | Out-Null
if ($LASTEXITCODE) { throw 'Manufacturer export failed.' }
try {
    & docker cp ($export + ':/manufacturer/libworkload.so') work/compiled/libworkload.so
    if ($LASTEXITCODE) { throw 'Compiled payload export failed.' }
} finally { & docker rm $export | Out-Null }
$buildArgs = @('-m', 'ankhor_secure.manufacturing_cli', 'build', '--port', $Port, '--payload', 'work/compiled/libworkload.so', '--output', $Output, '--hours', $Hours)
if ($Slot -ge 0) { $buildArgs += @('--slot', $Slot) }
if ($Mac) { $buildArgs += @('--mac', $Mac) }
Write-Host 'If the demo or another CDC tool used the key, unplug and reconnect it before entering the BYO PIN below.'
& $python @buildArgs
if ($LASTEXITCODE) { throw 'Hardware binding failed. Do not retry a guessed PIN. Any created slots were preserved.' }
& (Join-Path $PSScriptRoot 'Export-Customer.ps1') -Release $Output -Image $Image
if ($LASTEXITCODE) { throw 'Customer export failed.' }
Write-Host 'Record the image UID above. Configure recovery with Setup-Recovery.ps1 before handing over the key.'
Write-Host 'Unplug and reconnect the key before any new device session.'
