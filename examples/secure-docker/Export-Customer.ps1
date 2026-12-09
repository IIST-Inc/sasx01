param([Parameter(Mandatory=$true)][string]$Release, [string]$Image = 'ankhor-delivery:licensed')
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) { throw 'Run .\Setup-Environment.ps1 first.' }
& $python -m ankhor_secure.export_customer --release $Release --image $Image
if ($LASTEXITCODE) { throw 'Customer export failed. Resume with Export-Customer.ps1 after correcting the error. Do not repeat hardware provisioning.' }
