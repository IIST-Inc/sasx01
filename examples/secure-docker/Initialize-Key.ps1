[CmdletBinding(PositionalBinding=$false)]
param([Parameter(Mandatory=$true,Position=0)][string]$Port, [Parameter(ValueFromRemainingArguments=$true)][string[]]$Remaining)
$ErrorActionPreference = 'Stop'
if ($Port -eq '--port' -and $Remaining.Count -eq 1) { $Port = $Remaining[0] }
elseif ($Remaining.Count -gt 0) { throw 'Provide a serial port with --port COM221 or -Port COM221.' }
if ([string]::IsNullOrWhiteSpace($Port) -or $Port.StartsWith('-')) { throw 'Connect the key and provide its serial port with --port COM221 or -Port COM221.' }
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) { throw 'Run .\Setup-Environment.ps1 first.' }
& $python -m ankhor_secure.manufacturing_cli init-byo --port $Port
if ($LASTEXITCODE) { Write-Warning 'Initialization stopped. Follow the instructions above before continuing.'; exit 1 }
