[CmdletBinding(PositionalBinding=$false)]
param([Parameter(Position=0)][string]$Port, [switch]$EraseByo, [Parameter(ValueFromRemainingArguments=$true)][string[]]$Remaining)
$ErrorActionPreference = 'Stop'
if ($Port -eq '--port' -and $Remaining.Count -eq 1) { $Port = $Remaining[0] }
elseif ($Remaining.Count -gt 0) { throw 'Provide a serial port with --port COM221 or -Port COM221.' }
if (($Port -and $Port.StartsWith('-')) -or ($EraseByo -and [string]::IsNullOrWhiteSpace($Port))) { throw 'For BYO erase, provide the actual serial port with --port COM221 or -Port COM221.' }
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) { throw 'Run .\Setup-Environment.ps1 first.' }
if ($EraseByo -and [string]::IsNullOrWhiteSpace($Port)) { throw 'For BYO erase, pass -Port COM221 using the actual key port.' }
$resetArgs = @('-m', 'ankhor_secure.reset_demo', '--directory', $PSScriptRoot)
if ($EraseByo) { $resetArgs += @('--erase-byo', '--port', $Port) }
& $python @resetArgs
if ($LASTEXITCODE) { Write-Warning 'Reset did not finish. Read the instructions above. No automatic PIN retry was made.'; exit 1 }
