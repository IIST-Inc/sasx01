[CmdletBinding(PositionalBinding=$false)]
param([Parameter(Mandatory=$true,Position=0)][string]$Port, [Parameter(Mandatory=$true)][string]$Uid, [Parameter(ValueFromRemainingArguments=$true)][string[]]$Remaining)
$ErrorActionPreference = 'Stop'
if ($Port -eq '--port' -and $Remaining.Count -eq 1) { $Port = $Remaining[0] }
elseif ($Remaining.Count -gt 0) { throw 'Provide a serial port with --port COM221 or -Port COM221.' }
if ([string]::IsNullOrWhiteSpace($Port) -or $Port.StartsWith('-')) { throw 'Connect the key and provide its serial port with --port COM221 or -Port COM221.' }
Set-Location -LiteralPath $PSScriptRoot
if ($Uid -notmatch '^[0-9a-f]{32}$') { throw 'Use the image UID printed by Build-Demo.ps1.' }
& .\.venv\Scripts\python.exe -m ankhor_secure.manufacturing_cli setup-recovery --port $Port --record ".demo/manufacturer/$Uid"
if ($LASTEXITCODE) { throw 'Recovery setup did not finish. Existing OTP and FIDO2 data were not reset.' }
