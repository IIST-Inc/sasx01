[CmdletBinding(PositionalBinding=$false)]
param([Parameter(Mandatory=$true,Position=0)][string]$Port, [Parameter(Mandatory=$true)][string]$Uid, [Parameter(Mandatory=$true)][string]$Output, [string]$PrivateKey, [string]$Mac, [string]$Image = 'ankhor-delivery:licensed', [Parameter(ValueFromRemainingArguments=$true)][string[]]$Remaining)
$ErrorActionPreference = 'Stop'
if ($Port -eq '--port' -and $Remaining.Count -eq 1) { $Port = $Remaining[0] }
elseif ($Remaining.Count -gt 0) { throw 'Provide a serial port with --port COM221 or -Port COM221.' }
if ([string]::IsNullOrWhiteSpace($Port) -or $Port.StartsWith('-')) { throw 'Connect the key and provide its serial port with --port COM221 or -Port COM221.' }
Set-Location -LiteralPath $PSScriptRoot
if ($Uid -notmatch '^[0-9a-f]{32}$') { throw 'Use the original image UID.' }
if (!$PrivateKey) { $PrivateKey = ".demo/manufacturer/$Uid/recovery.key" }
if (!(Test-Path -LiteralPath $PrivateKey -PathType Leaf)) { throw "Recovery key not found: $PrivateKey. Use the real UID or supply -PrivateKey with its actual path. No recovery code or PIN was requested." }
if (!(Test-Path -LiteralPath ".demo/manufacturer/$Uid/recovery.json" -PathType Leaf)) { throw 'The manufacturer recovery archive is missing. Restore the private record for this UID first.' }
if (Test-Path -LiteralPath $Output) { throw 'Use a new output directory. Existing releases are preserved.' }
& (Join-Path $PSScriptRoot 'Stop-Demo.ps1') -BridgeOnly
$recoverArgs = @('-m','ankhor_secure.manufacturing_cli','recover','--port',$Port,'--record',".demo/manufacturer/$Uid",'--private-key',$PrivateKey,'--output',$Output)
if ($Mac) { $recoverArgs += @('--mac',$Mac) }
Write-Host 'Unplug and reconnect the target key before entering its BYO PIN. Obtain the current recovery code when the manufacturer is ready.'
& .\.venv\Scripts\python.exe @recoverArgs
if ($LASTEXITCODE) { throw 'Recovery authorization failed. No replacement image was exported.' }
& (Join-Path $PSScriptRoot 'Export-Customer.ps1') -Release $Output -Image $Image
