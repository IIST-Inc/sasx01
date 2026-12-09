$ErrorActionPreference = 'Stop'
# Execute only the actual parameter parsing prefix, before any Docker or USB access.
foreach ($name in @('Build-Demo.ps1', 'Start-Demo.ps1', 'Initialize-Key.ps1', 'Setup-Recovery.ps1', 'Recover-Demo.ps1', 'Reset-Demo.ps1')) {
    $source = Get-Content (Join-Path $PSScriptRoot "..\$name") -Raw
    $prefix = $source.Substring(0, $source.IndexOf('Set-Location -LiteralPath'))
    $probe = [scriptblock]::Create($prefix + "`n[pscustomobject]@{Port=`$Port;Slot=`$Slot;Image=`$Image;Uid=`$Uid;Output=`$Output;PrivateKey=`$PrivateKey;EraseByo=`$EraseByo}")
    $named = @{}
    if ($name -in @('Setup-Recovery.ps1', 'Recover-Demo.ps1')) { $named.Uid = '11111111111111111111111111111111' }
    if ($name -eq 'Recover-Demo.ps1') { $named.Output = 'new-output'; $named.PrivateKey = 'private-key-path' }
    if ($name -eq 'Reset-Demo.ps1') { $named.EraseByo = $true }
    foreach ($result in @((& $probe --port COM221 @named), (& $probe -Port COM221 @named))) {
        if ($result.Port -ne 'COM221') { throw "$name misparsed COM221" }
        foreach ($key in $named.Keys) { if ($result.$key -ne $named[$key]) { throw "$name misparsed $key" } }
    }
    if ((& $probe --port /dev/ttyUSB0 @named).Port -ne '/dev/ttyUSB0') { throw "$name misparsed Linux port" }
    if ($name -eq 'Recover-Demo.ps1') {
        $defaults = & $probe --port COM221 -Uid $named.Uid -Output 'new-output'
        if ($defaults.Port -ne 'COM221' -or $defaults.PrivateKey) { throw 'Recovery should allow omitting the private key path' }
    }
    if ($name -eq 'Build-Demo.ps1') {
        $result = & $probe --port COM221 -Slot 2
        if ($result.Port -ne 'COM221' -or $result.Slot -ne 2) { throw 'Slot consumed the port argument' }
    } elseif ($name -eq 'Start-Demo.ps1') {
        $result = & $probe --port COM221 -Image custom:image
        if ($result.Port -ne 'COM221' -or $result.Image -ne 'custom:image') { throw 'Image consumed the port argument' }
    }
    foreach ($bad in @(@('--port'), @('--port', 'COM221', 'extra'))) {
        $rejected = $false
        try { & $probe @bad @named | Out-Null } catch { $rejected = $true }
        if (!$rejected) { throw "$name accepted invalid arguments" }
    }
}
Write-Host 'PASS: both port forms work across all six launchers and preserve named options. No hardware or Docker operations were executed.'
