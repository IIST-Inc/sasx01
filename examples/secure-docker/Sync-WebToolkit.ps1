param([string]$Toolkit = (Join-Path $PSScriptRoot '..\..\..\WEB_toolkit'))
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $Toolkit).Path
& node (Join-Path $source 'scripts\build.mjs') --check
if ($LASTEXITCODE) { throw 'Build the toolkit before syncing.' }
& node (Join-Path $source 'scripts\check.mjs')
if ($LASTEXITCODE) { throw 'Toolkit checks failed.' }
$destination = Join-Path $PSScriptRoot 'src\ankhor_secure\static\vendor\iist-web-toolkit'
$manifest = @()
foreach ($folder in @('css','assets')) {
    $target = Join-Path $destination $folder
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $source $folder) -File) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $target $file.Name) -Force
        $manifest += @{path="$folder/$($file.Name)";sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLower()}
    }
}
Copy-Item -LiteralPath (Join-Path $source 'LICENSE') -Destination (Join-Path $destination 'LICENSE') -Force
$package = Get-Content -LiteralPath (Join-Path $source 'package.json') -Raw | ConvertFrom-Json
@{package=$package.name;version=$package.version;source='@iist/web-toolkit';files=$manifest;license_note='IIST assets retain their included proprietary license; Kufam retains OFL.'} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $destination 'PROVENANCE.json') -Encoding UTF8
Write-Host "Synced toolkit theme $($package.version) with per-file SHA-256 provenance."
