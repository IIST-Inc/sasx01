# Copyright (c) 2026 IIST Inc. All rights reserved.
$ErrorActionPreference = 'Stop'

$python = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    $python = (Get-Command python -ErrorAction Stop).Source
}

& $python -m mkdocs build --strict -f (Join-Path $PSScriptRoot 'mkdocs.yml')
if ($LASTEXITCODE -ne 0) {
    throw 'MkDocs failed. Check the error above; install docs/mkdocs/requirements.txt in the Python environment you are using.'
}
