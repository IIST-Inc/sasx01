# Copyright (c) 2026 IIST Inc. All rights reserved.
param([string]$Address = '127.0.0.1:8000')
$ErrorActionPreference = 'Stop'

$python = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    $python = (Get-Command python -ErrorAction Stop).Source
}

& $python -m mkdocs serve -f (Join-Path $PSScriptRoot 'mkdocs.yml') -a $Address
if ($LASTEXITCODE -ne 0) {
    throw 'MkDocs failed. Check the error above; install docs/mkdocs/requirements.txt in the Python environment you are using.'
}
