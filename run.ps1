$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    python -X utf8 main.py @args
    if ($LASTEXITCODE -ne 0) { throw 'Analysis reported an error. See output/analysis.json.' }
} finally { Pop-Location }
