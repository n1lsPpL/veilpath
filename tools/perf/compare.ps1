param([ValidateRange(1,100)][int]$Repeat = 3)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    python tools/perf/compare.py --repeat $Repeat
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    python tools/perf/cold.py
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    python tools/perf/profile.py
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    python tools/perf/soak.py
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    python tools/perf/profile_summary.py
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    python tools/perf/tune.py
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    python tools/perf/regress.py
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    python tools/perf/summary.py
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

