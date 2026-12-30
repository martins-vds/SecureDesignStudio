$ErrorActionPreference = 'Stop'
& node (Join-Path $PSScriptRoot 'static-suite.mjs') @args
exit $LASTEXITCODE
