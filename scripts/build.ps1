#requires -Version 5.1
<#
.SYNOPSIS
  Restores, builds, tests and publishes CheatChecker.exe (win-x64, self-contained, single file).
#>
param(
    [string]$Configuration = "Release",
    [string]$Output = "artifacts/publish",
    [switch]$SkipTests
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

Write-Host "== 1. SDK"
$sdks = dotnet --list-sdks
if (-not ($sdks -match '^10\.')) { throw ".NET 10 SDK not found. Install it from https://dotnet.microsoft.com/download" }

Write-Host "== 2. Restore"
dotnet restore CheatChecker.slnx
if ($LASTEXITCODE) { throw "restore failed" }

Write-Host "== 3. Build"
dotnet build CheatChecker.slnx -c $Configuration --no-restore
if ($LASTEXITCODE) { throw "build failed" }

if (-not $SkipTests) {
    Write-Host "== 4. Tests"
    dotnet test CheatChecker.slnx -c $Configuration --no-build --logger "trx" --results-directory artifacts/test-results
    if ($LASTEXITCODE) { throw "tests failed" }
}

Write-Host "== 5. Publish"
dotnet publish src/CheatChecker.App/CheatChecker.App.csproj -c $Configuration -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false -o $Output
if ($LASTEXITCODE) { throw "publish failed" }

Write-Host "== 6. Verify"
$exe = Join-Path $Output "CheatChecker.exe"
if (-not (Test-Path $exe)) { throw "CheatChecker.exe not produced" }
$forbidden = Get-ChildItem $Output -Recurse | Where-Object { $_.Name -match '\.(pem|pfx|p12|key)$' -or $_.Name -match 'test' }
if ($forbidden) { throw "Release contains forbidden files: $($forbidden.Name -join ', ')" }

Write-Host "== 7. SHA-256"
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  CheatChecker.exe" | Set-Content (Join-Path $Output "checksums.txt") -Encoding ascii

Write-Host "== 8. Release files"
Get-ChildItem $Output | ForEach-Object { "{0,12:N0}  {1}" -f $_.Length, $_.Name }
Write-Host "SHA-256: $hash"
