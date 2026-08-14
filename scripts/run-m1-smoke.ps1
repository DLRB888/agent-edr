$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
$isAdministrator = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdministrator) {
    throw "M1 Process ETW smoke test requires an Administrator PowerShell."
}

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$agent = Join-Path $repositoryRoot "build\Debug\agent-edr-agent.exe"
$helper = Join-Path $repositoryRoot "build\Debug\agent-edr-marker-helper.exe"
$buildDirectory = [System.IO.Path]::GetFullPath((Join-Path $repositoryRoot "build"))
$marker = [System.IO.Path]::GetFullPath((Join-Path $buildDirectory "m1-agent-smoke.marker"))

if (-not (Test-Path -LiteralPath $agent) -or -not (Test-Path -LiteralPath $helper)) {
    throw "Build artifacts are missing. Run scripts/build.ps1 first."
}
if (-not $marker.StartsWith($buildDirectory + [System.IO.Path]::DirectorySeparatorChar,
        [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Smoke marker path escaped the build directory."
}
if (Test-Path -LiteralPath $marker) {
    Remove-Item -LiteralPath $marker -Force
}

& $agent $helper $marker
if ($LASTEXITCODE -ne 0) {
    throw "M1 smoke test failed with exit code $LASTEXITCODE."
}
if (-not (Test-Path -LiteralPath $marker)) {
    throw "Child process marker was not created."
}

Write-Output "M1 Process ETW smoke test passed."
