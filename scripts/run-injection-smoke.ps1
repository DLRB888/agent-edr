$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
$isAdministrator = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdministrator) {
    throw "The controlled injection ETW smoke test requires an Administrator PowerShell."
}

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$smoke = Join-Path $repositoryRoot "build\Debug\agent-edr-injection-smoke.exe"
$simulator = Join-Path $repositoryRoot "build\Debug\agent-edr-injection-simulator.exe"
$target = Join-Path $repositoryRoot "build\Debug\agent-edr-injection-target.exe"
$proxy = Join-Path $repositoryRoot "build\Debug\agent-edr-workbuddy-proxy.exe"
$marker = Join-Path $repositoryRoot "build\injection-smoke.marker"

foreach ($artifact in @($smoke, $simulator, $target, $proxy)) {
    if (-not (Test-Path -LiteralPath $artifact)) {
        throw "Build artifact is missing: $artifact. Run scripts/build.ps1 first."
    }
}

& $smoke $simulator $target $marker $proxy
if ($LASTEXITCODE -ne 0) {
    throw "Controlled injection ETW smoke test failed with exit code $LASTEXITCODE."
}

Write-Output "Controlled injection ETW smoke test passed."
