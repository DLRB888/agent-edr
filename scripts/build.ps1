$ErrorActionPreference = "Stop"

function Find-CMakeTool {
    param([Parameter(Mandatory = $true)][string]$Name)

    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere) {
        $visualStudio = & $vswhere -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath
        if ($visualStudio) {
            $candidate = Join-Path $visualStudio "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\$Name.exe"
            if (Test-Path -LiteralPath $candidate) {
                return $candidate
            }
        }
    }

    throw "$Name was not found. Install CMake or the Visual Studio C++ CMake tools."
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList
    )

    & $FilePath @ArgumentList
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath failed with exit code $LASTEXITCODE."
    }
}

$cmake = Find-CMakeTool "cmake"
$ctest = Find-CMakeTool "ctest"

Invoke-Checked $cmake @("-S", ".", "-B", "build", "-A", "x64")
Invoke-Checked $cmake @("--build", "build", "--config", "Debug", "--parallel")
Invoke-Checked $ctest @("--test-dir", "build", "-C", "Debug", "--output-on-failure")
