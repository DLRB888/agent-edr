param(
    [string]$WorkBuddyPath = "E:\Downloads\Workbuddy\WorkBuddy.exe",
    [string]$ProxyPath = "",
    [string]$SandboxRelayPath = "",
    [string]$RealSandboxCliPath = "",
    [string]$RealPowerShellPath = "",
    [string]$JournalPath = "",
    [string]$AcknowledgementDirectory = ""
)

$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot

if ([string]::IsNullOrWhiteSpace($ProxyPath)) {
    $ProxyPath = Join-Path $repositoryRoot "build\Debug\agent-edr-workbuddy-proxy.exe"
}
if ([string]::IsNullOrWhiteSpace($SandboxRelayPath)) {
    $SandboxRelayPath = Join-Path $repositoryRoot "build\Debug\agent-edr-sandbox-relay.exe"
}
if ([string]::IsNullOrWhiteSpace($JournalPath)) {
    $JournalPath = Join-Path $env:LOCALAPPDATA "AgentEDR\execution-bindings.jsonl"
}
if ([string]::IsNullOrWhiteSpace($AcknowledgementDirectory)) {
    $AcknowledgementDirectory = Join-Path $env:LOCALAPPDATA "AgentEDR\binding-acks"
}
if ([string]::IsNullOrWhiteSpace($RealPowerShellPath)) {
    $powerShell = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if ($null -eq $powerShell) {
        $powerShell = Get-Command powershell.exe -ErrorAction Stop
    }
    $RealPowerShellPath = $powerShell.Source
}

$resolvedWorkBuddy = (Resolve-Path -LiteralPath $WorkBuddyPath).Path
$resolvedProxy = (Resolve-Path -LiteralPath $ProxyPath).Path
$resolvedSandboxRelay = (Resolve-Path -LiteralPath $SandboxRelayPath).Path
$resolvedPowerShell = (Resolve-Path -LiteralPath $RealPowerShellPath).Path
if ([string]::IsNullOrWhiteSpace($RealSandboxCliPath)) {
    $workBuddyDirectory = Split-Path -Parent $resolvedWorkBuddy
    $sandboxRoot = Join-Path $workBuddyDirectory "resources\app.asar.unpacked\cli\vendor\sandbox"
    $sandboxCandidates = Get-ChildItem -LiteralPath $sandboxRoot -Directory -ErrorAction Stop |
        Where-Object { $null -ne ($_.Name -as [version]) } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName "sandbox-cli.exe" } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
    $RealSandboxCliPath = $sandboxCandidates | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($RealSandboxCliPath)) {
        throw "No versioned sandbox-cli.exe was found under $sandboxRoot."
    }
}
$resolvedSandboxCli = (Resolve-Path -LiteralPath $RealSandboxCliPath).Path
if ($resolvedProxy -eq $resolvedPowerShell) {
    throw "The real PowerShell path cannot point back to the Agent EDR proxy."
}
if ($resolvedSandboxRelay -eq $resolvedSandboxCli) {
    throw "The real sandbox CLI path cannot point back to the Agent EDR relay."
}

$runningWorkBuddy = Get-Process -Name "WorkBuddy" -ErrorAction SilentlyContinue
if ($null -ne $runningWorkBuddy) {
    throw "WorkBuddy is already running. Close it normally, then run this launcher again so it inherits the proxy configuration."
}
$runningSensor = Get-Process -Name "agent-edr-sensor" -ErrorAction SilentlyContinue
if ($null -eq $runningSensor) {
    throw "The Agent EDR sensor is not running. Start scripts/run-workbuddy-sensor.ps1 in an Administrator PowerShell first."
}

$bootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
$env:CODEBUDDY_POWERSHELL_PATH = $resolvedProxy
$env:AGENT_EDR_REAL_EXECUTABLE = $resolvedPowerShell
$env:SANDBOX_CLI_PATH = $resolvedSandboxRelay
$env:AGENT_EDR_REAL_SANDBOX_CLI_PATH = $resolvedSandboxCli
$env:AGENT_EDR_BINDING_JOURNAL = $JournalPath
$env:AGENT_EDR_BINDING_ACK_DIRECTORY = $AcknowledgementDirectory
$env:AGENT_EDR_DEVICE_UID = "host-$env:COMPUTERNAME"
$env:AGENT_EDR_BOOT_UID = "boot-$($bootTime.Ticks)"

$process = Start-Process -FilePath $resolvedWorkBuddy -PassThru
Write-Output "WorkBuddy started with Agent EDR PowerShell proxy."
Write-Output "pid=$($process.Id)"
Write-Output "proxy=$resolvedProxy"
Write-Output "real_powershell=$resolvedPowerShell"
Write-Output "sandbox_relay=$resolvedSandboxRelay"
Write-Output "real_sandbox_cli=$resolvedSandboxCli"
Write-Output "binding_journal=$JournalPath"
Write-Output "binding_acknowledgements=$AcknowledgementDirectory"
Write-Output "PowerShell routes use the suspended-process proxy; generic Sandbox routes use the transparent RunExecutable IPC relay."
