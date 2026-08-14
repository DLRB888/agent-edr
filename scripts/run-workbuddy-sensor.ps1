param(
    [string]$SensorPath = "",
    [string]$JournalPath = "",
    [string]$AcknowledgementDirectory = ""
)

$ErrorActionPreference = "Stop"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "The WorkBuddy Agent EDR sensor requires an Administrator PowerShell."
}

$repositoryRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($SensorPath)) {
    $SensorPath = Join-Path $repositoryRoot "build\Debug\agent-edr-sensor.exe"
}
if ([string]::IsNullOrWhiteSpace($JournalPath)) {
    $JournalPath = Join-Path $env:LOCALAPPDATA "AgentEDR\execution-bindings.jsonl"
}
if ([string]::IsNullOrWhiteSpace($AcknowledgementDirectory)) {
    $AcknowledgementDirectory = Join-Path $env:LOCALAPPDATA "AgentEDR\binding-acks"
}

$resolvedSensor = (Resolve-Path -LiteralPath $SensorPath).Path
$bootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
$env:AGENT_EDR_DEVICE_UID = "host-$env:COMPUTERNAME"
$env:AGENT_EDR_BOOT_UID = "boot-$($bootTime.Ticks)"
$env:AGENT_EDR_BINDING_ACK_DIRECTORY = $AcknowledgementDirectory

Write-Output "Starting the Agent EDR sensor. Keep this window open and press Ctrl+C to stop."
Write-Output "binding_journal=$JournalPath"
Write-Output "binding_acknowledgements=$AcknowledgementDirectory"
& $resolvedSensor $JournalPath
if ($LASTEXITCODE -ne 0) {
    throw "Agent EDR sensor failed with exit code $LASTEXITCODE."
}
