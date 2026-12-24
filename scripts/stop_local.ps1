<#
.SYNOPSIS
  Stop the processes started by run_local.ps1 (tracked in logs\pids.txt).
  Ollama is left running.
#>
$Root = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $Root "logs\pids.txt"
if (-not (Test-Path $PidFile)) { Write-Host "Nothing to stop (no logs\pids.txt)."; return }
foreach ($line in Get-Content $PidFile) {
    $procId, $name = $line -split " ", 2
    try {
        Stop-Process -Id ([int]$procId) -Force -ErrorAction Stop
        Write-Host "Stopped $name (pid $procId)"
    } catch {
        Write-Host "$name (pid $procId) was not running"
    }
}
Remove-Item $PidFile
