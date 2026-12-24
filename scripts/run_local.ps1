<#
.SYNOPSIS
  Start the local stack without Docker: Jaeger, Doctor API (8001),
  Patient API (8002), Security and Governance Agent / Agent B (8003),
  Identity API (8004) and the Streamlit UI (8501). Ollama must be installed and running (the
  Windows app starts it at sign-in).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\run_local.ps1
  powershell -ExecutionPolicy Bypass -File scripts\run_local.ps1 -Seed     # reset demo data first
  powershell -ExecutionPolicy Bypass -File scripts\stop_local.ps1
#>
param(
    [switch]$Seed,
    [string]$JaegerExe = $(if ($env:JAEGER_EXE) { $env:JAEGER_EXE } else { "C:\dev\jaeger\jaeger-2.23.0-windows-amd64\jaeger.exe" })
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"
$Logs = Join-Path $Root "logs"
New-Item -ItemType Directory -Force $Logs | Out-Null
$PidFile = Join-Path $Logs "pids.txt"

if (-not (Test-Path $Py)) { throw "Virtual environment missing. Run: py -3.12 -m venv .venv; .venv\Scripts\pip install -r requirements.txt" }
if (-not (Test-Path (Join-Path $Root ".env"))) { Copy-Item (Join-Path $Root ".env.example") (Join-Path $Root ".env"); Write-Host "Created .env from .env.example" }

function Test-Port([int]$Port) {
    [bool](Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
}

function Start-Svc([string]$Name, [int]$Port, [string]$Exe, [string[]]$ArgList) {
    if (Test-Port $Port) { Write-Host "  $Name already listening on :$Port"; return }
    $out = Join-Path $Logs "$Name.log"; $err = Join-Path $Logs "$Name.err.log"
    $params = @{ FilePath = $Exe; WorkingDirectory = $Root; WindowStyle = "Hidden"; PassThru = $true
                 RedirectStandardOutput = $out; RedirectStandardError = $err }
    if ($ArgList -and $ArgList.Count -gt 0) { $params.ArgumentList = $ArgList }
    $p = Start-Process @params
    Add-Content $PidFile "$($p.Id) $Name"
    Write-Host "  $Name starting (pid $($p.Id)) -> logs\$Name.log"
}

Push-Location $Root
try {
    if ($Seed -or -not (Test-Path (Join-Path $Root "data\healthcare.db"))) {
        Write-Host "Seeding database..."
        & $Py -m database.seed_data
    }

    Write-Host "Starting services:"
    if (Test-Path $JaegerExe) {
        Start-Svc "jaeger" 16686 $JaegerExe @()
    } else {
        Write-Warning "Jaeger not found at $JaegerExe; traces will not be collected (set JAEGER_EXE)."
    }
    Start-Svc "doctor-api" 8001 $Py @("-m", "uvicorn", "services.doctor_api.main:app", "--host", "127.0.0.1", "--port", "8001")
    Start-Svc "patient-api" 8002 $Py @("-m", "uvicorn", "services.patient_api.main:app", "--host", "127.0.0.1", "--port", "8002")
    Start-Svc "identity-api" 8004 $Py @("-m", "uvicorn", "services.identity_api.main:app", "--host", "127.0.0.1", "--port", "8004")
    Start-Svc "security-agent" 8003 $Py @("-m", "uvicorn", "agents.governance.main:app", "--host", "127.0.0.1", "--port", "8003")
    Start-Svc "streamlit" 8501 $Py @("-m", "streamlit", "run", "frontend/app.py", "--server.port", "8501",
        "--server.headless", "true", "--browser.gatherUsageStats", "false")

    Write-Host "Waiting for health checks..."
    foreach ($svc in @(@("Doctor API", "http://127.0.0.1:8001/health"), @("Patient API", "http://127.0.0.1:8002/health"),
                       @("Agent B", "http://127.0.0.1:8003/health"), @("Identity API", "http://127.0.0.1:8004/health"),
                       @("Streamlit", "http://127.0.0.1:8501/_stcore/health"), @("Jaeger UI", "http://127.0.0.1:16686/"),
                       @("Ollama", "http://127.0.0.1:11434/api/version"))) {
        $ok = $false
        for ($i = 0; $i -lt 60 -and -not $ok; $i++) {
            try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 $svc[1] | Out-Null; $ok = $true } catch { Start-Sleep 1 }
        }
        Write-Host ("  {0,-12} {1}" -f $svc[0], $(if ($ok) { "up" } else { "NOT RESPONDING ($($svc[1]))" }))
    }
    Write-Host ""
    Write-Host "Demo UI:   http://localhost:8501"
    Write-Host "Reset:     .venv\Scripts\python -m automation.scenario_runner --reset   (sandbox back to baseline)"
    Write-Host "Scenarios: .venv\Scripts\python -m automation.scenario_runner   (no UI needed)"
    Write-Host "Jaeger:    http://localhost:16686"
    Write-Host "API docs:  http://localhost:8001/docs  8002/docs  8003/docs (Agent B, security and governance)  8004/docs (Identity)"
    Write-Host "Stop with: powershell -ExecutionPolicy Bypass -File scripts\stop_local.ps1"
} finally {
    Pop-Location
}
