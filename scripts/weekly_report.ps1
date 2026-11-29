<#
.SYNOPSIS
  Unattended weekly report: fetch the last 7 days of Security Onion logs and run the AI analysis.
  The new report shows up in the web panel (http://localhost:8080) and in .\reports\.

.EXAMPLE
  .\scripts\weekly_report.ps1 -SoUser alpkcgl_

.NOTES
  Prerequisites (one time, see docs/automation.md):
    1. SSH key login to the sensor (ssh-keygen + authorized_keys)
    2. scripts/securityonion/install_pack_helper.sh run on the sensor
    3. Docker Desktop installed; config\config.yaml points at ../so-logs/suricata/eve*.json
#>
param(
    [string]$SoHost = "192.168.1.250",
    [Parameter(Mandatory = $true)][string]$SoUser,
    [int]$Hours = 168
)
$ErrorActionPreference = "Stop"

function Test-Docker {
    # PowerShell 5.1 turns a native command's redirected stderr into errors under "Stop"
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    docker info *> $null
    $ok = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $old
    return $ok
}

$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo
New-Item -ItemType Directory -Force -Path "reports" | Out-Null
$log = Join-Path $repo ("reports\weekly-" + (Get-Date -Format "yyyy-MM-dd_HHmm") + ".log")
Start-Transcript -Path $log | Out-Null
try {
    # 1) Docker Desktop must be running (start it and wait up to 3 minutes)
    if (-not (Test-Docker)) {
        Write-Host "==> Starting Docker Desktop"
        Start-Process "$Env:ProgramFiles\Docker\Docker\Docker Desktop.exe"
        $deadline = (Get-Date).AddMinutes(3)
        do { Start-Sleep 10 } until ((Test-Docker) -or (Get-Date) -gt $deadline)
        if (-not (Test-Docker)) { throw "Docker Desktop did not start" }
    }

    # 2) Logs of the last week (unattended helper mode)
    & "$PSScriptRoot\fetch_so_logs.ps1" -SoHost $SoHost -SoUser $SoUser -Hours $Hours -Helper -Clean

    # 3) AI analysis with the local LLM, same image as the web panel
    docker compose up -d ollama
    docker compose run --rm assistant -c /work/config/config.yaml analyze
    if ($LASTEXITCODE -ne 0) { throw "Analysis failed - exit $LASTEXITCODE" }
    Write-Host "==> Weekly report ready - open http://localhost:8080 or the newest file in .\reports\"
}
finally {
    Stop-Transcript | Out-Null
}
