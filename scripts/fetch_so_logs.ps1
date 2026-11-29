<#
.SYNOPSIS
  Copies recent Suricata eve.json logs from the Security Onion VM to .\so-logs\suricata\
  so the AI assistant / web panel can analyse them ("files" source mode).

.EXAMPLE
  .\scripts\fetch_so_logs.ps1 -SoUser alpkcgl_                 # interactive, last 24 h
  .\scripts\fetch_so_logs.ps1 -SoUser alpkcgl_ -Hours 168 -Helper -Clean
                                                               # unattended (SSH key + helper)

.NOTES
  * Uses the OpenSSH client and tar that ship with Windows 10/11.
  * Interactive mode asks for the Linux password a few times (ssh, sudo, scp).
  * -Helper uses /usr/local/sbin/homesiem-pack-eve on the sensor
    (install once with scripts/securityonion/install_pack_helper.sh) plus an SSH key:
    no password prompts, suitable for a scheduled task.
  * Security Onion 3 EVAL uses Suricata as metadata engine: eve.json holds alerts, flows, DNS and DHCP.
  * eve file names contain ':' (eve-2026-11-28-12:16.json), which Windows does not allow,
    so they are renamed on the sensor before copying.
#>
param(
    [string]$SoHost = "192.168.1.250",
    [Parameter(Mandatory = $true)][string]$SoUser,
    [int]$Hours = 24,
    [switch]$Helper,   # unattended: SSH key + passwordless helper on the sensor
    [switch]$Clean     # delete previously fetched eve files first (one report = one period)
)
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $repo "so-logs\suricata"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

# Reachability check first: if the VM is off/paused we must not wipe the previous logs,
# and the error should say "VM unreachable" instead of blaming SSH keys or sudoers.
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $ok = $tcp.ConnectAsync($SoHost, 22).Wait(5000) -and $tcp.Connected
} catch { $ok = $false } finally { $tcp.Close() }
if (-not $ok) {
    throw "Security Onion ($SoHost) is not reachable on port 22. Is the VM running (not paused/saved) and its network adapter connected?"
}

if ($Clean) { Get-ChildItem $dest -Filter "eve*" | Remove-Item -Force }
$minutes = $Hours * 60
$archive = Join-Path $dest "homesiem-eve.tgz"

if ($Helper) {
    Write-Host "==> Streaming eve.json files of the last $Hours h from $SoHost (helper mode)"
    # cmd /c keeps the binary stream intact (PowerShell 5.1 redirection would re-encode it)
    cmd /c "ssh -o BatchMode=yes $SoUser@$SoHost ""sudo -n /usr/local/sbin/homesiem-pack-eve $minutes"" > ""$archive"""
    if ($LASTEXITCODE -eq 255) { throw "SSH failed (exit 255): connection or SSH key problem. Test with: ssh -o BatchMode=yes $SoUser@$SoHost true" }
    if ($LASTEXITCODE -ne 0) { throw "Helper failed on the sensor (exit $LASTEXITCODE): sudoers rule missing? Test with: ssh $SoUser@$SoHost 'sudo -k; sudo -n /usr/local/sbin/homesiem-pack-eve 60 | tar tzf -'" }
}
else {
    $remote = @"
set -e
rm -rf /tmp/homesiem && mkdir -p /tmp/homesiem
sudo find /nsm/suricata -maxdepth 1 -name 'eve*.json*' -mmin -$minutes | while read -r f; do
  sudo cp "`$f" "/tmp/homesiem/`$(basename "`$f" | tr ':' '-')"
done
sudo chown -R `$(id -un) /tmp/homesiem
tar czf /tmp/homesiem-eve.tgz -C /tmp/homesiem .
rm -rf /tmp/homesiem
ls -lh /tmp/homesiem-eve.tgz
"@ -replace "`r", ""
    Write-Host "==> Packing eve.json files of the last $Hours h on $SoHost (sudo password may be asked)"
    ssh -t "$SoUser@$SoHost" $remote
    Write-Host "==> Copying archive"
    scp "${SoUser}@${SoHost}:/tmp/homesiem-eve.tgz" "$archive"
    ssh "$SoUser@$SoHost" "rm -f /tmp/homesiem-eve.tgz"
}

Write-Host "==> Extracting into $dest"
tar -xzf $archive -C $dest
Remove-Item $archive
Get-ChildItem $dest -Filter "eve*" | Format-Table Name, @{n = "MB"; e = { [math]::Round($_.Length / 1MB, 1) } }
Write-Host "Done. config/config.yaml -> source.files.suricata_eve: ../so-logs/suricata/eve*.json"
