# Weekly automatic report (Windows)

Goal: every Monday morning the PC fetches the last 7 days of Security Onion logs, the local LLM
analyses them and the result appears in the web panel - without typing any password.

```
Task Scheduler (Mon 09:00) ─► weekly_report.ps1
                                ├─ fetch_so_logs.ps1 -Helper  ──ssh key──►  sudo -n homesiem-pack-eve
                                │                                            (only this command, no password)
                                └─ docker compose run assistant analyze ─► reports\ + web panel
```

The Security Onion VM must be **running all week** (that is when it collects traffic) and be
powered on when the task runs. Shut it down only with *Send shutdown signal*, never *Save state*.

## 1. SSH key login (once, PowerShell on the PC)

```powershell
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\id_ed25519      # press Enter for an empty passphrase
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh alpkcgl_@192.168.1.250 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
ssh alpkcgl_@192.168.1.250 "echo key login works"            # must NOT ask for a password now
```

An empty passphrase is what allows an unattended task; the private key stays in your Windows
profile. Hardening option: create a second key used only by the task and prefix its line in
`~/.ssh/authorized_keys` with `restrict,command="sudo -n /usr/local/sbin/homesiem-pack-eve 10080" `
so that key can do nothing else.

## 2. Passwordless helper on the sensor (once)

Reading `/nsm/suricata` needs root. Instead of giving the account general passwordless sudo,
a single root-owned helper is allowed:

```powershell
scp scripts\securityonion\install_pack_helper.sh alpkcgl_@192.168.1.250:~
ssh -t alpkcgl_@192.168.1.250 "bash ~/install_pack_helper.sh alpkcgl_"
ssh alpkcgl_@192.168.1.250 "sudo -n /usr/local/sbin/homesiem-pack-eve 60 | tar tzf -"   # lists eve files
```

sudo applies the **last** matching rule, and on Security Onion the account's general
`(ALL) ALL` rule (password required) comes after the helper rule, so `NOPASSWD` alone is ignored
(`sudo -l` shows the order). The installer therefore also adds a command-specific
`Defaults!/usr/local/sbin/homesiem-pack-eve !authenticate`, which does not depend on rule order and
only affects this one command. The installer
clears the sudo password cache (`sudo -k`) before testing, so a cached password cannot hide a
broken rule. The helper validates its argument, writes the archive to **stdout** (nothing written as root to a
fixed path, so no `/tmp` symlink tricks), and the sudoers file is checked with `visudo -c` before
it is installed.

## 3. Test the whole run by hand

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\weekly_report.ps1 -SoUser alpkcgl_
```

No password prompt should appear. The log of every run is saved as `reports\weekly-*.log`.

## 4. Schedule it

```powershell
$script = "$HOME\Documents\HomeLabSiemAi\scripts\weekly_report.ps1"
$action  = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -SoUser alpkcgl_"
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 9am
# StartWhenAvailable: if the PC was off at 9:00, run as soon as it is on again
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName "HomeLabSiemAi weekly report" -Action $action -Trigger $trigger `
  -Settings $settings -Description "Fetch 7 days of Security Onion logs and run the local AI analysis"
```

The task runs while you are logged in. At that time **Docker Desktop and the Security Onion VM
must be running**; otherwise the task stops with a clear error and keeps the previous logs. Run it once on demand with
`Start-ScheduledTask "HomeLabSiemAi weekly report"`; remove it with
`Unregister-ScheduledTask "HomeLabSiemAi weekly report"`.

> Suricata eve files are rotated by Security Onion. If older files were already removed, the
> report covers the days still on disk. For long history use the Elasticsearch source mode.
