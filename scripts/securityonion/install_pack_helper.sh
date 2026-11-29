#!/usr/bin/env bash
# Run ONCE on the Security Onion VM (as your Linux user, it uses sudo):
#   bash install_pack_helper.sh <linux-user>
#
# Installs a tiny root-owned helper that packs recent Suricata eve.json files, and a
# sudoers rule that lets ONLY that helper run without a password. This is what makes
# unattended weekly reports possible (scripts/weekly_report.ps1) without giving the
# account general passwordless sudo - least privilege.
set -euo pipefail
USER_NAME="${1:?usage: install_pack_helper.sh <linux-user>}"
HELPER=/usr/local/sbin/homesiem-pack-eve
SUDOERS=/etc/sudoers.d/homesiem

sudo tee "$HELPER" >/dev/null <<'HELPER_EOF'
#!/usr/bin/env bash
# homesiem-pack-eve <minutes>
# Writes a tar.gz of the Suricata eve*.json files newer than <minutes> to STDOUT.
# Nothing is written to a fixed path as root (no /tmp symlink tricks); the caller
# decides where the archive goes, e.g.:  ssh so "sudo -n homesiem-pack-eve 1440" > eve.tgz
set -euo pipefail
MIN="${1:-1440}"
[[ "$MIN" =~ ^[0-9]+$ ]] || { echo "minutes must be a number" >&2; exit 2; }
(( MIN <= 20160 )) || MIN=20160          # max 14 days
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
find /nsm/suricata -maxdepth 1 -name 'eve*.json*' -mmin "-$MIN" -print0 |
  while IFS= read -r -d '' f; do cp "$f" "$WORK/$(basename "$f" | tr ':' '-')"; done
tar czf - -C "$WORK" .
HELPER_EOF
sudo chown root:root "$HELPER"
sudo chmod 755 "$HELPER"

echo "$USER_NAME ALL=(root) NOPASSWD: $HELPER" | sudo tee "$SUDOERS.tmp" >/dev/null
sudo chmod 440 "$SUDOERS.tmp"
sudo visudo -cf "$SUDOERS.tmp"          # refuse to install a broken sudoers file
sudo mv "$SUDOERS.tmp" "$SUDOERS"
echo "OK - test with: sudo -n $HELPER 60 | tar tzf -"
