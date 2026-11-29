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
# sorts last among /etc/sudoers.d files (sudo uses the last matching rule)
SUDOERS=/etc/sudoers.d/zz-homesiem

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

# 1) the rule allowing the user to run the helper as root
# 2) a command-specific Defaults entry: sudo applies the LAST matching user rule, and on Security
#    Onion a later "(ALL) ALL" rule (password required) wins over NOPASSWD. "!authenticate" for this
#    one command is independent of rule order.
printf '%s\n' "Defaults!$HELPER !authenticate" "$USER_NAME ALL=(root) NOPASSWD: $HELPER" | sudo tee "$SUDOERS.tmp" >/dev/null
sudo chmod 440 "$SUDOERS.tmp"
sudo visudo -cf "$SUDOERS.tmp"          # refuse to install a broken sudoers file
sudo rm -f /etc/sudoers.d/homesiem      # older name used by the first version
sudo mv "$SUDOERS.tmp" "$SUDOERS"
sudo -k                                 # forget the cached password so the test below is honest
if sudo -n "$HELPER" 1 >/dev/null; then
  echo "OK - passwordless helper works"
else
  echo "WARNING: sudo still asks for a password - check: sudo -l" >&2; exit 1
fi
