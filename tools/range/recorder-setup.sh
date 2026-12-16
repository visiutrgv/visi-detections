#!/bin/bash
# Runs ON the recording VM, as root, from the folder it was copied to (with
# debs/ next to it). The VM has no internet: every package arrives as a .deb.
#
#   - Sysmon for Linux (process create/terminate, network connect, file create
#     and delete), logged through rsyslog to /var/log/sysmon.log in syslog format
#   - auditd with execve rules (the same rules as the VISI Detection Lab target)
#   - `victim`, an ordinary user for user-context steps
#   - /usr/local/sbin/visi-rec, the recorder's helper: log sizes and slices
#
# Safe to re-run.

set -euo pipefail
cd "$(dirname "$0")"
export DEBIAN_FRONTEND=noninteractive

if ls debs/*.deb >/dev/null 2>&1; then
  apt-get install -y -qq --no-download -o Dir::Cache::archives="$PWD/debs" ./debs/*.deb >/dev/null
fi
for tool in auditctl rsyslogd sysmon python3 pkill killall curl wget; do
  command -v "$tool" >/dev/null || { echo "  missing: $tool"; exit 1; }
done
echo "  packages: ok"

# ---- rsyslog: Sysmon to its own file, nowhere else
cat > /etc/rsyslog.d/30-sysmon.conf <<'EOF'
if $programname == 'sysmon' then {
  action(type="omfile" file="/var/log/sysmon.log" template="RSYSLOG_TraditionalFileFormat")
  stop
}
EOF
systemctl enable rsyslog >/dev/null 2>&1
systemctl restart rsyslog

# ---- Sysmon for Linux: log everything of these types; the recordings are short
cat > /etc/visi-sysmon.xml <<'EOF'
<Sysmon schemaversion="4.81">
  <EventFiltering>
    <RuleGroup name="" groupRelation="or"><ProcessCreate onmatch="exclude"/></RuleGroup>
    <RuleGroup name="" groupRelation="or"><ProcessTerminate onmatch="exclude"/></RuleGroup>
    <RuleGroup name="" groupRelation="or"><NetworkConnect onmatch="exclude"/></RuleGroup>
    <RuleGroup name="" groupRelation="or"><FileCreate onmatch="exclude"/></RuleGroup>
    <RuleGroup name="" groupRelation="or"><FileDelete onmatch="exclude"/></RuleGroup>
  </EventFiltering>
</Sysmon>
EOF
sysmon -accepteula -i /etc/visi-sysmon.xml >/dev/null 2>&1 || sysmon -c /etc/visi-sysmon.xml >/dev/null
systemctl enable sysmon >/dev/null 2>&1 || true
sleep 2
logger -t visi-rec "setup check"
/bin/true
sleep 2
grep -q '<EventID>1</EventID>' /var/log/sysmon.log && echo "  sysmon: process events in /var/log/sysmon.log"

# ---- auditd (as the VISI Detection Lab target)
cat > /etc/audit/rules.d/50-visi-lab.rules <<'EOF'
-D
-b 8192
-f 1
-a always,exit -F arch=b64 -S execve,execveat -k exec
-a always,exit -F arch=b32 -S execve,execveat -k exec
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /etc/systemd/system/ -p wa -k systemd
-w /root/.ssh/ -p wa -k ssh_keys
-w /home/ -p wa -k home
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
EOF
sed -i -E 's/^max_log_file = .*/max_log_file = 64/; s/^num_logs = .*/num_logs = 4/' /etc/audit/auditd.conf
systemctl enable auditd >/dev/null 2>&1
augenrules --load >/dev/null
systemctl restart auditd
echo "  auditd: $(auditctl -l | grep -c 'key=exec') execve rules"

# ---- an ordinary user
id victim >/dev/null 2>&1 || useradd -m -s /bin/bash victim

# ---- the recorder's helper (sudo without log lines, as in the lab)
cat > /usr/local/sbin/visi-rec <<'EOF'
#!/bin/sh
# VISI detections recorder helper.  visi-rec sizes | slice sysmon|audit <offset>
set -eu
case "${1:-}" in
  sizes) for f in /var/log/sysmon.log /var/log/audit/audit.log; do stat -c %s "$f" 2>/dev/null || echo 0; done ;;
  slice)
    case "${2:-}" in sysmon) f=/var/log/sysmon.log ;; audit) f=/var/log/audit/audit.log ;; *) exit 2 ;; esac
    case "${3:-}" in ''|*[!0-9]*) exit 2 ;; esac
    tail -c +"$(( $3 + 1 ))" "$f" 2>/dev/null || true ;;
  *) echo "usage: visi-rec sizes | slice sysmon|audit <offset>" >&2; exit 2 ;;
esac
EOF
chmod 755 /usr/local/sbin/visi-rec
cat > /etc/sudoers.d/50-visi-rec <<'EOF'
Cmnd_Alias VISI_REC = /usr/local/sbin/visi-rec
Defaults!VISI_REC !log_allowed, !syslog, !pam_session
EOF
chmod 440 /etc/sudoers.d/50-visi-rec
visudo -cq

# ---- quiet, repeatable boots
systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer man-db.timer 2>/dev/null || true
touch /etc/cloud/cloud-init.disabled
rm -rf "$PWD"
echo "  recorder ready"
