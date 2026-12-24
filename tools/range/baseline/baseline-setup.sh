#!/bin/bash
# Runs ON a baseline VM, as root, after ../recorder-setup.sh, from the folder it
# was copied to:   baseline-setup.sh <web|build|admin>
#
# Turns a recorder VM into a long-running benign-baseline host: Sysmon for
# Linux and auditd keep logging, an hourly job cuts the logs into
# /var/lib/visi-base/out/ (collected and deleted by pve-baseline.sh collect),
# and a role workload keeps the host doing ordinary work around the clock.
# Nothing here is an attack, and the hosts have no internet. Safe to re-run.

set -euo pipefail
ROLE=${1:?usage: baseline-setup.sh web|build|admin}
cd "$(dirname "$0")"
export DEBIAN_FRONTEND=noninteractive

if ls debs/*.deb >/dev/null 2>&1; then
  apt-get install -y -qq --no-download -o Dir::Cache::archives="$PWD/debs" ./debs/*.deb >/dev/null
fi

# ---- logs: rotate on our schedule, not auditd's
sed -i -E 's/^max_log_file = .*/max_log_file = 256/; s/^num_logs = .*/num_logs = 9/; s/^max_log_file_action = .*/max_log_file_action = ROTATE/' /etc/audit/auditd.conf
systemctl restart auditd
install -d -m 750 /var/lib/visi-base/out
cat > /usr/local/sbin/visi-base-cut <<'CUT'
#!/bin/sh
# Hourly: move the Sysmon and audit logs written since the last cut into
# /var/lib/visi-base/out/<kind>-<UTC time>.log.gz. The time names the END of
# the hour the file covers.
set -eu
ts=$(date -u +%Y%m%dT%H%M%SZ)
if [ -s /var/log/sysmon.log ]; then
  mv /var/log/sysmon.log "/var/lib/visi-base/out/sysmon-$ts.log"
  systemctl kill -s HUP rsyslog
fi
kill -USR1 "$(pidof auditd)"
sleep 2
for f in $(ls -r /var/log/audit/audit.log.[0-9]* 2>/dev/null); do
  case "$f" in /var/log/audit/audit.log.[0-9]*) cat "$f" >> "/var/lib/visi-base/out/audit-$ts.log" && rm -f "$f" ;; esac
done
for k in sysmon audit; do
  [ -e "/var/lib/visi-base/out/$k-$ts.log" ] && gzip -9 "/var/lib/visi-base/out/$k-$ts.log"
done
# Never fill the disk if collection stops: keep 10 days at most.
find /var/lib/visi-base/out -name '*.log.gz' -mtime +10 -delete
CUT
chmod 755 /usr/local/sbin/visi-base-cut
cat > /usr/local/sbin/visi-base-out <<'OUT'
#!/bin/sh
# For the collector: list | cat <file> | rm <file>  (files in /var/lib/visi-base/out only)
set -eu
case "${1:-}" in
  list) ls -1 /var/lib/visi-base/out | grep -E '^(sysmon|audit)-[0-9]{8}T[0-9]{6}Z\.log\.gz$' || true ;;
  cat|rm)
    f=${2:-}
    echo "$f" | grep -qE '^(sysmon|audit)-[0-9]{8}T[0-9]{6}Z\.log\.gz$' || exit 2
    if [ "$1" = cat ]; then cat "/var/lib/visi-base/out/$f"; else rm -f "/var/lib/visi-base/out/$f"; fi ;;
  *) echo "usage: visi-base-out list | cat <file> | rm <file>" >&2; exit 2 ;;
esac
OUT
chmod 755 /usr/local/sbin/visi-base-out
cat > /etc/sudoers.d/51-visi-base <<'SUD'
Cmnd_Alias VISI_BASE = /usr/local/sbin/visi-base-out
Defaults!VISI_BASE !log_allowed, !syslog, !pam_session
labrunner ALL=(root) NOPASSWD: VISI_BASE
SUD
chmod 440 /etc/sudoers.d/51-visi-base
visudo -cq
echo "0 * * * * root /usr/local/sbin/visi-base-cut" > /etc/cron.d/visi-base-cut

# ---- an ordinary operator account the workloads use (key from pve-baseline.sh)
id ops >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo ops
echo "ops ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/60-ops && chmod 440 /etc/sudoers.d/60-ops
install -d -o ops -g ops -m 700 /home/ops/.ssh
if [ -f ops_key ]; then
  install -o ops -g ops -m 600 ops_key /home/ops/.ssh/id_ed25519
  install -o ops -g ops -m 644 ops_key.pub /home/ops/.ssh/authorized_keys
  printf 'Host *\n  StrictHostKeyChecking accept-new\n' > /home/ops/.ssh/config
  chown ops:ops /home/ops/.ssh/config
fi
if [ -f hosts.txt ]; then
  cp hosts.txt /etc/visi-base-hosts
  grep -q 'visi-base' /etc/hosts || { echo '# visi-base'; cat hosts.txt; } >> /etc/hosts
fi

# ---- the role's workload
install -d /opt/visi-base
cp workloads/common.sh /opt/visi-base/common.sh
cp "workloads/$ROLE.sh" /opt/visi-base/workload.sh
chmod 755 /opt/visi-base/*.sh
if [ -d sources ]; then install -d /opt/visi-base/sources && cp sources/* /opt/visi-base/sources/; fi
/opt/visi-base/workload.sh setup
cat > /etc/systemd/system/visi-base-work.service <<'SVC'
[Unit]
Description=VISI benign baseline: one round of this host's ordinary work
[Service]
Type=oneshot
ExecStart=/opt/visi-base/workload.sh round
TimeoutStartSec=50min
SVC
cat > /etc/systemd/system/visi-base-work.timer <<'TMR'
[Unit]
Description=VISI benign baseline: ordinary work every few minutes
[Timer]
OnBootSec=3min
OnUnitInactiveSec=4min
RandomizedDelaySec=6min
[Install]
WantedBy=timers.target
TMR
systemctl daemon-reload
systemctl enable --now visi-base-work.timer >/dev/null
echo "$ROLE" > /etc/visi-base-role
# Last step: this setup's own events (the workload's setup included) must not
# reach the first baseline chunk.
: > /var/log/sysmon.log
echo "  baseline host ready: $ROLE"
