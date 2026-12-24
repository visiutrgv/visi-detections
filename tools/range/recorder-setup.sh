#!/bin/bash
# Runs ON the recording VM, as root, from the folder it was copied to (with
# debs/ next to it). The VM has no internet: every package arrives as a .deb.
#
#   - Sysmon for Linux (process create/terminate, network connect, file create
#     and delete), logged through rsyslog to /var/log/sysmon.log in syslog format.
#     Only messages whose sender really is /opt/sysmon/sysmon (rsyslog's trusted
#     $!exe property, which the kernel reports) land there: `logger -t sysmon
#     '<Event>...'` from a test cannot forge an event.
#   - auditd with execve rules (the same rules as the VISI Detection Lab target)
#   - network emulation targets: 192.0.2.0/24 and 203.0.113.0/24 are local
#     routes, TCP to them is redirected to visi-sink on 127.0.0.1:9 (accept and
#     close), so a test's connection is a real outbound Sysmon event 3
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
for tool in auditctl rsyslogd sysmon python3 pkill killall curl wget ip iptables; do
  command -v "$tool" >/dev/null || { echo "  missing: $tool"; exit 1; }
done
echo "  packages: ok"

# ---- rsyslog: Sysmon to its own file, nowhere else
# Trusted properties: imuxsock looks up the sending process from the socket's
# credentials, so $!exe is the real executable, not the tag a sender claims.
# Sysmon for Linux 1.6 rewrites its binary when it starts, so the running
# process's exe reads "/opt/sysmon/sysmon (deleted)"; both forms are Sysmon.
# Sysmon's process is not dumpable, so reading its exe takes CAP_SYS_PTRACE,
# which Debian 13's rsyslog unit leaves out of its bounding set: without it
# $!exe is empty and every Sysmon line would be dropped as a forgery.
SYSMON_EXE=/opt/sysmon/sysmon
install -d /etc/systemd/system/rsyslog.service.d
cat > /etc/systemd/system/rsyslog.service.d/visi-exe.conf <<'EOF'
[Service]
# VISI recorder: read the exe of the sending process (Sysmon is not dumpable) for the trusted $!exe check
CapabilityBoundingSet=CAP_SYS_PTRACE
EOF
systemctl daemon-reload
sed -i -E 's|^[[:space:]]*module\(load="imuxsock"[^)]*\)|module(load="imuxsock" SysSock.Annotate="on" SysSock.ParseTrusted="on")|' /etc/rsyslog.conf
grep -q 'SysSock.ParseTrusted="on"' /etc/rsyslog.conf || { echo "  rsyslog.conf: no imuxsock line to annotate"; exit 1; }
cat > /etc/rsyslog.d/30-sysmon.conf <<EOF
if \$!exe == '$SYSMON_EXE' or \$!exe == '$SYSMON_EXE (deleted)' then {
  action(type="omfile" file="/var/log/sysmon.log" template="RSYSLOG_TraditionalFileFormat")
  stop
}
# anything else tagged sysmon (logger -t sysmon, a script) is a forgery: drop it
if \$programname == 'sysmon' then stop
EOF
rsyslogd -N1 >/dev/null 2>&1 || { echo "  rsyslog: configuration does not validate"; exit 1; }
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
logger -t sysmon '<Event><System><EventID>1</EventID></System><EventData><Data Name="CommandLine">visi-forgery-check</Data></EventData></Event>'
/bin/true
sleep 2
grep -q '<EventID>1</EventID>' /var/log/sysmon.log || { echo "  sysmon: no process events in /var/log/sysmon.log"; exit 1; }
# Sysmon itself logs logger's command line (a real event, with its Provider); the forged line has none.
if grep -q -F '<Event><System><EventID>1</EventID></System><EventData><Data Name="CommandLine">visi-forgery-check' /var/log/sysmon.log; then
  echo "  sysmon: a logger line tagged sysmon reached /var/log/sysmon.log"; exit 1
fi
echo "  sysmon: process events in /var/log/sysmon.log; other senders tagged sysmon are dropped"

# ---- network emulation targets: 192.0.2.0/24 and 203.0.113.0/24 stay on this box
# Both ranges are local routes on lo, and TCP to them is redirected to the sink
# on 127.0.0.1:9, which accepts and closes. Sysmon still logs the test's
# outbound event 3 with the original DestinationIp and DestinationPort.
cat > /usr/local/sbin/visi-net <<'EOF'
#!/bin/sh
# VISI recorder: local routes and the redirect to visi-sink. Safe to re-run.
set -eu
for net in 192.0.2.0/24 203.0.113.0/24; do
  ip route replace local "$net" dev lo
  iptables -t nat -C OUTPUT -p tcp -d "$net" -j REDIRECT --to-ports 9 2>/dev/null \
    || iptables -t nat -A OUTPUT -p tcp -d "$net" -j REDIRECT --to-ports 9
done
EOF
chmod 755 /usr/local/sbin/visi-net
cat > /usr/local/sbin/visi-sink <<'EOF'
#!/usr/bin/python3
# VISI recorder sink: accept on 127.0.0.1:9 and close at once. Nothing is read or sent.
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 9))
s.listen(64)
while True:
    try:
        c, _ = s.accept()
        c.close()
    except OSError:
        pass
EOF
chmod 755 /usr/local/sbin/visi-sink
cat > /etc/systemd/system/visi-net.service <<'EOF'
[Unit]
Description=VISI recorder: local routes and redirect for the emulation target ranges
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/visi-net
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/visi-sink.service <<'EOF'
[Unit]
Description=VISI recorder: sink for emulated connections (127.0.0.1:9)
After=visi-net.service
Wants=visi-net.service
[Service]
ExecStart=/usr/local/sbin/visi-sink
User=nobody
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
Restart=always
RestartSec=1
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable visi-net.service visi-sink.service >/dev/null 2>&1
systemctl restart visi-net.service
systemctl restart visi-sink.service
sleep 1
systemctl is-active --quiet visi-sink.service || { echo "  visi-sink: not running"; exit 1; }
before=$(stat -c %s /var/log/sysmon.log)
curl -s -m 2 -o /dev/null http://192.0.2.10/ || true
sleep 3
hits=$(tail -c +"$(( before + 1 ))" /var/log/sysmon.log | grep '<EventID>3</EventID>' \
  | grep '<Data Name="Initiated">true</Data>' | grep -c '<Data Name="DestinationIp">192.0.2.10</Data>' || true)
if [ "${hits:-0}" -lt 1 ]; then
  echo "  network: no outbound Sysmon event 3 to 192.0.2.10 after curl"; exit 1
fi
echo "  network: test ranges stay local; curl to 192.0.2.10 logged as outbound event 3"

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
# Last step: the setup's own events (the checks above included) must not reach
# a recording or a baseline chunk.
: > /var/log/sysmon.log
echo "  recorder ready"
