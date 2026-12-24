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
#   - visi-dns, the VM's resolver on 127.0.0.1:53: it writes every query to
#     /var/log/visi-dns/dns.log (JSON lines) and always answers NXDOMAIN, so a
#     looked-up name never leads to a connection. Sysmon for Linux has no DNS
#     event; this log is what `category: dns` rules are tested on.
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

# ---- DNS: every query is logged, every answer is "no such name"
cat > /usr/local/sbin/visi-dns <<'EOF'
#!/usr/bin/python3
"""VISI recorder resolver: log each query as one JSON line, answer NXDOMAIN. Nothing is forwarded."""
import datetime
import json
import socketserver
import struct
import sys
import threading

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}
lock = threading.Lock()
# ids go on where the log ends, so a restart never gives two queries one id
with open("/var/log/visi-dns/dns.log", "a+", encoding="ascii") as f:
    f.seek(0)
    count = sum(1 for _ in f)
log = open("/var/log/visi-dns/dns.log", "a", encoding="ascii")


def question(msg):
    """(name, type, end of the question) of a one-question query, or None. Names are read as latin-1; json escapes the rest."""
    if len(msg) < 17 or msg[2] & 0x80 or struct.unpack("!H", msg[4:6])[0] != 1:
        return None
    labels, at = [], 12
    while at < len(msg) and msg[at]:
        n = msg[at]
        if n > 63 or at + 1 + n > len(msg):
            return None
        labels.append(msg[at + 1:at + 1 + n].decode("latin-1"))
        at += 1 + n
    if at + 5 > len(msg):
        return None
    return ".".join(labels), struct.unpack("!H", msg[at + 1:at + 3])[0], at + 5


def reply(msg, src):
    global count
    q = question(msg)
    if q is None:
        return None
    name, qtype, end = q
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with lock:
        count += 1
        log.write(json.dumps({"timestamp": now, "id": count, "query": name,
                              "record_type": TYPES.get(qtype, f"TYPE{qtype}"), "src_ip": src}) + "\n")
        log.flush()
    # QR, the query's opcode and RD, RA, rcode 3 (NXDOMAIN); the question and nothing else
    return msg[:2] + bytes([0x80 | (msg[2] & 0x79), 0x83]) + b"\0\1\0\0\0\0\0\0" + msg[12:end]


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        out = reply(self.request[0], self.client_address[0])
        if out:
            self.request[1].sendto(out, self.client_address)


class TCP(socketserver.StreamRequestHandler):
    timeout = 5

    def handle(self):
        try:
            head = self.rfile.read(2)
            out = reply(self.rfile.read(struct.unpack("!H", head)[0]), self.client_address[0]) if len(head) == 2 else None
            if out:
                self.wfile.write(struct.pack("!H", len(out)) + out)
        except OSError:
            pass


class UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = daemon_threads = True


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


tcp = TCPServer(("127.0.0.1", 53), TCP)
threading.Thread(target=tcp.serve_forever, daemon=True).start()
sys.exit(UDPServer(("127.0.0.1", 53), UDP).serve_forever())
EOF
chmod 755 /usr/local/sbin/visi-dns
id visi-dns >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin visi-dns
cat > /etc/systemd/system/visi-dns.service <<'EOF'
[Unit]
Description=VISI recorder: logging resolver, answers NXDOMAIN (127.0.0.1:53)
After=network.target
Before=ssh.service
[Service]
ExecStart=/usr/local/sbin/visi-dns
User=visi-dns
LogsDirectory=visi-dns
LogsDirectoryMode=0750
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=always
RestartSec=1
[Install]
WantedBy=multi-user.target
EOF
# The image's own resolver (if any) must not hold port 53 or rewrite resolv.conf.
systemctl disable --now systemd-resolved >/dev/null 2>&1 || true
# Its time sync can never reach a server and would fill the log with retries; the host's clock sets the VM's.
systemctl disable --now systemd-timesyncd >/dev/null 2>&1 || true
rm -f /etc/resolv.conf
printf 'nameserver 127.0.0.1\noptions timeout:2 attempts:1\n' > /etc/resolv.conf
systemctl daemon-reload
systemctl enable visi-dns.service >/dev/null 2>&1
systemctl restart visi-dns.service
sleep 1
getent ahosts setup-check.visi-rec.invalid >/dev/null 2>&1 || true
sleep 1
grep -q '"query": "setup-check.visi-rec.invalid", "record_type": "A"' /var/log/visi-dns/dns.log \
  || { echo "  visi-dns: a lookup was not logged"; exit 1; }
if getent ahosts setup-check.visi-rec.invalid >/dev/null 2>&1; then echo "  visi-dns: a name resolved"; exit 1; fi
echo "  dns: lookups logged in /var/log/visi-dns/dns.log and answered NXDOMAIN"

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
# VISI detections recorder helper.  visi-rec sizes | slice sysmon|audit|dns <offset>
set -eu
case "${1:-}" in
  sizes)
    # asked before and after every test: a test that stopped a logging service, however it did it, fails here
    for u in auditd rsyslog sysmon visi-dns; do
      systemctl is-active --quiet "$u" || { echo "visi-rec: $u is not running" >&2; exit 3; }
    done
    for f in /var/log/sysmon.log /var/log/audit/audit.log /var/log/visi-dns/dns.log; do stat -c %s "$f" 2>/dev/null || echo 0; done ;;
  slice)
    case "${2:-}" in sysmon) f=/var/log/sysmon.log ;; audit) f=/var/log/audit/audit.log ;; dns) f=/var/log/visi-dns/dns.log ;; *) exit 2 ;; esac
    case "${3:-}" in ''|*[!0-9]*) exit 2 ;; esac
    tail -c +"$(( $3 + 1 ))" "$f" 2>/dev/null || true ;;
  *) echo "usage: visi-rec sizes | slice sysmon|audit|dns <offset>" >&2; exit 2 ;;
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
: > /var/log/visi-dns/dns.log
: > /var/log/sysmon.log
echo "  recorder ready"
