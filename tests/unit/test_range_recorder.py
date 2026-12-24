"""Checks that the range recorder scripts and their README agree.

    python -m unittest discover -s tests/unit -v
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

RANGE = Path(__file__).resolve().parents[2] / "tools" / "range"

# Debian package for each tool recorder-setup.sh requires. None: in every Debian image.
TOOL_PKG = {
    "auditctl": "auditd", "rsyslogd": "rsyslog", "sysmon": "sysmonforlinux",
    "python3": "python3", "pkill": "procps", "killall": "psmisc", "curl": "curl",
    "wget": "wget", "iptables": "iptables", "ip": None,
}


def _pkgs(script: str) -> set[str]:
    m = re.search(r'^PKGS="([^"]*)"', (RANGE / script).read_text(encoding="utf-8"), re.M)
    assert m, f"no PKGS in {script}"
    return set(m.group(1).split())


class RecorderPackages(unittest.TestCase):
    def test_setup_tools_are_downloaded(self):
        setup = (RANGE / "recorder-setup.sh").read_text(encoding="utf-8")
        m = re.search(r"^for tool in ([^;]+); do", setup, re.M)
        self.assertIsNotNone(m)
        tools = m.group(1).split()
        self.assertIn("iptables", tools)
        pkgs = _pkgs("pve-recorder.sh")
        for tool in tools:
            self.assertIn(tool, TOOL_PKG, f"add {tool} to TOOL_PKG")
            if TOOL_PKG[tool]:
                self.assertIn(TOOL_PKG[tool], pkgs, f"{tool}: PKGS lacks {TOOL_PKG[tool]}")


class RangeReadme(unittest.TestCase):
    def setUp(self):
        self.text = (RANGE / "README.md").read_text(encoding="utf-8")

    def test_windows_lint_allows_curl_exe_and_resolve(self):
        lint = self.text.split("### The Windows lint", 1)[1]
        for word in ("`curl.exe`", "`--max-time`/`-m`", "`--resolve`", "`--dns-servers`",
                     "Resolve-DnsName -Name", "no `-Server`", "`192.0.2.0/24`", "`203.0.113.0/24`"):
            self.assertIn(word, lint)
        self.assertNotIn("Addresses only in RFC 5737", lint)
        self.assertNotIn("curl.exe C:\\visi-tmp\\x.exe` and\n  running it fails", lint)

    def test_windows_recorder_sink_described(self):
        self.assertNotIn("no network sink yet", self.text)
        self.assertIn("visi-net.ps1", self.text)

    def test_windows_rebuild_note(self):
        win = self.text.split("## The Windows recorder", 1)[1]
        self.assertIn("qm destroy 178 --purge", win)
        self.assertIn("`pve-wrecorder.sh build-iso && pve-wrecorder.sh create`", win)


class WindowsRecorderScripts(unittest.TestCase):
    def setUp(self):
        self.net = (RANGE / "windows" / "visi-net.ps1").read_text(encoding="utf-8")

    def test_visi_net_exits_only_after_the_listeners(self):
        lines = self.net.splitlines()
        exits = [i for i, l in enumerate(lines) if re.search(r"\bexit\b", l) and not l.lstrip().startswith("#")]
        start = next(i for i, l in enumerate(lines) if "$l.Start()" in l)
        no_listen = next(i for i, l in enumerate(lines) if "-NoListen" in l and "exit 0" in l)
        for i in exits:
            self.assertTrue(i == no_listen or i > start, f"exit before the listeners: {lines[i]}")
        self.assertNotIn("no network adapter'; exit", self.net)

    def test_visi_net_waits_for_the_adapter_and_logs(self):
        self.assertRegex(self.net, r"for \(\$i = 0; \$i -lt 60 -and -not \$nic; \$i\+\+\)")
        self.assertIn("C:\\ProgramData\\visi\\visi-net.log", self.net)
        self.assertIn('Write-VisiLog "port $p taken, skipped"', self.net)
        self.assertIn('Write-VisiLog "listening on $($listeners.Count) ports"', self.net)
        # nothing but listeners in $listeners: no Write-Output into the pipeline
        self.assertNotIn("Write-Output", self.net)
        self.assertIn("$listeners.Add($l)", self.net)

    def test_task_restarts_on_failure(self):
        setup = (RANGE / "windows" / "recorder-setup.ps1").read_text(encoding="utf-8")
        self.assertIn("-RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)", setup)

    def test_sysmon_makes_no_reverse_lookups(self):
        xml = (RANGE / "windows" / "visi-sysmon.xml").read_text(encoding="utf-8")
        self.assertIn("<DnsLookup>False</DnsLookup>", xml)

    def test_pve_wrecorder_checks_the_listener_and_the_task(self):
        sh = (RANGE / "windows" / "pve-wrecorder.sh").read_text(encoding="utf-8")
        start = sh.split("\nstart() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(start.index("wait_ssh"), start.index("listener_up"))
        self.assertIn("seq 12", start)
        self.assertIn("exit 1", start)
        self.assertIn("ConnectAsync('192.0.2.10', 4444)", sh)
        create = sh.split("\ncreate() {", 1)[1].split("\n}", 1)[0]
        check = create.index("visi-net.ps1")
        self.assertIn("VISI test network", create)
        self.assertLess(check, create.index("qm snapshot"))


class SysmonLogEmptiedLast(unittest.TestCase):
    def _last_steps(self, script: str) -> list[str]:
        lines = [l for l in (RANGE / script).read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.lstrip().startswith("#")]
        return lines[-2:]

    def test_recorder_setup(self):
        text = (RANGE / "recorder-setup.sh").read_text(encoding="utf-8")
        self.assertEqual(text.count(": > /var/log/sysmon.log"), 1)
        self.assertEqual(self._last_steps("recorder-setup.sh"), [": > /var/log/sysmon.log", 'echo "  recorder ready"'])
        self.assertLess(text.index('rm -rf "$PWD"'), text.index(": > /var/log/sysmon.log"))

    def test_baseline_setup(self):
        self.assertEqual(self._last_steps("baseline/baseline-setup.sh"),
                         [": > /var/log/sysmon.log", 'echo "  baseline host ready: $ROLE"'])


if __name__ == "__main__":
    unittest.main()


class SysmonSenderCheck(unittest.TestCase):
    """Sysmon for Linux 1.6: rsyslog must still tell Sysmon's lines from forgeries."""

    def setUp(self):
        self.setup = (RANGE / "recorder-setup.sh").read_text(encoding="utf-8")

    def test_rsyslog_can_read_the_exe(self):
        # Sysmon is not dumpable: without CAP_SYS_PTRACE rsyslog's $!exe is empty and every line is dropped.
        self.assertIn("rsyslog.service.d/visi-exe.conf", self.setup)
        self.assertIn("CapabilityBoundingSet=CAP_SYS_PTRACE", self.setup)
        self.assertLess(self.setup.index("systemctl daemon-reload"), self.setup.index("systemctl restart rsyslog"))

    def test_both_exe_forms_and_nothing_else(self):
        line = next(x for x in self.setup.splitlines() if x.startswith("if \\$!exe"))
        self.assertIn("'$SYSMON_EXE'", line)
        self.assertIn("'$SYSMON_EXE (deleted)'", line)
        self.assertNotIn("cmd", line, "the command line can be set by the sender; only the kernel's exe counts")

    def test_forgery_check_looks_for_the_forged_line(self):
        # Sysmon logs logger's own command line as a real event, so the check matches the forged line's shape.
        self.assertIn("grep -q -F '<Event><System><EventID>1</EventID></System><EventData><Data Name=\"CommandLine\">visi-forgery-check'", self.setup)
        self.assertNotIn("grep -q 'visi-forgery-check'", self.setup)


class WindowsCreateWaitsForSetup(unittest.TestCase):
    def test_create_waits_for_setup_done_or_failed(self):
        # SSH comes up before recorder-setup.ps1 finishes; one look at setup-done raced it on 2026-12-23.
        s = (RANGE / "windows" / "pve-wrecorder.sh").read_text(encoding="utf-8")
        check = s.index('echo "=== check the setup"')
        self.assertIn("for _ in $(seq 90)", s[check:check + 800])
        self.assertIn("done|failed) break", s[check:check + 800])
