"""Runs `pve-wrecorder.sh update` against a stand-in for Proxmox (pve_fake.py): whatever step fails, the recorder must
be left stopped on the old `clean` snapshot, and `clean` is replaced only after every check passed.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tests.unit import pve_fake

SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "range" / "windows" / "pve-wrecorder.sh"
OLD_CLEAN = ["clean", "old", "VISI recorder: the state every recording starts from"]


def kit_id() -> str:
    files = ("visi-sysmon.xml", "visi-rec.ps1", "visi-net.ps1")
    return hashlib.sha256(b"".join((SCRIPT.parent / f).read_bytes() for f in files)).hexdigest()[:12]


def recorder(**more) -> dict:
    vm = {"status": "stopped", "disk": "old", "ip": "10.66.0.178", "snaps": [list(OLD_CLEAN)]}
    return {"vms": {"178": {**vm, **more.pop("vm", {})}}, **more}


def run(state: dict, *commands: str):
    """The runs, VM 178 afterwards, the calls, the kit `clean` says it holds, and what ran during a call."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "pve"
        env = pve_fake.sandbox(root, state)
        env |= {"STATE": root.as_posix(), "LOCK": (root / "lock").as_posix()}
        runs = [pve_fake.run(root, env, SCRIPT, c) for c in commands]
        vm = pve_fake.load(root)["vms"]["178"]
        kit = "".join(re.findall(r"\(kit (\w+)\)", "".join(d for n, _, d in vm["snaps"] if n == "clean")))
        during = root / "during.txt"
        return runs, vm, pve_fake.calls(root), kit, during.read_text(encoding="utf-8") if during.exists() else ""


# name -> (state, how often `update` runs)
CASES = {
    "success": (recorder(), 1),
    "twice": (recorder(), 2),
    "running": (recorder(vm={"status": "running"}), 1),
    "no clean": (recorder(vm={"snaps": [["clean-20261224-101112", "old", "x"]], "disk": "half"}), 1),
    "no snapshot at all": (recorder(vm={"snaps": []}), 1),
    # one step fails, once
    "fail rollback": (recorder(fail=r"^qm rollback 178 clean$", fail_times=1), 1),
    "fail dated snapshot": (recorder(fail=r"^qm snapshot 178 clean-", fail_times=1), 1),
    "fail start": (recorder(fail=r"^qm start", fail_times=1), 1),
    "fail ssh": (recorder(fail=r"'exit 0'"), 1),
    "fail copy": (recorder(fail=r"-Command -", fail_times=1), 1),
    "fail checks": (recorder(fail=r"-File .*recorder-update\.ps1"), 1),
    "fail cut-off checks": (recorder(update_says="=== checks"), 1),  # exit code 0, but not its last line
    "fail shutdown": (recorder(fail=r"Stop-Computer"), 1),
    "fail delete clean": (recorder(fail=r"^qm delsnapshot 178 clean$", fail_times=1), 1),
    "fail new clean": (recorder(fail=r"^qm snapshot 178 clean --description \(kit", fail_times=1), 1),
    # the snapshots cannot be put back either
    "stuck": (recorder(fail=r"^qm snapshot 178 clean --"), 1),
}


@unittest.skipUnless(pve_fake.BASH, "needs bash")
class Update(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def one(item):
            name, (state, times) = item
            return name, run(state, *["update"] * times)[:4]
        with ThreadPoolExecutor(8) as pool:
            cls.done = dict(pool.map(one, CASES.items()))

    def test_success_replaces_clean_and_keeps_the_way_back(self):
        (r,), vm, calls, kit = self.done["success"]
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(vm["status"], "stopped")
        snaps = {n: d for n, d, _ in vm["snaps"]}
        self.assertEqual(snaps.pop("clean"), "new")
        (dated, disk), = snaps.items()
        self.assertRegex(dated, r"^clean-\d{8}-\d{6}$")
        self.assertEqual(disk, "old")
        self.assertIn(f"To go back: qm rollback 178 {dated} &&", r.stdout)
        self.assertEqual(kit, kit_id())
        # clean is untouched until the checks have run
        self.assertLess(next(i for i, c in enumerate(calls) if "-File" in c and "recorder-update.ps1" in c),
                        calls.index("qm delsnapshot 178 clean"))

    def test_second_run_changes_nothing(self):
        runs, vm, calls, _ = self.done["twice"]
        self.assertEqual([r.returncode for r in runs], [0, 0], runs[1].stdout + runs[1].stderr)
        self.assertIn("already up to date", runs[1].stdout)
        self.assertEqual(sum(c.startswith("qm start") for c in calls), 1)
        self.assertEqual(len(vm["snaps"]), 2)

    def test_refuses_while_the_recorder_runs(self):
        (r,), vm, calls, _ = self.done["running"]
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nothing changed", r.stdout)
        self.assertEqual(vm["status"], "running")
        self.assertFalse([c for c in calls if re.match(r"qm (rollback|snapshot|delsnapshot|stop|start)", c)])

    def test_any_failure_leaves_the_old_clean(self):
        for name in (n for n in CASES if n.startswith("fail ")):
            with self.subTest(name):
                (r,), vm, _, kit = self.done[name]
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("was NOT updated: it is stopped on the old clean snapshot", r.stdout, r.stderr)
                self.assertEqual(vm["status"], "stopped")
                self.assertEqual(vm["disk"], "old")
                self.assertEqual([d for n, d, _ in vm["snaps"] if n == "clean"], ["old"])
                self.assertEqual(kit, "")

    def test_says_so_when_it_cannot_put_the_vm_back(self):
        (r,), vm, _, _ = self.done["stuck"]
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could NOT be put back", r.stdout)
        self.assertIn("old", [d for _, d, _ in vm["snaps"]])  # the old state is still there to go back to

    def test_goes_on_after_a_cut_off_replacement(self):
        (r,), vm, _, kit = self.done["no clean"]
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual({n: d for n, d, _ in vm["snaps"]}["clean"], "new")
        self.assertEqual(kit, kit_id())
        (r,), _, _, _ = self.done["no snapshot at all"]
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no clean snapshot", r.stdout)

    def test_no_recording_starts_during_an_update(self):
        # The VM has just shut down: rolled back now, the new `clean` would hold the old files under the new kit's name.
        during = [r"Stop-Computer", SCRIPT.as_posix(), "start"]
        (r,), vm, calls, kit, start = run(recorder(during=during), "update")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(start, r"^1\n.*another pve-wrecorder\.sh is working on VM 178")
        self.assertEqual(([d for n, d, _ in vm["snaps"] if n == "clean"], kit), (["new"], kit_id()))
        self.assertNotIn("INHERITED THE LOCK", calls)  # or the VM that qm starts would hold it while it runs

    def test_the_lock_is_free_after_each_command(self):
        runs, vm, calls, _, _ = run(recorder(), "start", "stop", "update", "start", "stop")
        self.assertEqual([r.returncode for r in runs], [0] * 5, "".join(r.stdout + r.stderr for r in runs))
        self.assertEqual((vm["status"], vm["disk"]), ("stopped", "new"))
        self.assertNotIn("INHERITED THE LOCK", calls)

    def test_only_stop_waits_for_the_lock(self):
        for command, how in {"update": "-n", "start": "-n", "stop": "-w 600"}.items():
            with self.subTest(command):
                (r,), _, calls, _, _ = run(recorder(locked=True), command)
                self.assertEqual(r.returncode, 1)
                self.assertEqual(calls, [f"flock {how} 9"])


if __name__ == "__main__":
    unittest.main()
