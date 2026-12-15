#!/usr/bin/env python3
"""Run a rule's emulation on this machine, for testing an EDR agent by hand.

    sudo python3 tools/run_emulation.py emulation/<rule>.yaml            # true positives
    sudo python3 tools/run_emulation.py emulation/<rule>.yaml --benign   # benign tests

Only on a disposable test VM you are allowed to attack. The tests are harmless
stand-ins (no downloads, no real malware), but they do start processes named
like malware, which is the point. Needs python3-yaml.
"""

import argparse
import subprocess
import sys
import time

import yaml

ap = argparse.ArgumentParser()
ap.add_argument("emulation")
ap.add_argument("--benign", action="store_true")
a = ap.parse_args()
emu = yaml.safe_load(open(a.emulation, encoding="utf-8"))
kind = "benign" if a.benign else "true_positive"
print(f"{emu['rule']}: {kind} tests, started {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
for i, t in enumerate(emu.get(kind, []), 1):
    r = subprocess.run(["bash", "-s"], input=t["command"].encode())
    print(f"  {i}. {t['name']}: exit {r.returncode}")
    time.sleep(2)
print(f"done {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
sys.exit(0)
