#!/bin/bash
# Shared helpers for the workloads. Each round picks a few ordinary tasks at
# random, so the baseline varies without ever being an attack. Nothing here
# reaches the internet.
pick() { local n=$1; shift; shuf -n "$n" -e "$@"; }
as_ops() { sudo -u ops -H bash -c "$1"; }
pause() { sleep "$(shuf -i "${1:-2}"-"${2:-20}" -n 1)"; }
