#!/bin/bash
# VISI's Windows recording VM on Proxmox. Runs on the pve host as root, from a
# copy of this folder (tools/range/windows).
#
#   pve-wrecorder.sh build-iso   make the answer CD: autounattend.xml (with the
#                                admin password), Sysmon64.exe, visi-sysmon.xml,
#                                recorder-setup.ps1, visi-rec.ps1, the range key
#   pve-wrecorder.sh create      install Windows Server 2025 (Server Core,
#                                evaluation) unattended from that CD, check the
#                                setup over SSH, and take the `clean` snapshot
#   pve-wrecorder.sh start       roll back to `clean` and boot (before a recording)
#   pve-wrecorder.sh stop        power off and roll back to `clean` (after one)
#
# The VM sits on `rangenet` (10.66.0.0/24): no internet, never routed. It is
# reached only from the lab LXC (CT 170), with the lab's range key. The
# evaluation edition needs no activation. Nothing is downloaded: the Windows
# ISO, the virtio-win ISO and Sysmon.zip must already be on the host.

set -euo pipefail
VMID=${VMID:-178}
NAME=${NAME:-visi-detect-wrecorder}
IP=${IP:-10.66.0.178}
LAB=${LAB:-170}
LAB_IP=${LAB_IP:-10.66.0.170}
STORAGE=${STORAGE:-ssd-thin}
DISK_GB=${DISK_GB:-40}
STATE=${STATE:-/root/visi-detections-range/windows}
WIN_ISO=${WIN_ISO:-26100.32230.260111-0550.lt_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso}
VIRTIO_ISO=${VIRTIO_ISO:-virtio-win-0.1.285.iso}
ANSWER_ISO=${ANSWER_ISO:-visi-wrecorder-answer.iso}
ISO_DIR=/var/lib/vz/template/iso      # storage `local`, content iso
SYSMON_ZIP=${SYSMON_ZIP:-$STATE/dl/Sysmon.zip}
SYSMON_SHA256=${SYSMON_SHA256:-7f9a33d68973834b02f0b37409aaf46f1d0b69e5f2ea3b1b5006b48b9da8660c}
PUBKEY=${PUBKEY:-/root/visi-detect-range.pub}
KEY=/opt/visi-detect/secrets/driver/range_key
HERE=$(cd "$(dirname "$0")" && pwd)
SSH="ssh -i $KEY -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 labrunner@$IP"

lab() { pct exec "$LAB" -- "$@"; }
wait_ssh() {  # wait_ssh <tries, 10 s apart>
  for _ in $(seq "$1"); do lab sh -c "$SSH 'exit 0'" 2>/dev/null && return 0; sleep 10; done
  echo "  no SSH to $IP"; return 1
}
ps_run() {  # ps_run <<'PS' ... PS: run a PowerShell script on the VM, sent as -EncodedCommand (no quoting trouble)
  local enc
  enc=$(iconv -f UTF-8 -t UTF-16LE | base64 -w0)
  lab sh -c "$SSH 'powershell -NoProfile -NonInteractive -EncodedCommand $enc'"
}
listener_up() {  # does 192.0.2.10:4444 (visi-net.ps1) accept a TCP connection inside the VM?
  ps_run >/dev/null 2>&1 <<'PS'
$c = New-Object Net.Sockets.TcpClient
try { if ($c.ConnectAsync('192.0.2.10', 4444).Wait(2000) -and $c.Connected) { exit 0 } } catch { } finally { $c.Close() }
exit 1
PS
}

build_iso() {
  install -d -m 700 "$STATE"
  if [ ! -s "$STATE/admin_password" ]; then
    # The built-in Administrator's password, for the console only (SSH is key-only).
    ( umask 077; python3 -c '
import secrets, string
a = string.ascii_letters + string.digits
while True:
    p = "".join(secrets.choice(a) for _ in range(24))
    if any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p):
        print(p); break' > "$STATE/admin_password" )
  fi
  chmod 600 "$STATE/admin_password"
  for f in "$SYSMON_ZIP" "$PUBKEY" "$HERE/autounattend.xml" "$HERE/recorder-setup.ps1" "$HERE/visi-rec.ps1" "$HERE/visi-sysmon.xml" "$HERE/visi-net.ps1"; do
    [ -s "$f" ] || { echo "  missing: $f"; exit 1; }
  done
  stage=$(mktemp -d /root/.visi-wrecorder-iso.XXXXXX)
  trap 'rm -rf "$stage"' EXIT
  # Sysmon64.exe from the pinned Sysinternals zip; the password goes into
  # autounattend.xml here and nowhere else (not on a command line).
  python3 - "$SYSMON_ZIP" "$SYSMON_SHA256" "$STATE/admin_password" "$HERE/autounattend.xml" "$stage" <<'PY'
import hashlib, re, sys, zipfile
zpath, want, pwfile, unattend, out = sys.argv[1:]
got = hashlib.sha256(open(zpath, "rb").read()).hexdigest()
if got != want:
    sys.exit(f"  {zpath}: sha256 {got}, want {want}")
with zipfile.ZipFile(zpath) as z:
    name = next(n for n in z.namelist() if n.lower() == "sysmon64.exe")
    open(f"{out}/Sysmon64.exe", "wb").write(z.read(name))
pw = open(pwfile).read().strip()
if not re.fullmatch(r"[A-Za-z0-9]{16,64}", pw):
    sys.exit("  admin_password must be 16-64 letters and digits")
text = open(unattend, encoding="utf-8").read()
if text.count("@@ADMIN_PASSWORD@@") != 2:
    sys.exit("  autounattend.xml: expected the @@ADMIN_PASSWORD@@ placeholder twice")
open(f"{out}/autounattend.xml", "w", encoding="utf-8", newline="\r\n").write(text.replace("@@ADMIN_PASSWORD@@", pw))
PY
  cp "$HERE/recorder-setup.ps1" "$HERE/visi-rec.ps1" "$HERE/visi-sysmon.xml" "$HERE/visi-net.ps1" "$stage/"
  cp "$PUBKEY" "$stage/range_key.pub"
  printf 'IP=%s\nPREFIX=24\nLAB=%s\n' "$IP" "$LAB_IP" > "$stage/visi-answer.txt"
  ( umask 077; genisoimage -quiet -J -r -V VISI_ANSWER -o "$ISO_DIR/$ANSWER_ISO.tmp" "$stage" )
  mv "$ISO_DIR/$ANSWER_ISO.tmp" "$ISO_DIR/$ANSWER_ISO"
  chmod 600 "$ISO_DIR/$ANSWER_ISO"
  rm -rf "$stage"; trap - EXIT
  echo "  answer CD: $ISO_DIR/$ANSWER_ISO"
}

create() {
  if qm listsnapshot "$VMID" 2>/dev/null | grep -q ' clean '; then echo "  VM $VMID already has a clean snapshot"; return; fi
  for f in "$ISO_DIR/$WIN_ISO" "$ISO_DIR/$VIRTIO_ISO"; do [ -s "$f" ] || { echo "  missing: $f"; exit 1; }; done
  if ! qm status "$VMID" >/dev/null 2>&1; then
    avail=$(awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo)
    [ "$avail" -ge 6 ] || { echo "  only ${avail} GB of memory available, want 6"; exit 1; }
    build_iso
    echo "=== create VM $VMID"
    qm create "$VMID" --name "$NAME" --ostype win11 --bios seabios --cpu x86-64-v2-AES --cores 2 \
      --memory 4096 --balloon 0 --scsihw virtio-scsi-single --scsi0 "$STORAGE:$DISK_GB,discard=on,ssd=1" \
      --net0 virtio,bridge=rangenet,firewall=0 --vga std --agent 0 --onboot 0 --tags visi,detect \
      --ide2 "local:iso/$WIN_ISO,media=cdrom" --ide0 "local:iso/$VIRTIO_ISO,media=cdrom" \
      --ide3 "local:iso/$ANSWER_ISO,media=cdrom" --boot 'order=scsi0;ide2' \
      --description "VISI detections Windows recorder: Windows Server 2025 evaluation, Sysmon. Rolled back to 'clean' after every recording. No internet." >/dev/null
    qm start "$VMID"
  fi
  qm status "$VMID" | grep -q running || qm start "$VMID"
  echo "  installing Windows; waiting for SSH on $IP (up to 90 minutes)"
  wait_ssh 540

  echo "=== check the setup"
  # SSH comes up partway through recorder-setup.ps1, before its slower steps (the test network waits
  # for its addresses and listener): wait for setup-done or setup-failed, up to 15 minutes.
  for _ in $(seq 90); do
    state=$(lab sh -c "$SSH 'if (Test-Path C:/ProgramData/visi/setup-done) { Write-Output done } elseif (Test-Path C:/ProgramData/visi/setup-failed) { Write-Output failed } else { Write-Output running }'" 2>/dev/null | tr -d '\r' | tail -1)
    case "$state" in done|failed) break ;; esac
    sleep 10
  done
  lab sh -c "$SSH 'if (Test-Path C:/ProgramData/visi/setup-done) { Write-Output setup-done } else { Get-Content C:/ProgramData/visi/setup-failed -ErrorAction SilentlyContinue; Get-Content C:/ProgramData/visi/setup.log -Tail 20 -ErrorAction SilentlyContinue; exit 1 }'"
  lab sh -c "$SSH 'powershell -NoProfile -ExecutionPolicy Bypass -File C:/ProgramData/visi/visi-rec.ps1 sizes'"
  # The test network must start at every boot: its script and scheduled task have to be there.
  ps_run <<'PS' || { echo "  VM $VMID is not ready: the test network is not installed"; exit 1; }
if (-not (Test-Path 'C:\ProgramData\visi\visi-net.ps1')) { Write-Output '  missing: C:\ProgramData\visi\visi-net.ps1'; exit 1 }
if (-not (Get-ScheduledTask -TaskName 'VISI test network' -ErrorAction SilentlyContinue)) { Write-Output '  missing: scheduled task VISI test network'; exit 1 }
Write-Output '  test network: visi-net.ps1 and its scheduled task are in place'
PS

  echo "=== shut down, take out the CDs, snapshot"
  lab sh -c "$SSH 'Stop-Computer -Force'" || true
  for _ in $(seq 60); do qm status "$VMID" | grep -q stopped && break; sleep 5; done
  qm status "$VMID" | grep -q stopped || qm shutdown "$VMID" --timeout 300
  qm set "$VMID" --delete ide0,ide2,ide3 >/dev/null
  qm set "$VMID" --boot order=scsi0 >/dev/null
  rm -f "$ISO_DIR/$ANSWER_ISO"
  qm snapshot "$VMID" clean --description "VISI detections Windows recorder: the state every recording starts from"
  echo "  VM $VMID ready, stopped at snapshot clean"
}

start() {
  qm status "$VMID" | grep -q running && qm stop "$VMID"
  qm rollback "$VMID" clean
  qm start "$VMID"
  wait_ssh 60
  # SSH is up before the test network is: wait for its listener, or tests cannot connect.
  ok=0
  for _ in $(seq 12); do
    if listener_up; then ok=1; break; fi
    sleep 5
  done
  if [ "$ok" != 1 ]; then
    echo "  no test network listener on 192.0.2.10:4444 after 60 s (see C:/ProgramData/visi/visi-net.log)"; exit 1
  fi
  echo "  VM $VMID up on $IP, test network listening"
}

stop() {
  qm status "$VMID" | grep -q running && qm stop "$VMID"
  qm rollback "$VMID" clean
  echo "  VM $VMID stopped at clean"
}

case "${1:-}" in
  build-iso) build_iso ;;
  create) create ;;
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 build-iso | create | start | stop"; exit 2 ;;
esac
