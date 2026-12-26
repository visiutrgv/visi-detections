#!/bin/bash
# The Windows baseline hosts, for ../pve-baseline.sh, which sources this file
# (it needs its STATE and HERE). See ../README.md.
#
# Both are full clones of a Windows template and are reached only from pve,
# through the QEMU guest agent: nothing here uses the network or SSH.

# vmid name role ip
WIN_HOSTS="173 base-win-01 server 10.66.0.173
174 base-win-02 desktop 10.66.0.174"
WIN_STORAGE=${WIN_STORAGE:-ssd-thin}
WIN_MEM_MB=4096
MEM_KEEP_MB=${MEM_KEEP_MB:-8192}      # memory that must stay available on pve after a host starts
POOL_MAX_PCT=${POOL_MAX_PCT:-85}      # how full the thin pool may be if a host fills its whole disk
SLICE=${SLICE:-524288}   # bytes of an hourly file per call. With 1 MiB the answer takes longer than Proxmox waits (2026-12-25)
CHECK_URL=${CHECK_URL:-http://10.66.0.175/}   # base-web-01, for the setup's check that connections are logged
CLOCK_MAX_S=120                       # how far a host's clock may be from pve's
WIN_KIT="$HERE/windows"
WIN_ISO=visi-baseline-win.iso
ISO_DIR=${ISO_DIR:-/var/lib/vz/template/iso}
# The same pinned Sysinternals zip as pve-wrecorder.sh
SYSMON_ZIP=${SYSMON_ZIP:-/root/visi-detections-range/windows/dl/Sysmon.zip}
SYSMON_SHA256=${SYSMON_SHA256:-7f9a33d68973834b02f0b37409aaf46f1d0b69e5f2ea3b1b5006b48b9da8660c}
# The everyday programs of add-apps: file, sha256, where it comes from. The signatures were checked when a checksum was put
# here (7-Zip's installer has none: its checksum is the one on its GitHub release). Chrome's address always gives the newest version: when it no longer matches, check the new file's signature
# (Google LLC) and put its checksum here. What has been downloaded stays in $STATE/apps.
WIN_APPS=${WIN_APPS:-"7zip.msi 6dc822569e777d9a3ecd5ffcbc22b55600af87e6c5d9810a64e8566cf5a4af9f https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.msi
chrome.msi 530d3deb436dda7d8f83c03a86043b31023d1dff9f853000916467630a3fe6b9 https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi
libreoffice.msi ee44cbdb322e78eb730ccc4f6a3363443f71918b8ac7970dd3297a44da4588db https://download.documentfoundation.org/libreoffice/stable/26.8.4/win/x86_64/LibreOffice_26.8.4_Win_x86-64.msi
zoom.msi 04b389e4f8bff57d3894878d12d380f41cdb31021e1c57e29403f2d0c5d2093b https://cdn.zoom.us/prod/7.3.0.55624/x64/ZoomInstallerFull.msi"}
APPS_ISO=visi-baseline-apps.iso
APPS_DRIVE=scsi5   # a CD drive that can come and go while the host runs
UNFINISHED=   # the VM win_undo has to stop
APPS_VM=      # the VM apps_undo has to take the CD out of, and its name
APPS_NAME=
WIN_LATE=     # --late <host> for collect.py: hosts whose files did not all come over

# ---------------------------------------------------------------- talking to a host
agent_out() {  # the JSON of qm guest exec on stdin: prints the output, exits with the command's exit code
  python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit("  no answer from the guest agent")
sys.stdout.write(d.get("out-data", ""))
sys.stderr.write(d.get("err-data", ""))
if d.get("out-truncated"):
    sys.exit("  the guest agent cut the output short; set a smaller SLICE")
sys.exit(d.get("exitcode", 1) if d.get("exited") else 1)'
}
win_out() {  # win_out <vmid> <labbase-out.ps1 arguments>: the collector's only command, logged by the host
  local vmid=$1; shift
  qm guest exec "$vmid" --timeout 120 -- powershell -NoProfile -NonInteractive -File C:/ProgramData/LabBase/labbase-out.ps1 "$@" </dev/null | agent_out
}
win_ps() {  # win_ps <vmid> <timeout s> <powershell>: setup only, before the baseline begins
  local enc
  enc=$(printf '%s' "\$ProgressPreference = 'SilentlyContinue'; $3" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)
  qm guest exec "$1" --timeout "$2" -- powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "$enc" </dev/null | agent_out
}
win_setup() {  # win_setup <vmid> <timeout s> <first|main> <role> <name> <ip>: 0 when the stage says it is done
  local out rc=0
  out=$(win_ps "$1" "$2" "\$cd = (Get-Volume | Where-Object FileSystemLabel -eq 'LAB_BASE' | Select-Object -First 1).DriveLetter; if (-not \$cd) { Write-Output '  no LAB_BASE CD'; exit 1 }; & \"\${cd}:\\base-win-setup.ps1\" -Stage $3 -Role $4 -Name $5 -Ip $6 -CheckUrl '$CHECK_URL'; exit \$LASTEXITCODE" | tr -d '\r') || rc=1
  printf '%s\n' "$out"
  [ "$rc" = 0 ] && [[ $out == *labbase-$3-ok* ]] || { echo "  the setup did not finish (stage $3)"; return 1; }
}
win_state() {  # win_state <vmid>: the host's own state line and clock_off_s=, how many seconds its UTC is ahead of pve's
  local before after line utc off=unknown
  before=$(date -u +%s)
  line=$(win_out "$1" state | tr -d '\r') || return 1
  after=$(date -u +%s)
  if [[ $line =~ utc=([0-9TZ:-]+) ]] && utc=$(date -u -d "${BASH_REMATCH[1]}" +%s); then
    off=0
    if [ "$utc" -lt "$before" ]; then off=$((utc - before)); elif [ "$utc" -gt "$after" ]; then off=$((utc - after)); fi
  fi
  echo "$line clock_off_s=$off"
}
win_clock_ok() {  # win_clock_ok <name> <state line>
  [[ $2 =~ clock_off_s=-?([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -le "$CLOCK_MAX_S" ] && return 0
  echo "  $1: its clock is not pve's, so its hours and days would be wrong ($2)"; return 1
}
win_check() {  # win_check <name> <state line>: says what is wrong; 1 when the host needs somebody
  local bad=0
  # base-build-01's Sysmon was down for a week before anybody saw it.
  [[ $2 == *sysmon=Running* ]] || { echo "  $1: Sysmon is not running ($2)"; bad=1; }
  if [[ $2 =~ last_event_min=(-?[0-9]+) ]] && [ "${BASH_REMATCH[1]}" -lt 0 -o "${BASH_REMATCH[1]}" -gt 120 ]; then
    echo "  $1: no Sysmon event in the last two hours ($2)"; bad=1
  fi
  win_clock_ok "$1" "$2" || bad=1
  [[ "$2 " == *" license=1 "* ]] || { echo "  $1: Windows is not activated, so it shuts down an hour after every start: make the host again (README.md)"; bad=1; }
  if [[ $2 =~ eval_days=(-?[0-9]+) ]] && [ "${BASH_REMATCH[1]}" -lt 15 ]; then
    echo "  $1: the Windows evaluation ends in ${BASH_REMATCH[1]} days: make the host again before that (README.md)"
  fi
  return "$bad"
}
win_wait_agent() {  # win_wait_agent <vmid> <tries, 30 s apart>: the guest agent answers three times in a row
  local ok=0
  for _ in $(seq "$2"); do
    if qm guest exec "$1" --timeout 20 -- cmd /c ver </dev/null >/dev/null 2>&1; then ok=$((ok + 1)); else ok=0; fi
    [ "$ok" -ge 3 ] && return 0
    sleep 30
  done
  echo "  no steady guest agent in VM $1"; return 1
}
win_wait_name() {  # win_wait_name <vmid> [name]: a sysprepped clone restarts once by itself to take its name; wait it out
  local q out
  q='$k = "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName"; $a = (Get-ItemProperty "$k\ActiveComputerName").ComputerName; $p = (Get-ItemProperty "$k\ComputerName").ComputerName; $s = Get-ItemProperty "HKLM:\SYSTEM\Setup"; $u = ((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds; if ($a -eq $p -and $u -gt 180 -and $s.SystemSetupInProgress -ne 1 -and $s.OOBEInProgress -ne 1) { "settled $a" } else { "waiting $a $p" }'
  for _ in $(seq 40); do
    out=$(win_ps "$1" 60 "$q" 2>/dev/null | tr -d '\r' || true)
    case ${out^^} in "SETTLED ${2^^}"*) echo "  ${out#settled } is up"; return 0 ;; esac
    sleep 30
  done
  echo "  VM $1 did not settle in 20 minutes ($out)"; return 1
}

# ---------------------------------------------------------------- create-win
room_for() {  # room_for <name> <memory MB> <disk GB>: refuse rather than starve pve or its thin pool
  local mem line total used pct
  mem=$(awk '/^MemAvailable:/ {print int($2 / 1024)}' "${MEMINFO:-/proc/meminfo}")
  if [ "${mem:-0}" -lt $(($2 + MEM_KEEP_MB)) ]; then
    echo "  $1 not made: ${mem:-0} MB of memory available on pve, want $(($2 + MEM_KEEP_MB)) ($2 for it, $MEM_KEEP_MB left over)"; return 1
  fi
  line=$(pvesm status --storage "$WIN_STORAGE" | awk -v s="$WIN_STORAGE" '$1 == s && $3 == "active" {print $4, $5}')
  read -r total used <<< "$line"
  if ! [[ ${total:-} =~ ^[1-9][0-9]*$ && ${used:-} =~ ^[0-9]+$ ]]; then echo "  $1 not made: cannot read how full $WIN_STORAGE is"; return 1; fi
  pct=$(( (used + $3 * 1048576) * 100 / total ))
  if [ "$pct" -gt "$POOL_MAX_PCT" ]; then
    echo "  $1 not made: $WIN_STORAGE could reach $pct% with its $3 GB disk, want at most $POOL_MAX_PCT%"; return 1
  fi
  echo "  room for $1: ${mem} MB of memory available, $WIN_STORAGE at most $pct% full with it"
}
disk_gb() { qm config "$1" | sed -n 's/^scsi0:.*size=\([0-9]*\)G.*/\1/p'; }

win_iso() {  # the CD both hosts are set up from. No secret on it.
  local stage f
  for f in "$SYSMON_ZIP" "$WIN_KIT"/base-win-setup.ps1 "$WIN_KIT"/labbase-{cut,out}.ps1 "$WIN_KIT"/work-{common,server,desktop}.ps1 \
    "$HERE"/../windows/{visi-sysmon.xml,sysmon-check.ps1}; do
    [ -s "$f" ] || { echo "  missing: $f"; return 1; }
  done
  stage=$(mktemp -d)
  cp "$WIN_KIT"/*.ps1 "$HERE"/../windows/{visi-sysmon.xml,sysmon-check.ps1} "$stage/"
  python3 - "$SYSMON_ZIP" "$SYSMON_SHA256" "$stage" <<'PY' || { rm -rf "$stage"; return 1; }
import hashlib, sys, zipfile
zpath, want, out = sys.argv[1:]
got = hashlib.sha256(open(zpath, "rb").read()).hexdigest()
if got != want:
    sys.exit(f"  {zpath}: sha256 {got}, want {want}")
with zipfile.ZipFile(zpath) as z:
    name = next(n for n in z.namelist() if n.lower() == "sysmon64.exe")
    open(f"{out}/Sysmon64.exe", "wb").write(z.read(name))
PY
  rm -f "$ISO_DIR/$WIN_ISO"   # never go on with an older one
  genisoimage -quiet -J -r -V LAB_BASE -o "$ISO_DIR/$WIN_ISO.tmp" "$stage" && mv "$ISO_DIR/$WIN_ISO.tmp" "$ISO_DIR/$WIN_ISO"
  rm -rf "$stage"
  [ -s "$ISO_DIR/$WIN_ISO" ] || { echo "  no setup CD"; return 1; }
}

win_undo() {
  local rc=$?
  trap - EXIT INT TERM HUP
  set +e
  if [ -n "$UNFINISHED" ]; then
    [[ $(qm status "$UNFINISHED" 2>/dev/null) == *running* ]] && qm stop "$UNFINISHED"
    echo "  VM $UNFINISHED is NOT finished; it is stopped and does not start with pve. Remove it with"
    echo "  'qm destroy $UNFINISHED --purge', then run this again"
  fi
  exit "$rc"
}

win_template() {  # win_template <role>: the newest template of its name (they are rebuilt under a new id), else the one of 2026-12
  local name=tpl-windows-11 best=9013 bt=0 f t
  if [ "$1" = server ]; then name=tpl-windows-server-2025 best=9005; fi
  for f in "${QEMU_CONF:-/etc/pve/qemu-server}"/*.conf; do
    grep -q '^template: 1$' "$f" 2>/dev/null && grep -qx "name: $name" "$f" || continue
    t=$(sed -n 's/^meta:.*ctime=\([0-9]*\).*/\1/p' "$f" | head -1)
    if [ "${t:-0}" -gt "$bt" ]; then best=$(basename "$f" .conf); bt=${t:-0}; fi
  done
  echo "$best"
}

win_off() {  # win_off <vmid>: shut it down and wait until it is off
  qm shutdown "$1" --timeout 600
  for _ in $(seq 60); do [[ $(qm status "$1") == *running* ]] || return 0; sleep 5; done
  echo "  VM $1 did not shut down"; return 1
}

win_make() {  # win_make <vmid> <name> <role> <ip>: a clone with its name, address and clock, ready for the main stage
  local tpl disk smbios
  tpl=$(win_template "$3")
  disk=$(disk_gb "$tpl" || true)
  # Windows stays activated only with the template's hardware ID. There is no other way: no host is ever activated online.
  smbios=$(qm config "$tpl" | sed -n 's/^smbios1: \([^ ]*\).*/\1/p' || true)
  if [ -z "$disk" ] || [ -z "$smbios" ]; then echo "  $2 not made: template $tpl is missing, or has no scsi0 disk or no smbios1"; return 1; fi
  room_for "$2" "$WIN_MEM_MB" "$disk" || return 1
  echo "=== clone template $tpl to VM $1 ($2)"
  UNFINISHED=$1
  qm clone "$tpl" "$1" --name "$2" --full 1 --storage "$WIN_STORAGE" >/dev/null
  qm set "$1" --smbios1 "$smbios" --memory "$WIN_MEM_MB" --balloon 0 --cores 2 --net0 virtio,bridge=rangenet,firewall=0 \
    --ide2 "local:iso/$WIN_ISO,media=cdrom" --onboot 0 --tags visi,detect,baseline \
    --description "VISI benign baseline ($3): ordinary Windows work around the clock, logged with Sysmon. No internet. tools/range/baseline in visi-detections." >/dev/null
  qm start "$1"
  echo "  waiting for the guest agent (first boot of a sysprepped clone)"
  win_wait_agent "$1" 60
  win_wait_name "$1" ""
  echo "=== name, clock, address $4"
  win_setup "$1" 180 first "$3" "$2" "$4"
  # The templates' zone is Central time, and pve gives Windows a hardware clock in pve's own zone. That is right only
  # while the two agree. From here on both sides take the hardware clock as UTC. Off and on, not a restart: only a new
  # start gives the VM a new clock.
  win_off "$1"
  qm set "$1" --localtime 0 >/dev/null
  qm start "$1"
  win_wait_agent "$1" 40
  win_wait_name "$1" "$2"
}

create_win() {  # create_win [base-win-01|base-win-02]: without a name, both
  local vmid name role ip out made=
  if [ -n "${1:-}" ] && ! awk '{print $2}' <<< "$WIN_HOSTS" | grep -x "$1" >/dev/null; then echo "  no such Windows host: $1"; exit 2; fi
  install -d -m 700 "$STATE" "$STATE/identity"
  trap win_undo EXIT
  trap 'exit 130' INT TERM HUP
  while read -r vmid name role ip <&5; do
    [ -z "${1:-}" ] || [ "$1" = "$name" ] || continue
    if qm status "$vmid" >/dev/null 2>&1; then
      out=$(win_out "$vmid" state 2>/dev/null || true)
      if [[ $out == *begun=True* ]]; then echo "  $name is already set up"; continue; fi
      echo "  VM $vmid exists but does not answer as a finished $name. Look at it, or 'qm destroy $vmid --purge' and run this again"; exit 1
    fi
    win_iso
    win_make "$vmid" "$name" "$role" "$ip"
    echo "=== set up $name ($role)"
    win_setup "$vmid" 3000 main "$role" "$name" "$ip"
    win_identity "$vmid" "$name"
    out=$(win_state "$vmid")
    echo "  $out"
    win_clock_ok "$name" "$out"
    # From here on everything is baseline: the shutdown, the first real start and, on the desktop, dana's first sign-in.
    out=$(win_out "$vmid" begin)
    [[ $out == *labbase-begun* ]] || { echo "  the baseline did not begin"; exit 1; }
    echo "=== shut down, take out the CD, start for good"
    win_off "$vmid"
    qm set "$vmid" --delete ide2 >/dev/null
    qm set "$vmid" --onboot 1 --boot order=scsi0 >/dev/null
    UNFINISHED=
    qm start "$vmid"
    made="$made $name"
  done 5<<< "$WIN_HOSTS"
  rm -f "$ISO_DIR/$WIN_ISO"
  trap - EXIT INT TERM HUP
  [ -z "$made" ] || echo "  running:$made. Next: '$0 add-apps'. In 20 minutes, '$0 status' must show sysmon=Running, begun=True, license=1, clock_off_s near 0, a time for work= and, for base-win-02, user=dana"
}

# ---------------------------------------------------------------- add-apps
apps_get() {  # every installer in $STATE/apps, downloaded when it is not there yet, with the checksum above
  local file sha url got
  install -d -m 700 "$STATE" "$STATE/apps"
  while read -r file sha url <&5; do
    got=$(cat "$STATE/apps/$file" 2>/dev/null | sha256sum | cut -c1-64)
    if [ "$got" != "$sha" ]; then   # not there yet, or an older version
      echo "  downloading $file from $(cut -d/ -f3 <<< "$url")"
      curl -fsSL --proto =https --proto-redir =https --max-time 900 -o "$STATE/apps/$file.part" "$url" || { rm -f "$STATE/apps/$file.part"; echo "  $file: the download failed"; return 1; }
      got=$(sha256sum < "$STATE/apps/$file.part" | cut -c1-64)
      if [ "$got" != "$sha" ]; then rm -f "$STATE/apps/$file.part"; echo "  $file: sha256 $got, want $sha (see WIN_APPS in windows/pve-win.sh)"; return 1; fi
      mv "$STATE/apps/$file.part" "$STATE/apps/$file"
    fi
  done 5<<< "$WIN_APPS"
}
apps_iso() {  # the CD: the installers, the install script and the work that uses the programs
  local f
  for f in "$WIN_KIT"/base-win-apps.ps1 "$WIN_KIT"/work-{common,server,desktop}.ps1; do [ -s "$f" ] || { echo "  missing: $f"; return 1; }; done
  rm -f "$ISO_DIR/$APPS_ISO"
  genisoimage -quiet -J -r -V LAB_APPS -o "$ISO_DIR/$APPS_ISO.tmp" "$WIN_KIT"/base-win-apps.ps1 "$WIN_KIT"/work-{common,server,desktop}.ps1 \
    $(awk -v d="$STATE/apps/" '{print d $1}' <<< "$WIN_APPS") && mv "$ISO_DIR/$APPS_ISO.tmp" "$ISO_DIR/$APPS_ISO"
  [ -s "$ISO_DIR/$APPS_ISO" ] || { echo "  no CD with the programs"; return 1; }
}
apps_cd_out() {  # apps_cd_out <vmid>: Windows can need a minute to let go of the drive (2026-12-25), so ask until it is out
  local conf
  for _ in $(seq 12); do
    qm set "$1" --delete "$APPS_DRIVE" >/dev/null 2>&1 || true
    if conf=$(qm config "$1" --current 1 2>/dev/null) && [[ $'\n'$conf != *$'\n'"$APPS_DRIVE:"* ]]; then
      # a new drive joins the boot order by itself
      qm set "$1" --boot order=scsi0 >/dev/null || echo "  VM $1: the boot order was not set back. Later: 'qm set $1 --boot order=scsi0'"
      return 0
    fi
    sleep 10
  done
  echo "  VM $1 still has the CD. Its file stays, or the host could not start again. Later: 'qm set $1 --delete $APPS_DRIVE',"
  echo "  'qm set $1 --boot order=scsi0', and then remove $ISO_DIR/$APPS_ISO"
  return 1
}
apps_undo() {
  local rc=$?
  trap - EXIT INT TERM HUP
  set +e
  rm -f "$ISO_DIR/$APPS_ISO.tmp"
  if [ -n "$APPS_VM" ]; then
    win_identity "$APPS_VM" "$APPS_NAME" || echo "  $APPS_NAME: the volume ID of its CD is not known. Run add-apps again before anything is published"
  fi
  if [ -z "$APPS_VM" ] || apps_cd_out "$APPS_VM"; then rm -f "$ISO_DIR/$APPS_ISO"; fi
  [ "$rc" != 0 ] || rc=1
  exit "$rc"
}
win_apps() {  # win_apps <vmid> <role>: runs the install script from the CD. In plain text: this is logged and published
  qm guest exec "$1" --timeout 2400 -- powershell -NoProfile -NonInteractive -Command \
    "& ((Get-Volume -FileSystemLabel LAB_APPS).DriveLetter + ':\base-win-apps.ps1') -Role $2; exit \$LASTEXITCODE" </dev/null | agent_out
}
add_apps() {  # add_apps [base-win-01|base-win-02]: without a name, every Windows host that is set up
  local vmid name role ip out rc
  if [ -n "${1:-}" ] && ! awk '{print $2}' <<< "$WIN_HOSTS" | grep -x "$1" >/dev/null; then echo "  no such Windows host: $1"; exit 2; fi
  apps_get || exit 1
  while read -r vmid name role ip <&5; do   # every host, also the ones not asked for: a CD still in one needs its file
    if [[ $'\n'$(qm config "$vmid" --current 1 2>/dev/null) == *$'\n'"$APPS_DRIVE:"* ]]; then
      echo "  VM $vmid already has a $APPS_DRIVE. If it is the CD of an earlier run: 'qm set $vmid --delete $APPS_DRIVE' and 'qm set $vmid --boot order=scsi0'"
      exit 1
    fi
  done 5<<< "$WIN_HOSTS"
  trap apps_undo EXIT
  trap 'exit 130' INT TERM HUP
  apps_iso
  while read -r vmid name role ip <&5; do
    [ -z "${1:-}" ] || [ "$1" = "$name" ] || continue
    out=$(win_out "$vmid" state 2>/dev/null || true)
    if [ -z "$out" ] && [[ $(qm status "$vmid" 2>/dev/null) == *running* ]]; then   # still starting, as right after create-win
      win_wait_agent "$vmid" 20 && out=$(win_out "$vmid" state 2>/dev/null || true)
    fi
    if [[ $out != *begun=True* ]]; then echo "  $name is not running as a finished host: make it first with '$0 create-win $name'"; exit 1; fi
    echo "=== programs on $name ($role)"
    APPS_VM=$vmid APPS_NAME=$name
    qm set "$vmid" --"$APPS_DRIVE" "local:iso/$APPS_ISO,media=cdrom" >/dev/null
    sleep 15   # Windows finds the new drive
    win_identity "$vmid" "$name"   # with the volume ID it gave the CD, which is only there now
    rc=0
    out=$(win_apps "$vmid" "$role" | tr -d '\r') || rc=1
    printf '%s\n' "$out"
    if [ "$rc" != 0 ] || [[ $out != *labbase-apps-ok* ]]; then echo "  the programs were not all installed on $name; the host goes on as it is. Run this again after a look"; exit 1; fi
    win_identity "$vmid" "$name"   # once more: by now Windows has surely read the CD
    apps_cd_out "$vmid" || { trap - EXIT INT TERM HUP; exit 1; }
    APPS_VM=
  done 5<<< "$WIN_HOSTS"
  rm -f "$ISO_DIR/$APPS_ISO"
  trap - EXIT INT TERM HUP
  echo "  done; the next round of work uses them"
}

# ---------------------------------------------------------------- status and collect
win_status() {
  local vmid name role ip state
  while read -r vmid name role ip <&5; do
    qm status "$vmid" >/dev/null 2>&1 || continue
    printf '%s %-14s %-6s %s  ' "$vmid" "$name" "$role" "$(qm status "$vmid" | awk '{print $2}')"
    echo "$(win_out "$vmid" list 2>/dev/null | grep -c winsysmon || true) hourly files waiting"
    if state=$(win_state "$vmid" 2>/dev/null); then echo "    $state"; win_check "$name" "$state" || true
    else echo "    no answer"; fi
  done 5<<< "$WIN_HOSTS"
}

win_identity() {  # win_identity <vmid> <name>: what collect.py must scrub; values only ever add up
  local file="$STATE/identity/$2.txt" new
  new=$(win_out "$1" identity | tr -d '\r' | grep -E $'^[a-z_]+\t[^ ]') || { echo "  $2: cannot read its identity"; return 1; }
  install -d -m 700 "$STATE/identity"
  { if [ -f "$file" ]; then cat "$file"; fi; printf '%s\n' "$new"; } | sort -u > "$file.new" && mv "$file.new" "$file"
}

win_slice() {  # win_slice <vmid> <file> <offset> <to>: one piece of it, asked for again when the answer comes too late
  local try
  for try in 1 2 3; do
    if win_out "$1" b64 "$2" "$3" "$SLICE" 2> "$4.why" | tr -d '\r\n' | base64 -d > "$4.slice"; then
      cat "$4.slice" >> "$4"; rm -f "$4.slice" "$4.why"
      return 0
    fi
    [ "$try" = 3 ] || sleep 10
  done
  cat "$4.why" >&2
  rm -f "$4.slice" "$4.why"
  return 1
}
win_pull() {  # win_pull <vmid> <name>: 0 when every waiting file came over and nothing is wrong with the host
  local list f size sha dest off bad=0 state late=$WIN_LATE
  WIN_LATE="$late --late $2"
  list=$(win_out "$1" list | tr -d '\r') || { echo "  $2: no answer"; return 1; }
  # Before the files: a chunk is only as clean as what the scrub knows.
  win_identity "$1" "$2" || return 1
  install -d "$STATE/raw/$2"
  while read -r f size sha <&6; do
    [[ $f =~ ^winsysmon-[0-9]{8}T[0-9]{6}Z\.log\.gz$ && $size =~ ^[0-9]+$ ]] || continue
    dest="$STATE/raw/$2/$f"
    : > "$dest.part"
    for ((off = 0; off < size; off += SLICE)); do
      win_slice "$1" "$f" "$off" "$dest.part" || break
    done
    if [ "$(sha256sum < "$dest.part" | cut -c1-64)" = "$sha" ] && gzip -t "$dest.part" 2>/dev/null; then
      mv "$dest.part" "$dest"
      win_out "$1" rm "$f" || bad=1
    else
      echo "  $2/$f: did not come over whole, left on the host"; rm -f "$dest.part"; bad=1
    fi
  done 6<<< "$list"
  [ "$bad" != 0 ] || WIN_LATE=$late
  if state=$(win_state "$1"); then win_check "$2" "$state" || bad=1; else echo "  $2: no answer about its state"; bad=1; fi
  return "$bad"
}

win_collect() {  # every Windows host that exists; one that fails does not stop the others
  local vmid name role ip rc=0
  while read -r vmid name role ip <&5; do
    qm status "$vmid" >/dev/null 2>&1 || continue
    win_pull "$vmid" "$name" || rc=1
  done 5<<< "$WIN_HOSTS"
  return "$rc"
}
