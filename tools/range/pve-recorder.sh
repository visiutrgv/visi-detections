#!/bin/bash
# VISI's recording VM on Proxmox. Runs on the pve host as root.
#
#   pve-recorder.sh create   clone the Debian 13 template, provision it with
#                            recorder-setup.sh (offline, through the Detection
#                            Lab LXC), and take the `clean` snapshot
#   pve-recorder.sh start    roll back to `clean` and boot (before a recording)
#   pve-recorder.sh stop     power off and roll back to `clean` (after one)
#
# The VM sits on `rangenet` (10.66.0.0/24): no internet, never routed. It is
# reached only from the lab LXC (CT 170), with the lab's range key. Other
# setups: any disposable Debian 13 VM provisioned with recorder-setup.sh works.

set -euo pipefail
VMID=${VMID:-179}
TEMPLATE=${TEMPLATE:-9001}
IP=${IP:-10.66.0.179}
LAB=${LAB:-170}
KEY=/opt/visi-detect/secrets/driver/range_key
HERE=$(cd "$(dirname "$0")" && pwd)
SSH="ssh -i $KEY -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 labrunner@$IP"
PKGS="sysmonforlinux sysinternalsebpf auditd rsyslog psmisc procps curl wget python3 cron iptables"

lab() { pct exec "$LAB" -- "$@"; }
wait_ssh() {
  for _ in $(seq 60); do lab sh -c "$SSH true" 2>/dev/null && return 0; sleep 5; done
  echo "  no SSH to $IP"; exit 1
}

create() {
  if qm listsnapshot "$VMID" 2>/dev/null | grep -q ' clean '; then echo "  VM $VMID already has a clean snapshot"; return; fi
  if ! qm status "$VMID" >/dev/null 2>&1; then
    echo "=== clone template $TEMPLATE to VM $VMID"
    qm clone "$TEMPLATE" "$VMID" --name visi-detect-recorder --full 1 >/dev/null
    qm set "$VMID" --net0 virtio,bridge=rangenet,firewall=0 --ipconfig0 "ip=$IP/24" --nameserver 127.0.0.1 \
      --ciuser labrunner --sshkeys /root/visi-detect-range.pub --ciupgrade 0 --onboot 0 --tags visi,detect \
      --description "VISI detections recorder: Sysmon for Linux and auditd. Rolled back to 'clean' after every recording. No internet." >/dev/null
  fi
  qm status "$VMID" | grep -q running || qm start "$VMID"
  echo "  waiting for SSH on $IP"; wait_ssh

  echo "=== packages (downloaded in the lab LXC, which has internet; the VM has none)"
  lab sh -c "$SSH 'cat /var/lib/dpkg/status'" > /tmp/recorder.status
  pct push "$LAB" /tmp/recorder.status /tmp/recorder.status
  lab sh -c "rm -rf /tmp/recorder-debs && install -d /tmp/recorder-debs && docker run --rm -v /tmp/recorder-debs:/out -v /tmp/recorder.status:/box-status:ro debian:trixie bash -c '
    set -e; export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq curl gpg ca-certificates >/dev/null
    curl -fsSL https://packages.microsoft.com/keys/microsoft-2025.asc | gpg --dearmor -o /usr/share/keyrings/microsoft.gpg
    echo \"deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft.gpg] https://packages.microsoft.com/debian/13/prod trixie main\" > /etc/apt/sources.list.d/microsoft.list
    apt-get update -qq
    apt-get install -y -qq --download-only --no-install-recommends -o Dir::State::status=/box-status $PKGS >/dev/null
    cp /var/cache/apt/archives/*.deb /out/ 2>/dev/null || true'"
  echo "  $(lab sh -c 'ls /tmp/recorder-debs/*.deb | wc -l') packages"

  echo "=== provision"
  pct push "$LAB" "$HERE/recorder-setup.sh" /tmp/recorder-setup.sh
  lab sh -c "$SSH 'rm -rf /tmp/visi-rec && mkdir -p /tmp/visi-rec/debs'"
  lab sh -c "tar cf - -C /tmp recorder-setup.sh -C /tmp/recorder-debs . | $SSH 'tar xf - -C /tmp/visi-rec && mv /tmp/visi-rec/*.deb /tmp/visi-rec/debs/'"
  lab sh -c "$SSH 'sudo -n bash /tmp/visi-rec/recorder-setup.sh'"
  lab sh -c "rm -rf /tmp/recorder-debs /tmp/recorder-setup.sh /tmp/recorder.status"
  rm -f /tmp/recorder.status

  qm shutdown "$VMID" --timeout 120
  qm snapshot "$VMID" clean --description "VISI detections recorder: the state every recording starts from"
  echo "  VM $VMID ready, stopped at snapshot clean"
}

start() {
  qm status "$VMID" | grep -q running && qm stop "$VMID"
  qm rollback "$VMID" clean
  qm start "$VMID"
  wait_ssh
  echo "  VM $VMID up on $IP"
}

stop() {
  qm status "$VMID" | grep -q running && qm stop "$VMID"
  qm rollback "$VMID" clean
  echo "  VM $VMID stopped at clean"
}

case "${1:-}" in
  create) create ;;
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 create | start | stop"; exit 2 ;;
esac
