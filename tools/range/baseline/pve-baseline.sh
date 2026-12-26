#!/bin/bash
# VISI's benign-baseline hosts on Proxmox. Runs on the pve host as root.
#
#   pve-baseline.sh create    clone the Debian 13 template three times, provision
#                             each as a recorder (../recorder-setup.sh) plus a role
#                             (baseline-setup.sh), and start them for good
#   pve-baseline.sh create-win [base-win-01|base-win-02]
#                             the two Windows hosts (windows/pve-win.sh): clones of
#                             the Windows Server 2025 and Windows 11 templates
#   pve-baseline.sh add-apps [base-win-01|base-win-02]
#                             7-Zip, Chrome, LibreOffice and Zoom on the Windows
#                             hosts, from a CD: they still get no internet
#   pve-baseline.sh status    VM state and the hourly files waiting on each host
#   pve-baseline.sh collect   pull the hourly files, then build day chunks
#                             (collect.py) in /var/lib/visi-baseline/
#
# The hosts sit on `rangenet` (10.66.0.0/24): no internet, never routed. The Linux
# ones are reached only from the lab LXC (CT 170) with the lab's range key, like the
# recorder (VM 179), the Windows ones only through the QEMU guest agent. They run all the time; nothing on them is an attack.

set -euo pipefail
TEMPLATE=${TEMPLATE:-9001}
LAB=${LAB:-170}
KEY=/opt/visi-detect/secrets/driver/range_key
HERE=$(cd "$(dirname "$0")" && pwd)
STATE=${STATE:-/var/lib/visi-baseline}
# vmid name role ip
HOSTS="175 base-web-01 web 10.66.0.175
176 base-build-01 build 10.66.0.176
177 base-admin-01 admin 10.66.0.177"
PKGS="sysmonforlinux sysinternalsebpf auditd rsyslog psmisc procps curl wget python3 cron iptables
nginx postgresql postgresql-client build-essential git make cmake autoconf automake libtool pkg-config
python3-venv rsync vim-nox jq lsof strace iputils-ping openssh-client"
# Real open-source projects the build host compiles (fetched once in the lab LXC).
SOURCES="https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-1.7.1.tar.gz
https://www.lua.org/ftp/lua-5.4.7.tar.gz
https://zlib.net/fossils/zlib-1.3.1.tar.gz
https://www.sqlite.org/2024/sqlite-autoconf-3460100.tar.gz
https://github.com/libexpat/libexpat/releases/download/R_2_6_4/expat-2.6.4.tar.gz"
. "$HERE/windows/pve-win.sh"

ssh_to() { echo "ssh -i $KEY -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 labrunner@$1"; }
lab() { pct exec "$LAB" -- "$@"; }
on() { local ip=$1; shift; lab sh -c "$(ssh_to "$ip") $(printf '%q ' "$@")"; }
wait_ssh() {
  for _ in $(seq 60); do lab sh -c "$(ssh_to "$1") 'exit 0'" 2>/dev/null && return 0; sleep 5; done
  echo "  no SSH to $1"; exit 1
}

create() {
  install -d -m 700 "$STATE"
  [ -f "$STATE/ops_key" ] || ssh-keygen -q -t ed25519 -N '' -C ops@visi-base -f "$STATE/ops_key"
  echo "$HOSTS" | awk '{print $4, $2}' > "$STATE/hosts.txt"

  echo "=== packages and sources (downloaded in the lab LXC, which has internet; the hosts have none)"
  lab sh -c "rm -rf /tmp/base-debs /tmp/base-src && install -d /tmp/base-debs /tmp/base-src && docker run --rm -v /tmp/base-debs:/out -v /tmp/base-src:/src debian:trixie bash -c '
    set -e; export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq curl gpg ca-certificates >/dev/null
    curl -fsSL https://packages.microsoft.com/keys/microsoft-2025.asc | gpg --dearmor -o /usr/share/keyrings/microsoft.gpg
    echo \"deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft.gpg] https://packages.microsoft.com/debian/13/prod trixie main\" > /etc/apt/sources.list.d/microsoft.list
    apt-get update -qq
    : > /tmp/empty-status
    apt-get install -y -qq --download-only --no-install-recommends -o Dir::State::status=/tmp/empty-status $(echo $PKGS) >/dev/null
    cp /var/cache/apt/archives/*.deb /out/
    cd /src && for u in $(echo $SOURCES); do curl -fsSLO \"\$u\"; done'"
  echo "  $(lab sh -c 'ls /tmp/base-debs/*.deb | wc -l') packages, $(lab sh -c 'ls /tmp/base-src | wc -l') source tarballs"
  pct push "$LAB" "$STATE/ops_key" /tmp/base-ops_key
  pct push "$LAB" "$STATE/ops_key.pub" /tmp/base-ops_key.pub
  pct push "$LAB" "$STATE/hosts.txt" /tmp/base-hosts.txt
  tar cf /tmp/base-kit.tar -C "$HERE" baseline-setup.sh workloads -C "$HERE/.." recorder-setup.sh
  pct push "$LAB" /tmp/base-kit.tar /tmp/base-kit.tar

  while read -r vmid name role ip <&3; do
    if ! qm status "$vmid" >/dev/null 2>&1; then
      echo "=== clone template $TEMPLATE to VM $vmid ($name)"
      qm clone "$TEMPLATE" "$vmid" --name "$name" --full 1 >/dev/null
      qm set "$vmid" --memory 1536 --cores 2 --net0 virtio,bridge=rangenet,firewall=0 --ipconfig0 "ip=$ip/24" \
        --nameserver 127.0.0.1 --ciuser labrunner --sshkeys /root/visi-detect-range.pub --ciupgrade 0 --onboot 1 \
        --tags visi,detect,baseline \
        --description "VISI benign baseline ($role): ordinary work around the clock, logged with Sysmon for Linux and auditd. No internet. tools/range/baseline in visi-detections." >/dev/null
      qm resize "$vmid" scsi0 24G >/dev/null
    fi
    qm status "$vmid" | grep -q running || qm start "$vmid"
    echo "  waiting for SSH on $ip"; wait_ssh "$ip"
    echo "=== provision $name ($role)"
    lab sh -c "$(ssh_to "$ip") 'rm -rf /tmp/visi-base && mkdir -p /tmp/visi-base/debs /tmp/visi-base/sources'"
    lab sh -c "cd /tmp && tar cf - -C /tmp/base-debs . | $(ssh_to "$ip") 'tar xf - -C /tmp/visi-base/debs'"
    lab sh -c "tar cf - -C /tmp/base-src . | $(ssh_to "$ip") 'tar xf - -C /tmp/visi-base/sources'"
    lab sh -c "cat /tmp/base-kit.tar | $(ssh_to "$ip") 'tar xf - -C /tmp/visi-base'"
    lab sh -c "cat /tmp/base-ops_key | $(ssh_to "$ip") 'cat > /tmp/visi-base/ops_key'"
    lab sh -c "cat /tmp/base-ops_key.pub | $(ssh_to "$ip") 'cat > /tmp/visi-base/ops_key.pub'"
    lab sh -c "cat /tmp/base-hosts.txt | $(ssh_to "$ip") 'cat > /tmp/visi-base/hosts.txt'"
    # recorder-setup.sh deletes its own folder when done, so it runs from rec/ with a link to the packages.
    lab sh -c "$(ssh_to "$ip") 'mkdir -p /tmp/visi-base/rec && mv /tmp/visi-base/recorder-setup.sh /tmp/visi-base/rec/ && ln -sfn /tmp/visi-base/debs /tmp/visi-base/rec/debs && sudo -n bash /tmp/visi-base/rec/recorder-setup.sh'"
    lab sh -c "$(ssh_to "$ip") 'sudo -n hostnamectl set-hostname $name; sudo -n bash /tmp/visi-base/baseline-setup.sh $role && sudo -n rm -rf /tmp/visi-base'"
  done 3<<< "$HOSTS"
  lab sh -c "rm -rf /tmp/base-debs /tmp/base-src /tmp/base-kit.tar /tmp/base-ops_key /tmp/base-ops_key.pub /tmp/base-hosts.txt"
  rm -f /tmp/base-kit.tar
  echo "  baseline hosts running; collect with: $0 collect"
}

status() {
  while read -r vmid name role ip <&3; do
    printf '%s %-14s %-6s %s  ' "$vmid" "$name" "$role" "$(qm status "$vmid" 2>/dev/null | awk '{print $2}')"
    echo "$(on "$ip" sudo -n /usr/local/sbin/visi-base-out list 2>/dev/null </dev/null | wc -l) hourly files waiting"
  done 3<<< "$HOSTS"
  win_status
}

collect() {
  local win=0
  install -d -m 700 "$STATE/raw"
  while read -r vmid name role ip <&3; do
    install -d "$STATE/raw/$name"
    for f in $(on "$ip" sudo -n /usr/local/sbin/visi-base-out list </dev/null); do
      dest="$STATE/raw/$name/$f"
      on "$ip" sudo -n /usr/local/sbin/visi-base-out cat "$f" < /dev/null > "$dest.part"
      if gzip -t "$dest.part" 2>/dev/null; then
        mv "$dest.part" "$dest"
        on "$ip" sudo -n /usr/local/sbin/visi-base-out rm "$f" < /dev/null
      else
        echo "  $name/$f: bad gzip, left on the host"; rm -f "$dest.part"
      fi
    done
  done 3<<< "$HOSTS"
  # A Windows host that does not answer never holds back the other hosts' chunks; the run still ends in an error.
  win_collect || win=1
  python3 "$HERE/collect.py" --state "$STATE" --hosts "$STATE/hosts.txt" $WIN_LATE
  return "$win"
}

case "${1:-}" in
  create) create ;;
  create-win) create_win "${2:-}" ;;
  add-apps) add_apps "${2:-}" ;;
  status) status ;;
  collect) collect ;;
  *) echo "usage: $0 create | create-win [host] | add-apps [host] | status | collect"; exit 2 ;;
esac
