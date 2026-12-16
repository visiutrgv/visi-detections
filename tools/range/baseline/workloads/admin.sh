#!/bin/bash
# base-admin-01: an administrator's box. Logs in to the other hosts over SSH
# for routine checks and small changes, keeps notes in git, and takes backups.
set -uo pipefail
. /opt/visi-base/common.sh
HOSTS=$(awk '{print $2}' /etc/visi-base-hosts 2>/dev/null | grep -vx "$(hostname)" || true)
remote() { as_ops "ssh -o BatchMode=yes -o ConnectTimeout=5 ops@$1 '$2'" >/dev/null 2>&1 || true; }
CHECKS=(
  "uptime" "df -h" "free -m" "ps aux --sort=-%cpu | head -15" "systemctl --failed --no-legend"
  "journalctl -p warning -n 50 --no-pager" "sudo ss -tlnp" "ip -br addr" "last -n 10" "who"
  "sudo tail -n 30 /var/log/syslog" "ls -la /var/log" "sudo du -sh /var/lib /var/log /var/cache"
  "cat /etc/os-release" "uname -a" "sudo crontab -l" "systemctl list-timers --no-pager"
  "sudo find /tmp -mtime +2 -type f" "getent passwd" "dpkg -l" "top -bn1"
  "systemctl status nginx --no-pager" "systemctl status postgresql --no-pager" "id"
)
case "${1:-round}" in
setup)
  install -d -o ops -g ops /home/ops/notes /home/ops/backups
  as_ops "cd ~/notes && git init -q 2>/dev/null; git config user.name ops; git config user.email ops@localhost"
  ;;
round)
  for h in $(pick 2 $HOSTS); do
    for _ in $(seq "$(shuf -i 2-6 -n 1)"); do
      remote "$h" "${CHECKS[$((RANDOM % ${#CHECKS[@]}))]}"
      pause 1 5
    done
  done
  case $(shuf -i 1-8 -n 1) in
    1) as_ops "cd ~/notes && date >> log.md && echo 'checked hosts' >> log.md && git add -A && git commit -qm 'notes'" ;;
    2) h=$(pick 1 $HOSTS); as_ops "mkdir -p ~/backups/$h && rsync -a -e 'ssh -o BatchMode=yes' ops@$h:/etc/hostname ops@$h:/etc/os-release ~/backups/$h/" ;;
    3) as_ops "tar czf ~/backups/notes-\$(date +%u).tgz -C ~ notes" ;;
    4) u=tmpuser$((RANDOM % 5)); if id "$u" >/dev/null 2>&1; then userdel -r "$u" 2>/dev/null; else useradd -m "$u"; fi ;;
    5) h=$(pick 1 $HOSTS); remote "$h" "sudo systemctl restart cron" ;;
    6) as_ops "seq 1 50 | sed 's/^/line /' > ~/notes/scratch.txt; sed -i 's/line 3\$/line three/' ~/notes/scratch.txt; grep -c line ~/notes/scratch.txt" ;;
    7) for h in $HOSTS; do ping -c 2 -W 1 "$h" >/dev/null 2>&1; curl -s -o /dev/null "http://$h/" || true; done ;;
    *) as_ops "vim -es -c '%s/foo/bar/ge' -c 'wq' ~/notes/scratch.txt" ;;
  esac
  ;;
esac
exit 0
