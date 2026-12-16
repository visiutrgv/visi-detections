#!/bin/bash
# base-build-01: a build server. Clones local repositories of real open-source
# projects (staged as tarballs; no internet), configures, compiles and tests
# them, and cleans up, as a CI runner would.
set -uo pipefail
. /opt/visi-base/common.sh
case "${1:-round}" in
setup)
  install -d -o ops -g ops /srv/git /home/ops/ci
  for t in /opt/visi-base/sources/*.tar.gz; do
    [ -e "$t" ] || continue
    name=$(basename "$t" .tar.gz)
    [ -d "/srv/git/$name.git" ] && continue
    as_ops "set -e; d=\$(mktemp -d); tar xzf '$t' -C \"\$d\"; cd \"\$d\"/*; git init -q -b main; git add -A
      git -c user.name=ops -c user.email=ops@localhost commit -qm import; git clone -q --bare . /srv/git/$name.git"
  done
  ;;
round)
  repo=$(ls /srv/git | shuf -n 1)
  [ -n "$repo" ] || exit 0
  name=${repo%.git}
  job=$(date +%s)
  as_ops "cd ~/ci && find . -maxdepth 1 -name '$name-*' -type d -exec rm -rf {} + ; git clone -q /srv/git/$repo $name-$job && cd $name-$job || exit 0
    if [ -x configure ]; then ./configure -q --prefix=\$HOME/ci/inst >/dev/null 2>&1 || true; fi
    if [ -f CMakeLists.txt ] && [ ! -f Makefile ]; then cmake -S . -B b >/dev/null 2>&1 && cd b; fi
    timeout 25m make -s -j2 >/dev/null 2>&1 || true
    if [ \$((RANDOM % 3)) = 0 ]; then timeout 15m make -s check >/dev/null 2>&1 || timeout 15m make -s test >/dev/null 2>&1 || true; fi
    git log --oneline | head -1 >/dev/null; du -sh . >/dev/null; find . -name '*.o' | wc -l >/dev/null"
  case $(shuf -i 1-4 -n 1) in
    1) as_ops "cd ~/ci && tar czf artifacts-$job.tgz --exclude='*.o' $name-$job 2>/dev/null; ls -1t ~/ci/artifacts-*.tgz | tail -n +4 | xargs -r rm -f" ;;
    2) as_ops "python3 -m venv ~/ci/venv && ~/ci/venv/bin/python -c 'import sys; print(sys.version)' >/dev/null" ;;
    3) as_ops "cd ~/ci/$name-$job && git status -s | head >/dev/null; git diff --stat >/dev/null" ;;
    *) df -h /home >/dev/null ;;
  esac
  ;;
esac
exit 0
