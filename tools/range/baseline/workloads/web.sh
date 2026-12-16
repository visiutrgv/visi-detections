#!/bin/bash
# base-web-01: nginx in front of a small Python API backed by PostgreSQL, the
# traffic it gets, and the upkeep a web host does.
set -uo pipefail
. /opt/visi-base/common.sh
case "${1:-round}" in
setup)
  install -d /srv/app /var/www/site/docs
  for i in $(seq 1 40); do
    printf '<h1>Page %s</h1><p>%s</p>\n' "$i" "$(head -c 300 /dev/urandom | base64 -w0)" > "/var/www/site/docs/p$i.html"
  done
  echo '<h1>Inventory</h1>' > /var/www/site/index.html
  cat > /srv/app/app.py <<'PY'
import json, http.server, subprocess, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.urlparse(self.path)
        if q.path == "/api/items":
            out = subprocess.run(["psql", "-At", "-c", "select id, name, qty from items order by id desc limit 50"],
                                 capture_output=True, text=True).stdout
            body = json.dumps([l.split("|") for l in out.splitlines()]).encode()
        elif q.path == "/api/health":
            body = b'{"ok": true}'
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8081), H).serve_forever()
PY
  id app >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /srv/app app
  systemctl enable --now postgresql >/dev/null 2>&1
  sudo -u postgres psql -qc "do \$\$ begin if not exists (select from pg_roles where rolname='app') then create role app login; end if; end \$\$;"
  sudo -u postgres psql -qtc "select 1 from pg_database where datname='app'" | grep -q 1 || sudo -u postgres createdb -O app app
  sudo -u app psql -q -d app -c "create table if not exists items (id serial primary key, name text, qty int)"
  cat > /etc/systemd/system/app.service <<'SVC'
[Unit]
Description=Inventory API
After=postgresql.service
[Service]
User=app
Environment=PGDATABASE=app
ExecStart=/usr/bin/python3 /srv/app/app.py
Restart=always
[Install]
WantedBy=multi-user.target
SVC
  cat > /etc/nginx/sites-available/default <<'NGX'
server {
  listen 80 default_server;
  root /var/www/site;
  location /api/ { proxy_pass http://127.0.0.1:8081; }
}
NGX
  systemctl daemon-reload
  systemctl enable --now app nginx >/dev/null 2>&1
  systemctl reload nginx
  echo "15 3 * * * postgres pg_dump app | gzip > /var/backups/app-\$(date +\%u).sql.gz" > /etc/cron.d/app-backup
  ;;
round)
  for _ in $(seq "$(shuf -i 20-80 -n 1)"); do
    curl -s -o /dev/null "http://localhost/$(pick 1 "docs/p$(shuf -i 1-40 -n 1).html" api/items api/health index.html missing.html)"
  done
  case $(shuf -i 1-6 -n 1) in
    1) sudo -u app psql -q -d app -c "insert into items (name, qty) values ('item-$RANDOM', $RANDOM)" ;;
    2) sudo -u app psql -q -d app -c "update items set qty = qty + 1 where id % 7 = $((RANDOM % 7))" ;;
    3) sudo -u postgres vacuumdb -q --analyze app ;;
    4) nginx -t -q && systemctl reload nginx ;;
    5) tar czf "/var/backups/site-$(date +%H).tgz" -C /var/www site 2>/dev/null ;;
    6) logrotate -f /etc/logrotate.d/nginx 2>/dev/null ;;
  esac
  ;;
esac
exit 0
