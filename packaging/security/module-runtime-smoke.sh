#!/bin/sh
# Run only inside a network-isolated disposable candidate container.
set -eu
work=$(mktemp -d)
nginx_pid=
cleanup() { [ -z "$nginx_pid" ] || kill "$nginx_pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT HUP INT TERM
chmod 755 "$work"
cat > "$work/probe.js" <<'JS'
function handle(r) { r.return(200, 'njs-ok'); }
export default { handle };
JS
cat > "$work/nginx.conf" <<CONF
include /etc/nginx/modules-enabled/*.conf;
pid $work/nginx.pid;
error_log stderr;
events {}
http {
 access_log off;
 js_import probe from $work/probe.js;
 server {
  listen 127.0.0.1:18083;
  location /njs { js_content probe.handle; }
  location /perl { perl 'sub { my \$r = shift; \$r->send_http_header("text/plain"); \$r->print("perl-ok"); return 0; }'; }
  location /lua { content_by_lua_block { ngx.print(jit and 'luajit-ok' or 'not-luajit') } }
 }
}
stream { server { listen 127.0.0.1:18084; return "stream-ok"; } }
CONF
nginx -t -c "$work/nginx.conf"
nginx -c "$work/nginx.conf" -g 'daemon off;' &
nginx_pid=$!
python3 - <<'PY'
import socket,time,urllib.request
for attempt in range(50):
 try:
  with urllib.request.urlopen('http://127.0.0.1:18083/njs',timeout=1) as r: assert r.read()==b'njs-ok'
  break
 except OSError:
  if attempt==49: raise
  time.sleep(.1)
for path,body in [('perl',b'perl-ok'),('lua',b'luajit-ok')]:
 with urllib.request.urlopen('http://127.0.0.1:18083/'+path,timeout=3) as r: assert r.status==200 and r.read()==body,path
with socket.create_connection(('127.0.0.1',18084),timeout=3) as s:
 data=b''
 while chunk:=s.recv(1024): data+=chunk
 assert data==b'stream-ok',data
print('PASS: real njs, embedded Perl, LuaJIT HTTP handlers and stream response')
PY
