#!/usr/bin/env bash
set -euo pipefail
# Virtual-patching demo: findings JSON -> -snippet-in rule -> WAF blocks exploit, allows benign.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
TMP="$(mktemp -d)"
BIN="$TMP/waf"
cleanup() { kill "${WPID:-}" "${BPID:-}" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

cat > "$TMP/backend.py" <<'PY'
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b=b'{"ok":true,"path":"'+self.path.encode()+b'"}'
        self.send_response(200); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self,*a): pass
http.server.ThreadingHTTPServer(('127.0.0.1',18090), H).serve_forever()
PY
python3 "$TMP/backend.py" >/tmp/mw-demo-backend.log 2>&1 &
BPID=$!

go build -o "$BIN" ./cmd/waf

# Generate snippet from findings
"$BIN" -snippet-in docs/demo/findings.json > "$TMP/snippet.yaml"

# Build a runnable config with the generated rule
cat > "$TMP/config.yaml" <<YAML
default_mode: enforce
server:
  http_listen: ":18091"
policies:
$(sed '1,3d' "$TMP/snippet.yaml")
routes:
  - host: app.example.com
    path_prefix: /
    mode: enforce
    policies: [snippet-generated]
    upstreams:
      - url: http://127.0.0.1:18090
YAML

"$BIN" -serve -config "$TMP/config.yaml" >/tmp/mw-demo-waf.log 2>&1 &
WPID=$!
sleep 1

echo "== exploit should be blocked =="
code=$(curl -s -o /tmp/vp-body -w '%{http_code}' -H 'Host: app.example.com' "http://127.0.0.1:18091/search?q=1+UNION+ALL+SELECT+password+FROM+users")
echo "status=$code"; test "$code" = "403"

echo "== benign should pass =="
code=$(curl -s -o /tmp/vp-body -w '%{http_code}' -H 'Host: app.example.com' "http://127.0.0.1:18091/search?q=hello+world")
echo "status=$code"; test "$code" = "200"

echo "VIRTUAL PATCH DEMO: PASS"
