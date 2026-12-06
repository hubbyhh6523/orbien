#!/usr/bin/env bash
# E2E - 12: HTTP gateway hardening (#6 slice 1)
# - path normalization: //admin, /./admin, /%61dmin, /admin?x=1 reach /admin
# - case-variant /Admin 404s instead of falling through to the open route
# - route Basic auth with per-source lockout (5 wrong, then correct also 401)
# - missing Host and unknown host return the identical fixed 404
# - malformed heads (duplicate Host, CL+TE, >64 headers, oversize) get 400
# - a stalled partial head is cut off at the configured head timeout
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49538
VHOST_PORT=49782
UPSTREAM_PORT=49702

cat >"$RUN_DIR/server-gw.toml" <<EOF
listen      = "127.0.0.1:$SERVER_PORT"
httpGwPort  = $VHOST_PORT
rootDomain  = "test.local"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[limits]
httpHeadTimeoutSecs = 1
EOF

cat >"$RUN_DIR/client-gw.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

# #12: test server uses an ephemeral self-signed cert; no CA/TOFU.
[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name     = "admin"
protocol = "http"
service  = "127.0.0.1:$UPSTREAM_PORT"
domains  = ["demo.test.local"]
locations = ["/admin"]
basicAuthUser = "alice"
basicAuthPassword = "secret"

[[tunnels]]
name     = "open"
protocol = "http"
service  = "127.0.0.1:$UPSTREAM_PORT"
domains  = ["demo.test.local"]
locations = [""]
EOF

start_bg "$LOG_DIR/server-gw.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-gw.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $VHOST_PORT

start_bg "$LOG_DIR/gw-upstream.log" \
  python3 "$script_dir/http_upstream.py" $UPSTREAM_PORT
wait_tcp 127.0.0.1 $UPSTREAM_PORT

start_bg "$LOG_DIR/client-gw.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-gw.toml"

# Poll until the open route is registered.
end=$((SECONDS + 30))
while (( SECONDS < end )); do
  curl -fsS -H 'Host: demo.test.local' \
    http://127.0.0.1:$VHOST_PORT/ >/dev/null 2>&1 && break
  sleep 0.25
done

AUTH="alice:secret"
check_status() { # <expected> <label> <curl args...>
  local expected="$1"; shift
  local label="$1"; shift
  local status
  status="$(curl -sS -o /dev/null -w '%{http_code}' "$@" || true)"
  if [[ "$status" != "$expected" ]]; then
    echo "FAIL: $label: expected $expected, got $status" >&2
    exit 1
  fi
  echo "ok: $label -> $status"
}

# Open route answers at /.
check_status 200 "open route /" \
  -H 'Host: demo.test.local' http://127.0.0.1:$VHOST_PORT/

# Authenticated route: every evasive spelling of /admin reaches it.
for path in /admin //admin /./admin /%61dmin /admin?x=1 /admin/ /admin/x; do
  check_status 200 "auth route $path" -u "$AUTH" \
    -H 'Host: demo.test.local' "http://127.0.0.1:$VHOST_PORT$path"
done

# /admin without auth is 401; wrong auth is 401.
check_status 401 "admin route, no auth" \
  -H 'Host: demo.test.local' http://127.0.0.1:$VHOST_PORT/admin
check_status 401 "admin route, wrong auth" -u "alice:wrong" \
  -H 'Host: demo.test.local' http://127.0.0.1:$VHOST_PORT/admin

# Case variant must 404, never fall through to the open route (which
# would answer 200 at /Admin if it matched).
check_status 404 "case-variant /Admin" -u "$AUTH" \
  -H 'Host: demo.test.local' http://127.0.0.1:$VHOST_PORT/Admin

# Missing Host and unknown host return the identical fixed 404.
no_host="$(curl -sS -H 'Host:' http://127.0.0.1:$VHOST_PORT/ || true)"
unknown="$(curl -sS -H 'Host: unknown.notexist' http://127.0.0.1:$VHOST_PORT/ || true)"
if [[ "$no_host" != "$unknown" ]]; then
  echo "FAIL: missing-Host and unknown-host 404 bodies differ" >&2
  echo "no-host: $no_host" >&2
  echo "unknown: $unknown" >&2
  exit 1
fi
echo "ok: missing-Host 404 == unknown-host 404"

# Raw-head checks via a small Python socket client.
python3 - "$VHOST_PORT" <<'PY'
import socket, sys, time

port = int(sys.argv[1])

def raw(req, wait=2.0):
    s = socket.create_connection(("127.0.0.1", port))
    s.settimeout(wait)
    s.sendall(req)
    out = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            out += chunk
    except socket.timeout:
        pass
    except ConnectionResetError:
        # The gateway closes the socket right after the error
        # response; with a large request still in flight the close
        # can arrive as a RST after the response bytes.
        pass
    s.close()
    return out

def expect_status(label, req, want):
    out = raw(req)
    first = out.split(b"\r\n", 1)[0].decode(errors="replace")
    if not first.startswith(f"HTTP/1.1 {want}"):
        print(f"FAIL: {label}: expected HTTP/1.1 {want}, got {first!r} ({out!r})", file=sys.stderr)
        sys.exit(1)
    print(f"ok: {label} -> {first}")

expect_status("duplicate Host", b"GET / HTTP/1.1\r\nHost: a.example.com\r\nHost: b.example.com\r\n\r\n", 400)
expect_status("CL+TE conflict", b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", 400)
expect_status("too many headers", b"GET / HTTP/1.1\r\nHost: a.example.com\r\n" + b"".join(b"X-Pad-%d: v\r\n" % i for i in range(70)) + b"\r\n", 400)
expect_status("oversize head", b"GET / HTTP/1.1\r\nHost: a.example.com\r\nX-Pad: " + b"A" * 70000 + b"\r\n\r\n", 400)

# A stalled partial head is cut off at the 1s head timeout.
s = socket.create_connection(("127.0.0.1", port))
s.settimeout(5)
s.sendall(b"GET / HTTP/1.1\r\nHost: demo.test.local\r\n")
time.sleep(3)
try:
    data = s.recv(4096)
except socket.timeout:
    print("FAIL: stalled head was not cut off within the timeout", file=sys.stderr)
    sys.exit(1)
if data != b"":
    print(f"FAIL: stalled head got data instead of a close: {data!r}", file=sys.stderr)
    sys.exit(1)
print("ok: stalled partial head cut off at the head timeout")
s.close()
PY

# Route auth lockout, last: five wrong passwords lock the source out,
# and the correct password still fails while locked. (An earlier wrong
# attempt was cleared by a successful login in between, so five fresh
# failures are needed here.)
for _ in 1 2 3 4 5; do
  check_status 401 "admin route, wrong auth (lockout count)" -u "alice:wrong" \
    -H 'Host: demo.test.local' http://127.0.0.1:$VHOST_PORT/admin
done
check_status 401 "admin route, correct auth while locked out" -u "$AUTH" \
  -H 'Host: demo.test.local' http://127.0.0.1:$VHOST_PORT/admin

echo "=== GATEWAY E2E PASS ==="
