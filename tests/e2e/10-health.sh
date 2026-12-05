#!/usr/bin/env bash
# E2E - 10: tunnel health check (issue #4, slice 1)
# A client probes its local backends (TCP connect) and reports state
# changes to the server. While a backend is unhealthy the server
# refuses new visitor connections (HTTP: 503, TCP: connection closed)
# and the dashboard API reports health=unhealthy; when the backend
# recovers the tunnel becomes healthy again. A disconnected client's
# tunnels stay listed with health=offline.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49547
DASHBOARD_PORT=49548
VHOST_PORT=49781
UPSTREAM_PORT=49701
ECHO_LOCAL=49620
TCP_REMOTE=49623

DB_USER="admin"
DB_PASS="dash-e2e-health-7c21"
COOKIE_JAR="$RUN_DIR/health-cookies.txt"
CLIENT_TOML="$RUN_DIR/client-health.toml"
CLIENT_LOG="$LOG_DIR/client-health.log"

# Poll a command until it exits 0 (or timeout). The command is a
# single string evaluated in this shell, so it may call the helpers
# above; a function name alone also works.
poll_until() {
  local timeout="$1"; shift
  local end=$((SECONDS + timeout))
  while (( SECONDS < end )); do
    if eval "$*"; then return 0; fi
    sleep 0.5
  done
  echo "[poll_until] timeout: $*" >&2
  return 1
}

# Health of one tunnel from the dashboard API (empty when absent).
tunnel_health() {
  local name="$1"
  curl -fsS -b "$COOKIE_JAR" \
    "http://127.0.0.1:$DASHBOARD_PORT/api/v1/tunnels" 2>/dev/null |
    python3 -c "import json,sys; d=json.load(sys.stdin)['data']; items=d['items'] if isinstance(d, dict) else d; print(next((t.get('health','') for t in items if t.get('name')=='$name'), ''))"
}

# HTTP status of the vhost route (000 on connection error).
vhost_status() {
  curl -sS -o /dev/null -w '%{http_code}' \
    -H 'Host: demo.test.local' \
    "http://127.0.0.1:$VHOST_PORT/" 2>/dev/null || true
}

# TCP gate probe: connect to the tunnel's remote port, send a byte and
# read once. Returns 0 only when the server closed the connection
# without echoing (the gate fired); 1 when data came back (healthy)
# or the connection failed outright.
tcp_gate_closed() {
  python3 - 127.0.0.1 "$TCP_REMOTE" <<'PYEOF'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    with socket.create_connection((host, port), timeout=5) as c:
        c.sendall(b"ping")
        data = c.recv(64)
        sys.exit(0 if data == b"" else 1)
except OSError:
    sys.exit(1)
PYEOF
}

cat >"$RUN_DIR/server-health.toml" <<EOF
listen      = "127.0.0.1:$SERVER_PORT"
httpGwPort  = $VHOST_PORT
rootDomain  = "test.local"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[dashboard]
addr     = "127.0.0.1"
port     = $DASHBOARD_PORT
user     = "$DB_USER"
password = "$DB_PASS"
EOF

cat >"$CLIENT_TOML" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

# #12: test server uses an ephemeral self-signed cert; no CA/TOFU.
[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name     = "web"
protocol = "http"
service  = "127.0.0.1:$UPSTREAM_PORT"
domains  = ["demo.test.local"]
healthCheck = { intervalSecs = 2, timeoutSecs = 1, unhealthyThreshold = 2, healthyThreshold = 2 }

[[tunnels]]
name        = "tcp"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_LOCAL"
remotePort  = $TCP_REMOTE
healthCheck = { intervalSecs = 2, timeoutSecs = 1, unhealthyThreshold = 2, healthyThreshold = 2 }
EOF

start_bg "$LOG_DIR/server-health.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-health.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $VHOST_PORT
wait_tcp 127.0.0.1 $DASHBOARD_PORT

http_pid="$(start_bg "$LOG_DIR/http-upstream-health.log" \
  python3 "$script_dir/http_upstream.py" $UPSTREAM_PORT)"
wait_tcp 127.0.0.1 $UPSTREAM_PORT
echo_pid="$(start_bg "$LOG_DIR/echo-health.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_LOCAL)"
wait_tcp 127.0.0.1 $ECHO_LOCAL

client_pid="$(start_bg "$CLIENT_LOG" \
  "$BIN_DIR/orbien" -c "$CLIENT_TOML")"

# 1. Baseline: both tunnels work and report healthy.
end=$((SECONDS + 30))
while (( SECONDS < end )); do
  body="$(curl -fsS -H 'Host: demo.test.local' \
    http://127.0.0.1:$VHOST_PORT/ 2>/dev/null)" && break
  sleep 0.25
done
echo "$body" | grep -Fx 'orbien-http-ok'
python3 "$script_dir/tcp_check.py" 127.0.0.1 $TCP_REMOTE

curl -fsS -c "$COOKIE_JAR" -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"$DB_USER\",\"password\":\"$DB_PASS\"}" \
  "http://127.0.0.1:$DASHBOARD_PORT/api/v1/auth/login" >/dev/null

poll_until 30 '[[ $(tunnel_health web) == healthy ]]'
poll_until 30 '[[ $(tunnel_health tcp) == healthy ]]'

# 2. Kill both backends: HTTP must fail fast with 503, TCP must be
# closed without echo, and the API must report unhealthy.
kill "$http_pid" "$echo_pid" 2>/dev/null || true
wait "$http_pid" 2>/dev/null || true
wait "$echo_pid" 2>/dev/null || true

poll_until 30 '[[ $(vhost_status) == 503 ]]'
poll_until 30 tcp_gate_closed
poll_until 30 '[[ $(tunnel_health web) == unhealthy ]]'
poll_until 30 '[[ $(tunnel_health tcp) == unhealthy ]]'

# 3. Backends recover: routes work again and health returns to healthy.
http_pid="$(start_bg "$LOG_DIR/http-upstream-health2.log" \
  python3 "$script_dir/http_upstream.py" $UPSTREAM_PORT)"
wait_tcp 127.0.0.1 $UPSTREAM_PORT
echo_pid="$(start_bg "$LOG_DIR/echo-health2.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_LOCAL)"
wait_tcp 127.0.0.1 $ECHO_LOCAL

poll_until 30 '[[ $(vhost_status) == 200 ]]'
python3 "$script_dir/tcp_check.py" 127.0.0.1 $TCP_REMOTE
poll_until 30 '[[ $(tunnel_health web) == healthy ]]'
poll_until 30 '[[ $(tunnel_health tcp) == healthy ]]'

# 4. Client disconnects: its tunnels stay listed as offline.
kill "$client_pid" 2>/dev/null || true
wait "$client_pid" 2>/dev/null || true
poll_until 30 '[[ $(tunnel_health web) == offline ]]'
poll_until 30 '[[ $(tunnel_health tcp) == offline ]]'

# 5. Config validation: healthCheck on a udp tunnel, and a timeout
# that is not below the interval, must both be rejected at load.
cat >"$RUN_DIR/client-health-bad-udp.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[[tunnels]]
name        = "dns"
protocol    = "udp"
service     = "127.0.0.1:53"
remotePort  = 49624
healthCheck = { intervalSecs = 5 }
EOF
if "$BIN_DIR/orbien" --check-config -c "$RUN_DIR/client-health-bad-udp.toml" \
    >"$LOG_DIR/check-bad-udp.log" 2>&1; then
  echo "FAIL: udp healthCheck was accepted" >&2
  exit 1
fi
grep -q "healthCheck" "$LOG_DIR/check-bad-udp.log"

cat >"$RUN_DIR/client-health-bad-timeout.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[[tunnels]]
name        = "web"
protocol    = "tcp"
service     = "127.0.0.1:$UPSTREAM_PORT"
remotePort  = 49625
healthCheck = { intervalSecs = 5, timeoutSecs = 5 }
EOF
if "$BIN_DIR/orbien" --check-config -c "$RUN_DIR/client-health-bad-timeout.toml" \
    >"$LOG_DIR/check-bad-timeout.log" 2>&1; then
  echo "FAIL: timeoutSecs >= intervalSecs was accepted" >&2
  exit 1
fi
grep -q "timeoutSecs" "$LOG_DIR/check-bad-timeout.log"

# The good config still passes the check.
"$BIN_DIR/orbien" --check-config -c "$CLIENT_TOML" >/dev/null

echo "=== HEALTH E2E PASS ==="
