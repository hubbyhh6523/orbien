#!/usr/bin/env bash
# E2E - 15: traffic accounting (#5)
# - bytes of a still-open connection are visible in the API counters
# - after close, cumulative totals equal the known payload, per
#   tunnel and server-wide, in the API and in /metrics
# - /metrics families are contiguous
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49560
DASHBOARD_PORT=49561
CLIENT_ECHO_LOCAL=49562
CLIENT_ECHO_REMOTE=49563
DB_USER="${DASHBOARD_USER:-admin}"
DB_PASS="${DASHBOARD_PASSWORD:-e2e-acct-pass-15}"

cat >"$RUN_DIR/server-accounting.toml" <<EOF
listen = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[dashboard]
addr     = "127.0.0.1"
port     = $DASHBOARD_PORT
user     = "$DB_USER"
password = "$DB_PASS"
EOF

cat >"$RUN_DIR/client-accounting.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

# #12: test server uses an ephemeral self-signed cert; no CA/TOFU.
[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name        = "acct-e2e"
protocol    = "tcp"
service     = "127.0.0.1:$CLIENT_ECHO_LOCAL"
remotePort  = $CLIENT_ECHO_REMOTE
EOF

start_bg "$LOG_DIR/server-accounting.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-accounting.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $DASHBOARD_PORT

start_bg "$LOG_DIR/accounting-upstream.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $CLIENT_ECHO_LOCAL
wait_tcp 127.0.0.1 $CLIENT_ECHO_LOCAL

start_bg "$LOG_DIR/client-accounting.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-accounting.toml"

# NOTE: no wait_tcp on the remote port here — even an empty probe
# connection would count toward connectionsTotal. The checker waits
# for the tunnel to appear in the dashboard API instead.
DASHBOARD_USER="$DB_USER" DASHBOARD_PASSWORD="$DB_PASS" \
  python3 "$script_dir/accounting_check.py" \
    "http://127.0.0.1:$DASHBOARD_PORT" 127.0.0.1 $CLIENT_ECHO_REMOTE acct-e2e
echo "=== ACCOUNTING E2E PASS ==="
