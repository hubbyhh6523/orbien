#!/usr/bin/env bash
# E2E - 16: operator-side rate limiting (#5 slice 2)
# - global 8 Mbps cap binds even when the client asks for no limit, or
#   for a 100 Mbps server-side limit; a per-token 4 Mbps cap binds
#   tighter than the global 8 Mbps (echo rate is half the cap: the
#   limiter bucket is shared by both directions of a connection)
# - maxConnections: TCP 2 -> 3rd connection refused; HTTP 1 -> 2nd
#   concurrent request gets 503; TCPMUX 1 -> 2nd connection closes
#   silently; a freed slot admits a new connection again
# - per-token counting: /api/v1/system/tokens active_conns is 1 while
#   a connection of that token lives, 0 after it closes
# - regressions: 01-tcp.sh, 15-accounting.sh
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49570
DASHBOARD_PORT=49571
ECHO_LOCAL=49572
TCP_OP_REMOTE=49573
TCP_100_REMOTE=49574
TCP_MAX2_REMOTE=49575
TCP_TOKEN_REMOTE=49576
HTTP_UPSTREAM=49577
HTTP_GW_PORT=49578
MUX_PORT=49579
MUX_ECHO_LOCAL=49580
DB_USER="${DASHBOARD_USER:-admin}"
DB_PASS="${DASHBOARD_PASSWORD:-e2e-op-pass-16}"
CAPPED_TOKEN="e2e-capped-token"

cat >"$RUN_DIR/server-operator-limits.toml" <<EOF
listen = "127.0.0.1:$SERVER_PORT"
httpGwPort = $HTTP_GW_PORT
rootDomain = "test.local"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[[auth.token_policies]]
token = "$E2E_TOKEN"

[[auth.token_policies]]
token = "$CAPPED_TOKEN"
maxBandwidthMbps = 4
maxConnectionsPerTunnel = 1

[dashboard]
addr     = "127.0.0.1"
port     = $DASHBOARD_PORT
user     = "$DB_USER"
password = "$DB_PASS"

[limits]
maxBandwidthMbps = 8
EOF

cat >"$RUN_DIR/client-operator-limits.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

# #12: test server uses an ephemeral self-signed cert; no CA/TOFU.
[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name        = "tcp-op"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_LOCAL"
remotePort  = $TCP_OP_REMOTE

[[tunnels]]
name        = "tcp-100"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_LOCAL"
remotePort  = $TCP_100_REMOTE
transport.bandwidth = 100
transport.bandwidthLimitSide = "server"

[[tunnels]]
name        = "tcp-max2"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_LOCAL"
remotePort  = $TCP_MAX2_REMOTE
maxConnections = 2

[[tunnels]]
name        = "http-max1"
protocol    = "http"
service     = "127.0.0.1:$HTTP_UPSTREAM"
domains     = ["op.test.local"]
maxConnections = 1

[[tunnels]]
name        = "mux-max1"
protocol    = "tcpmux"
service     = "127.0.0.1:$MUX_ECHO_LOCAL"
remotePort  = $MUX_PORT
maxConnections = 1
EOF

cat >"$RUN_DIR/client-operator-limits-capped.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$CAPPED_TOKEN"

[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name        = "tcp-tokencap"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_LOCAL"
remotePort  = $TCP_TOKEN_REMOTE
EOF

start_bg "$LOG_DIR/server-operator-limits.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-operator-limits.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $DASHBOARD_PORT

start_bg "$LOG_DIR/operator-limits-echo.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_LOCAL
wait_tcp 127.0.0.1 $ECHO_LOCAL

start_bg "$LOG_DIR/operator-limits-mux-echo.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $MUX_ECHO_LOCAL
wait_tcp 127.0.0.1 $MUX_ECHO_LOCAL

start_bg "$LOG_DIR/operator-limits-http.log" \
  python3 "$script_dir/http_upstream.py" $HTTP_UPSTREAM
wait_tcp 127.0.0.1 $HTTP_UPSTREAM

start_bg "$LOG_DIR/client-operator-limits.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-operator-limits.toml"
start_bg "$LOG_DIR/client-operator-limits-capped.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-operator-limits-capped.toml"

# NOTE: no wait_tcp on the remote ports here — even an empty probe
# connection would count toward connectionsTotal / maxConnections.
# The checker waits for the tunnels to appear in the dashboard API.
DASHBOARD_USER="$DB_USER" DASHBOARD_PASSWORD="$DB_PASS" CAPPED_TOKEN="$CAPPED_TOKEN" \
  python3 "$script_dir/operator_limits_check.py" \
    "http://127.0.0.1:$DASHBOARD_PORT" 127.0.0.1 \
    $TCP_OP_REMOTE $TCP_100_REMOTE $TCP_MAX2_REMOTE $TCP_TOKEN_REMOTE \
    $HTTP_GW_PORT $MUX_PORT
echo "=== OPERATOR LIMITS E2E PASS ==="

echo "=== OPERATOR LIMITS REGRESSIONS ==="
bash "$script_dir/01-tcp.sh"
bash "$script_dir/15-accounting.sh"
echo "=== OPERATOR LIMITS REGRESSIONS PASS ==="
