#!/usr/bin/env bash
# E2E - 11: reconnect history (issue #4, slice 2)
# The server records one event per ended control session — when it
# ended, why (replaced / heartbeat_timeout / kicked / closed_by_client),
# how long the previous connection lasted, and the client's own
# reconnect attempt count. The dashboard lists the history per client
# and shows the total count as a badge on the client card.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49549
DASHBOARD_PORT=49550
ECHO_LOCAL=49621
TCP_REMOTE=49626

DB_USER="admin"
DB_PASS="dash-e2e-reconnect-9f40"
COOKIE_JAR="$RUN_DIR/reconnect-cookies.txt"
CLIENT_TOML="$RUN_DIR/client-reconnect.toml"
CLIENT_LOG="$LOG_DIR/client-reconnect.log"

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

# First (only) reconnect event's reason for a session id, empty when none.
reconnects_first_reason() {
  local id="$1"
  curl -fsS -b "$COOKIE_JAR" \
    "http://127.0.0.1:$DASHBOARD_PORT/api/v1/clients/$id/reconnects" 2>/dev/null |
    python3 -c "import json,sys; d=json.load(sys.stdin)['data']; items=d.get('items') or []; print(items[0].get('reason','') if items else '')"
}

# Total reconnect events for a session id (empty when the request fails).
reconnects_total() {
  local id="$1"
  curl -fsS -b "$COOKIE_JAR" \
    "http://127.0.0.1:$DASHBOARD_PORT/api/v1/clients/$id/reconnects" 2>/dev/null |
    python3 -c "import json,sys; print(json.load(sys.stdin)['data'].get('total',''))"
}

# reconnectCount badge value for a session id from the clients list.
client_reconnect_count() {
  local id="$1"
  curl -fsS -b "$COOKIE_JAR" \
    "http://127.0.0.1:$DASHBOARD_PORT/api/v1/clients" 2>/dev/null |
    python3 -c "import json,sys; d=json.load(sys.stdin)['data']; items=d['items'] if isinstance(d, dict) else d; print(next((c.get('reconnectCount','') for c in items if c.get('sessionId')=='$id'), ''))"
}

# The session id of the (single) online client, empty when none.
online_session_id() {
  curl -fsS -b "$COOKIE_JAR" \
    "http://127.0.0.1:$DASHBOARD_PORT/api/v1/clients" 2>/dev/null |
    python3 -c "import json,sys; d=json.load(sys.stdin)['data']; items=d['items'] if isinstance(d, dict) else d; print(next((c.get('sessionId','') for c in items if c.get('status')=='online'), ''))"
}

cat >"$RUN_DIR/server-reconnect.toml" <<EOF
listen      = "127.0.0.1:$SERVER_PORT"

[transport]
heartbeatTimeout = 5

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

# Ping every 2s so the server's 5s heartbeat timeout only fires when
# the client really stops (SIGSTOP below), not on a healthy client.
[transport]
heartbeatInterval = 2

[[tunnels]]
name        = "tcp"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_LOCAL"
remotePort  = $TCP_REMOTE
EOF

start_bg "$LOG_DIR/server-reconnect.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-reconnect.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $DASHBOARD_PORT

echo_pid="$(start_bg "$LOG_DIR/echo-reconnect.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_LOCAL)"
wait_tcp 127.0.0.1 $ECHO_LOCAL

curl -fsS -c "$COOKIE_JAR" -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"$DB_USER\",\"password\":\"$DB_PASS\"}" \
  "http://127.0.0.1:$DASHBOARD_PORT/api/v1/auth/login" >/dev/null

# 0. Unknown session id → 404, not an empty page.
if curl -fsS -b "$COOKIE_JAR" \
    "http://127.0.0.1:$DASHBOARD_PORT/api/v1/clients/no-such-id/reconnects" \
    >/dev/null 2>&1; then
  echo "FAIL: reconnects for an unknown client did not 404" >&2
  exit 1
fi

client_pid="$(start_bg "$CLIENT_LOG" \
  "$BIN_DIR/orbien" -c "$CLIENT_TOML")"
poll_until 30 '[[ -n $(online_session_id) ]]'
session_a="$(online_session_id)"
python3 "$script_dir/tcp_check.py" 127.0.0.1 $TCP_REMOTE

# 1. SIGKILL the client: the server sees EOF → closed_by_client.
kill -9 "$client_pid" 2>/dev/null || true
wait "$client_pid" 2>/dev/null || true
poll_until 30 '[[ $(reconnects_first_reason "$session_a") == closed_by_client ]]'
assert_eq "$(reconnects_total "$session_a")" "1" "closed_by_client total"
assert_eq "$(client_reconnect_count "$session_a")" "1" "closed_by_client badge"

# 2. Restart the client (same config → same persisted session id),
# then start a second client process with a copy of the same config +
# session files while the first is live: the login claims the same
# session id, so the first session is replaced. Freeze the original
# first (SIGSTOP) so it cannot notice the disconnect and reconnect
# to flip the session back — the replace happens server-side and does
# not need the original's process to cooperate.
client_pid="$(start_bg "$LOG_DIR/client-reconnect-2.log" \
  "$BIN_DIR/orbien" -c "$CLIENT_TOML")"
poll_until 30 '[[ -n $(online_session_id) ]]'
session_b="$(online_session_id)"
cp "$CLIENT_TOML" "$RUN_DIR/client-reconnect-copy.toml"
cp "$CLIENT_TOML.session_id" "$RUN_DIR/client-reconnect-copy.toml.session_id"
cp "$CLIENT_TOML.resume_secret" "$RUN_DIR/client-reconnect-copy.toml.resume_secret"
kill -STOP "$client_pid" 2>/dev/null || true
copy_pid="$(start_bg "$LOG_DIR/client-reconnect-copy.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-reconnect-copy.toml")"
poll_until 30 '[[ $(reconnects_first_reason "$session_b") == replaced ]]'
kill -9 "$client_pid" 2>/dev/null || true
wait "$client_pid" 2>/dev/null || true
assert_eq "$(reconnects_total "$session_b")" "1" "replaced total"
assert_eq "$(client_reconnect_count "$session_b")" "1" "replaced badge"
# The copy is the live client now, under the same session id.
poll_until 30 '[[ $(online_session_id) == "$session_b" ]]'
kill -0 "$copy_pid" 2>/dev/null || {
  echo "FAIL: replacement client is not running" >&2
  exit 1
}
python3 "$script_dir/tcp_check.py" 127.0.0.1 $TCP_REMOTE

# 3. Dashboard kick: the kicked client exits without reconnecting.
curl -fsS -b "$COOKIE_JAR" -X POST \
  "http://127.0.0.1:$DASHBOARD_PORT/api/v1/clients/$session_b/kick" >/dev/null
poll_until 30 '[[ $(reconnects_first_reason "$session_b") == kicked ]]'
# The copy's process must exit on its own after the kick. It is not
# a child of this script (start_bg runs in a command-substitution
# subshell), so `wait` cannot reap it — poll for exit instead of
# checking once, which raced the client's shutdown.
end=$((SECONDS + 10))
while (( SECONDS < end )) && kill -0 "$copy_pid" 2>/dev/null; do
  sleep 0.25
done
if kill -0 "$copy_pid" 2>/dev/null; then
  echo "FAIL: kicked client is still running" >&2
  exit 1
fi

# 4. Heartbeat timeout: freeze a fresh client with SIGSTOP so it stops
# pinging; the server watchdog (5s) must end the session.
client_pid="$(start_bg "$LOG_DIR/client-reconnect-3.log" \
  "$BIN_DIR/orbien" -c "$CLIENT_TOML")"
poll_until 30 '[[ -n $(online_session_id) ]]'
session_c="$(online_session_id)"
kill -STOP "$client_pid" 2>/dev/null || true
poll_until 30 '[[ $(reconnects_first_reason "$session_c") == heartbeat_timeout ]]'
assert_eq "$(reconnects_total "$session_c")" "1" "heartbeat_timeout total"
kill -9 "$client_pid" 2>/dev/null || true
wait "$client_pid" 2>/dev/null || true

echo "=== RECONNECTS E2E PASS ==="
