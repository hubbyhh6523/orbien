#!/usr/bin/env bash
# E2E - 09: client --watch (issue #2, slice 2)
# Add / modify / remove [[tunnels]] in orbien.toml while the client runs
# with --watch, and assert each takes effect without a restart.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49537
ECHO_A_LOCAL=49610
ECHO_B_LOCAL=49611
ECHO_C_LOCAL=49612
REMOTE_A=49613
REMOTE_B=49614
REMOTE_C=49615
REMOTE_A_NEW=49616

CLIENT_TOML="$RUN_DIR/client-watch.toml"
CLIENT_LOG="$LOG_DIR/client-watch.log"
SERVER_LOG_WATCH="$LOG_DIR/server-watch.log"

wait_refused() {
  local host="$1" port="$2" timeout="${3:-10}"
  local end=$((SECONDS + timeout))
  while (( SECONDS < end )); do
    (echo >/dev/tcp/"$host"/"$port") 2>/dev/null || return 0
    sleep 0.25
  done
  echo "[wait_refused] timeout: $host:$port still accepting" >&2
  return 1
}

# One tunnel per line-set, so each step rewrites the whole file.
# $1: tunnel blocks; $2: destination (default $CLIENT_TOML).
write_client_toml() {
  local dest="${2:-$CLIENT_TOML}"
  cat >"$dest" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

# #12: test server uses an ephemeral self-signed cert; no CA/TOFU.
[transport.tls]
insecureSkipVerify = true

$1
EOF
}

tunnel_a() {
  cat <<EOF
[[tunnels]]
name        = "watch-a"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_A_LOCAL"
remotePort  = $1
EOF
}

tunnel_b() {
  cat <<EOF
[[tunnels]]
name        = "watch-b"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_B_LOCAL"
remotePort  = $REMOTE_B
EOF
}

tunnel_c() {
  cat <<EOF
[[tunnels]]
name        = "watch-c"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_C_LOCAL"
remotePort  = $REMOTE_C
EOF
}

cat >"$RUN_DIR/server-watch.toml" <<EOF
listen = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"
EOF

start_bg "$LOG_DIR/echo-a.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_A_LOCAL
start_bg "$LOG_DIR/echo-b.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_B_LOCAL
start_bg "$LOG_DIR/echo-c.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_C_LOCAL
wait_tcp 127.0.0.1 $ECHO_A_LOCAL
wait_tcp 127.0.0.1 $ECHO_B_LOCAL
wait_tcp 127.0.0.1 $ECHO_C_LOCAL

start_bg "$SERVER_LOG_WATCH" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-watch.toml"
wait_tcp 127.0.0.1 $SERVER_PORT

# Baseline: one tunnel, client with --watch.
write_client_toml "$(tunnel_a $REMOTE_A)"
start_bg "$CLIENT_LOG" \
  "$BIN_DIR/orbien" -c "$CLIENT_TOML" --watch
wait_tcp 127.0.0.1 $REMOTE_A 30
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_A

# 1. ADD via write-in-place: a single save must cause exactly one reload.
write_client_toml "$(tunnel_a $REMOTE_A)
$(tunnel_b)"
wait_log "$CLIENT_LOG" "config reload: applying tunnel diff" 15
wait_tcp 127.0.0.1 $REMOTE_B 15
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_B
diff_count="$(grep -c "config reload: applying tunnel diff" "$CLIENT_LOG")"
assert_eq "$diff_count" "1" "debounce: one save, one reload"

# 2. MODIFY via write-to-temp-then-rename: A moves to a new remote port.
write_client_toml "$(tunnel_a $REMOTE_A_NEW)
$(tunnel_b)" "$RUN_DIR/client-watch.tmp"
mv "$RUN_DIR/client-watch.tmp" "$CLIENT_TOML"
wait_log "$CLIENT_LOG" "config reload: applying tunnel diff" 15
wait_tcp 127.0.0.1 $REMOTE_A_NEW 15
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_A_NEW
wait_refused 127.0.0.1 $REMOTE_A 10

# 3. REMOVE via truncate-then-write: B goes away, A keeps working.
: >"$CLIENT_TOML"
write_client_toml "$(tunnel_a $REMOTE_A_NEW)"
wait_log "$CLIENT_LOG" "config reload: applying tunnel diff" 15
wait_refused 127.0.0.1 $REMOTE_B 10
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_A_NEW

# 4. INVALID file: rejected, running tunnels untouched, error logged
# without echoing file content.
printf 'this is [[[ not toml\nsecret = "must-not-appear-in-logs"\n' >"$CLIENT_TOML"
wait_log "$CLIENT_LOG" "config reload rejected" 15
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_A_NEW
if grep -q "must-not-appear-in-logs" "$CLIENT_LOG"; then
  echo "[invalid] FAIL: file content leaked into the log" >&2
  exit 1
fi
# Restoring the same tunnels is a no-op reload.
write_client_toml "$(tunnel_a $REMOTE_A_NEW)"
wait_log "$CLIENT_LOG" "no tunnel changes" 15
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_A_NEW

# 5. SYMLINK SWAP (Kubernetes ConfigMap style): C appears.
mv "$CLIENT_TOML" "$RUN_DIR/client-watch-real.toml"
ln -s "$RUN_DIR/client-watch-real.toml" "$CLIENT_TOML"
write_client_toml "$(tunnel_a $REMOTE_A_NEW)
$(tunnel_c)" "$RUN_DIR/client-watch-real2.toml"
ln -sfn "$RUN_DIR/client-watch-real2.toml" "$CLIENT_TOML"
wait_log "$CLIENT_LOG" "config reload: applying tunnel diff" 15
wait_tcp 127.0.0.1 $REMOTE_C 15
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_C

# 6. REMOVE with an established connection: new connections are refused,
# the held one keeps echoing until it ends.
python3 "$script_dir/held_tcp_conn.py" 127.0.0.1 $REMOTE_A_NEW 6 \
  >"$LOG_DIR/held-conn.log" 2>&1 &
held_pid=$!
wait_log "$LOG_DIR/held-conn.log" "HELD READY" 15
write_client_toml "$(tunnel_c)"
wait_log "$CLIENT_LOG" "config reload: applying tunnel diff" 15
wait_refused 127.0.0.1 $REMOTE_A_NEW 10
wait "$held_pid"
grep -q "HELD PASS" "$LOG_DIR/held-conn.log"
python3 "$script_dir/tcp_check.py" 127.0.0.1 $REMOTE_C

echo "=== WATCH E2E PASS ==="
