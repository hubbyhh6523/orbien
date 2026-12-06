#!/usr/bin/env bash
# E2E - 13: TCPMUX (#6 slice 2)
# - two TCP echo services share one port with concurrent large transfers,
#   no cross-talk (each service echoes only its own byte pattern)
# - malformed prefix, oversize prefix, unknown tunnel name: silent close
# - idle connect (send nothing) is cut off at the prefix timeout
# - a second client registering the same tcpmux name is rejected; the
#   first tunnel keeps working and the second client's other tunnel
#   on the same port still works
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49539
MUX_PORT=49783
ECHO_A_PORT=49703
ECHO_B_PORT=49704
ECHO_C_PORT=49705

cat >"$RUN_DIR/server-mux.toml" <<EOF
listen      = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[limits]
tcpMuxPrefixTimeoutSecs = 1
EOF

cat >"$RUN_DIR/client-mux.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

# #12: test server uses an ephemeral self-signed cert; no CA/TOFU.
[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name     = "svc-a"
protocol = "tcpmux"
service  = "127.0.0.1:$ECHO_A_PORT"
remotePort = $MUX_PORT

[[tunnels]]
name     = "svc-b"
protocol = "tcpmux"
service  = "127.0.0.1:$ECHO_B_PORT"
remotePort = $MUX_PORT
EOF

start_bg "$LOG_DIR/server-mux.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-mux.toml"
wait_tcp 127.0.0.1 $SERVER_PORT

start_bg "$LOG_DIR/mux-echo-a.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_A_PORT
start_bg "$LOG_DIR/mux-echo-b.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_B_PORT
wait_tcp 127.0.0.1 $ECHO_A_PORT
wait_tcp 127.0.0.1 $ECHO_B_PORT

start_bg "$LOG_DIR/client-mux.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-mux.toml"

# Poll until svc-a routes: the mux listener starts on first registration.
end=$((SECONDS + 30))
while (( SECONDS < end )); do
  python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT echo svc-a A 16 \
    >/dev/null 2>&1 && break
  sleep 0.25
done
python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT echo svc-a A 16

# Concurrent large transfers on the shared port, no cross-talk: each
# service must echo back only its own byte pattern.
python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT echo svc-a A 65536 \
  >"$LOG_DIR/mux-a.log" 2>&1 &
pid_a=$!
python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT echo svc-b B 65536 \
  >"$LOG_DIR/mux-b.log" 2>&1 &
pid_b=$!
wait "$pid_a"
wait "$pid_b"
cat "$LOG_DIR/mux-a.log" "$LOG_DIR/mux-b.log"

# Prefix failures: silent close, no bytes back, other tunnels unaffected.
for mode in malformed oversize unknown idle; do
  python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT expect-close "$mode"
done
python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT echo svc-b B 16

# Name conflict: a second client tries the same name (svc-a) plus a
# fresh one (svc-c) on the same shared port.
cat >"$RUN_DIR/client-mux2.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name     = "svc-a"
protocol = "tcpmux"
service  = "127.0.0.1:$ECHO_C_PORT"
remotePort = $MUX_PORT

[[tunnels]]
name     = "svc-c"
protocol = "tcpmux"
service  = "127.0.0.1:$ECHO_C_PORT"
remotePort = $MUX_PORT
EOF

start_bg "$LOG_DIR/mux-echo-c.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_C_PORT
wait_tcp 127.0.0.1 $ECHO_C_PORT

start_bg "$LOG_DIR/client-mux2.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-mux2.toml"
wait_log "$LOG_DIR/client-mux2.log" "tunnel start failed.*already in use by another session"
wait_log "$LOG_DIR/client-mux2.log" "tunnel started.*svc-c"

# The first client's svc-a still routes to its own backend, and the
# second client's svc-c works on the same shared port.
python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT echo svc-a A 16
python3 "$script_dir/tcpmux_check.py" 127.0.0.1 $MUX_PORT echo svc-c C 16

echo "=== TCPMUX E2E PASS ==="
