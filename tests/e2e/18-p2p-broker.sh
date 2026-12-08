#!/usr/bin/env bash
# E2E - 18: P2P broker authorization (#7 slice 1)
# A crafted client (p2p_attack.py) must not be able to pair
# into a stock client's tunnel
# backend unless that tunnel is marked `p2p = { service = true }`.
# Also: duplicate token / self-pairing / malformed token /
# unknown peer rejected, old clients (no p2p-v2) never paired,
# and a marked tunnel completes the broker handshake.
# Slice 4: a real visitor then pairs with the marked tunnel and
# its Direct state (+ RTT field shape) must show up in the
# dashboard API as p2pVisitors on the visitor's client entry.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49930
DASHBOARD_PORT=49931
ECHO_PORT=49932
CFG_REMOTE=49933
SVC_REMOTE=49934
VISITOR_PORT=49935
RW_KEY="e2e-read-write-key-0123456789abcdef0123"

cat >"$RUN_DIR/server-p2p.toml" <<EOF
listen = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[transport]
tcpMux = false

[dashboard]
addr     = "127.0.0.1"
port     = $DASHBOARD_PORT
user     = "admin"
password = "e2e-dashboard-password-0123456789"

[[dashboard.apiKeys]]
name  = "writer"
key   = "$RW_KEY"
scope = "read-write"
EOF

# Victim: a plain tcp tunnel, NOT marked as a P2P service.
cat >"$RUN_DIR/client-p2p-victim.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"
user = "p2p-victim"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[transport]
tcpMux = false

[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name        = "cfg"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_PORT"
remotePort  = $CFG_REMOTE
EOF

# Marked: same shape, but the tunnel opts in as a P2P service.
cat >"$RUN_DIR/client-p2p-marked.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"
user = "p2p-marked"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[transport]
tcpMux = false

[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name        = "svc"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO_PORT"
remotePort  = $SVC_REMOTE
p2p         = { service = true, secretKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" }
EOF

start_bg "$LOG_DIR/server-p2p.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-p2p.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $DASHBOARD_PORT

start_bg "$LOG_DIR/p2p-echo.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_PORT
wait_tcp 127.0.0.1 $ECHO_PORT

start_bg "$LOG_DIR/client-p2p-victim.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-p2p-victim.toml"
start_bg "$LOG_DIR/client-p2p-marked.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-p2p-marked.toml"
wait_tcp 127.0.0.1 $CFG_REMOTE 30
wait_tcp 127.0.0.1 $SVC_REMOTE 30

base="http://127.0.0.1:$DASHBOARD_PORT"
body_file="$RUN_DIR/p2p-body.json"

session_of() {
  local user="$1" tries=0 sid=""
  while (( tries < 40 )); do
    curl -sS -o "$body_file" \
      -H "Authorization: Bearer $RW_KEY" \
      "$base/api/v1/clients?pageSize=50"
    sid="$(jq -r --arg u "$user" \
      '.data.items[] | select(.user == $u and .status == "online") | .sessionId' \
      "$body_file" | head -1)"
    [[ -n "$sid" && "$sid" != "null" ]] && { echo "$sid"; return 0; }
    sleep 0.25; tries=$((tries + 1))
  done
  echo "no online session for user $user" >&2
  cat "$body_file" >&2
  return 1
}

sid_victim="$(session_of p2p-victim)"
sid_marked="$(session_of p2p-marked)"
echo "sessions: victim=$sid_victim marked=$sid_marked"

python3 "$script_dir/p2p_attack.py" \
  127.0.0.1 $SERVER_PORT "$E2E_TOKEN" "$sid_victim" "$sid_marked"

# The victim must have logged the refusal (and never punched).
wait_log "$LOG_DIR/client-p2p-victim.log" "refusing P2P pairing" 10
echo "PASS: victim logged the refusal"

# Slice 4 status reporting: real visitor -> marked tunnel.
# allowRelay=false + no relayAddr, so Direct is the only way the
# state can read "direct"; stunServers=[] keeps it on local
# interface candidates (same host).
cat >"$RUN_DIR/client-p2p-visitor.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"
user = "p2p-visitor"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[transport]
tcpMux = false

[transport.tls]
insecureSkipVerify = true

[p2p]
stunServers = []
timeoutSecs = 5
allowRelay = false

[[p2p.visitors]]
name = "svc-remote"
bindAddr = "127.0.0.1"
bindPort = $VISITOR_PORT
peerSessionId = "$sid_marked"
tunnelName = "svc"
secretKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
EOF
start_bg "$LOG_DIR/client-p2p-visitor.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-p2p-visitor.toml"

state=""
for _ in $(seq 1 120); do
  curl -sS -o "$body_file" \
    -H "Authorization: Bearer $RW_KEY" \
    "$base/api/v1/clients?pageSize=50"
  state="$(jq -r '
    .data.items[] | select(.user == "p2p-visitor")
    | .p2pVisitors[]? | select(.name == "svc-remote")
    | "\(.state) \(.tunnelName) \(.reportedSecsAgo | type)"' \
    "$body_file" | head -1)"
  [[ "$state" == "direct svc number" ]] && break
  sleep 0.5
done
if [[ "$state" != "direct svc number" ]]; then
  echo "p2pVisitors never reported direct (got: $state)" >&2
  cat "$body_file" >&2
  tail -n 40 "$LOG_DIR/client-p2p-visitor.log" >&2
  exit 1
fi
echo "PASS: API p2pVisitors reports svc-remote direct"

echo "18-p2p-broker: all checks passed"
