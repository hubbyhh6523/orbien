#!/usr/bin/env bash
# E2E - 17: server-pushed tunnels (#10 slice 2)
# POST creates, PUT replaces, DELETE removes (and notifies the
# client); opt-in off / allow-list / config-name / plugin-field
# rejections; read key 403; offline session 404; pushed tunnels
# die with the session; audit events are written.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49910
DASHBOARD_PORT=49911
ECHO1_PORT=49920
ECHO2_PORT=49921
CFG_REMOTE=49922
PUSH_REMOTE=49923
PUSH_REMOTE2=49924
READ_KEY="e2e-read-key-0123456789abcdef0123456789"
RW_KEY="e2e-read-write-key-0123456789abcdef0123"
PUSH_SECRET="e2e-push-secret-password"

cat >"$RUN_DIR/server-push.toml" <<EOF
listen = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[dashboard]
addr     = "127.0.0.1"
port     = $DASHBOARD_PORT
user     = "admin"
password = "e2e-dashboard-password"

[[dashboard.apiKeys]]
name  = "reader"
key   = "$READ_KEY"
scope = "read"

[[dashboard.apiKeys]]
name  = "writer"
key   = "$RW_KEY"
scope = "read-write"
EOF

# Opted-in client: pushes may only target the two echo ports.
cat >"$RUN_DIR/client-push-on.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"
user = "push-on"
allowServerTunnels = true
serverTunnelAllowList = ["127.0.0.1:$ECHO1_PORT-$ECHO2_PORT"]

[auth]
type  = "token"
token = "$E2E_TOKEN"

[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name        = "cfg"
protocol    = "tcp"
service     = "127.0.0.1:$ECHO1_PORT"
remotePort  = $CFG_REMOTE
EOF

# Default client: no opt-in, pushes must be refused by the client.
cat >"$RUN_DIR/client-push-off.toml" <<EOF
server = "127.0.0.1:$SERVER_PORT"
user = "push-off"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[transport.tls]
insecureSkipVerify = true
EOF

start_bg "$LOG_DIR/server-push.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-push.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $DASHBOARD_PORT

start_bg "$LOG_DIR/push-echo1.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO1_PORT
start_bg "$LOG_DIR/push-echo2.log" \
  python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO2_PORT
wait_tcp 127.0.0.1 $ECHO1_PORT
wait_tcp 127.0.0.1 $ECHO2_PORT

client_on_pid="$(start_bg "$LOG_DIR/client-push-on.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-push-on.toml")"
start_bg "$LOG_DIR/client-push-off.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-push-off.toml"
wait_tcp 127.0.0.1 $CFG_REMOTE 30

base="http://127.0.0.1:$DASHBOARD_PORT"
body_file="$RUN_DIR/push-body.json"

# api <key> <method> <path> [json] -> prints HTTP status, body in $body_file
api() {
  local key="$1" method="$2" path="$3" data="${4:-}"
  if [[ -n "$data" ]]; then
    curl -sS -o "$body_file" -w '%{http_code}' -X "$method" \
      -H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
      -d "$data" "$base$path"
  else
    curl -sS -o "$body_file" -w '%{http_code}' -X "$method" \
      -H "Authorization: Bearer $key" "$base$path"
  fi
}

session_of() {
  local user="$1" tries=0 sid=""
  while (( tries < 40 )); do
    api "$RW_KEY" GET "/api/v1/clients?pageSize=50" >/dev/null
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

expect_status() {
  local got="$1" want="$2" label="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: $label: got HTTP $got, want $want" >&2
    cat "$body_file" >&2
    exit 1
  fi
  echo "PASS: $label ($got)"
}

sid_on="$(session_of push-on)"
sid_off="$(session_of push-off)"
echo "sessions: on=$sid_on off=$sid_off"

push_web="{\"name\":\"web\",\"protocol\":\"tcp\",\"remotePort\":$PUSH_REMOTE,\"localIp\":\"127.0.0.1\",\"localPort\":$ECHO1_PORT,\"basicAuthPassword\":\"$PUSH_SECRET\"}"

# --- read key cannot push ---
expect_status "$(api "$READ_KEY" POST "/api/v1/clients/$sid_on/tunnels" "$push_web")" 403 \
  "read key POST is 403"

# --- unknown/offline session is 404, never queued ---
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/nope/tunnels" "$push_web")" 404 \
  "offline session POST is 404"

# --- opt-in off: the client itself refuses ---
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/$sid_off/tunnels" "$push_web")" 403 \
  "opt-in off POST is 403"
grep -q "allowServerTunnels" "$body_file" || {
  echo "FAIL: opt-in rejection does not explain itself" >&2; cat "$body_file" >&2; exit 1; }

# --- create: registers, reachable, origin pushed, secret not echoed ---
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/$sid_on/tunnels" "$push_web")" 200 \
  "POST create"
jq -e --arg r ":$PUSH_REMOTE" \
  '.data.remoteAddr == $r and .data.origin == "pushed"' "$body_file" >/dev/null
wait_tcp 127.0.0.1 $PUSH_REMOTE 30
python3 "$script_dir/tcp_check.py" 127.0.0.1 $PUSH_REMOTE
api "$RW_KEY" GET "/api/v1/tunnels/web" >/dev/null
jq -e '.data.origin == "pushed"' "$body_file" >/dev/null
if grep -q "$PUSH_SECRET" "$body_file"; then
  echo "FAIL: basic-auth password echoed by GET" >&2; exit 1
fi
echo "PASS: pushed tunnel reachable, origin=pushed, secret not echoed"

# --- create over an existing name conflicts ---
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/$sid_on/tunnels" "$push_web")" 409 \
  "POST same name is 409"

# --- allow-list: address and port outside the list are refused ---
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/$sid_on/tunnels" \
  "{\"name\":\"evil\",\"protocol\":\"tcp\",\"remotePort\":49925,\"localIp\":\"192.168.1.50\",\"localPort\":$ECHO1_PORT}")" 403 \
  "target address outside allow-list is 403"
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/$sid_on/tunnels" \
  "{\"name\":\"evil\",\"protocol\":\"tcp\",\"remotePort\":49925,\"localIp\":\"127.0.0.1\",\"localPort\":22}")" 403 \
  "target port outside allow-list is 403"

# --- a plugin field is rejected, never honoured ---
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/$sid_on/tunnels" \
  "{\"name\":\"evil\",\"protocol\":\"tcp\",\"remotePort\":49925,\"localIp\":\"127.0.0.1\",\"localPort\":$ECHO1_PORT,\"plugin\":{\"type\":\"socks5\"}}")" 400 \
  "plugin field is 400"

# --- a config-owned name cannot be pushed over ---
expect_status "$(api "$RW_KEY" PUT "/api/v1/clients/$sid_on/tunnels/cfg" \
  "{\"protocol\":\"tcp\",\"remotePort\":49925,\"localIp\":\"127.0.0.1\",\"localPort\":$ECHO1_PORT}")" 403 \
  "PUT over config tunnel is 403"

# --- replace: new remote port + backend, old port closes ---
expect_status "$(api "$RW_KEY" PUT "/api/v1/clients/$sid_on/tunnels/web" \
  "{\"protocol\":\"tcp\",\"remotePort\":$PUSH_REMOTE2,\"localIp\":\"127.0.0.1\",\"localPort\":$ECHO2_PORT}")" 200 \
  "PUT replace"
wait_tcp 127.0.0.1 $PUSH_REMOTE2 30
python3 "$script_dir/tcp_check.py" 127.0.0.1 $PUSH_REMOTE2
if (echo >/dev/tcp/127.0.0.1/$PUSH_REMOTE) 2>/dev/null; then
  echo "FAIL: old remote port still open after replace" >&2; exit 1
fi
echo "PASS: replace moved the tunnel, old port closed"

# --- delete: server entry and client entry both go ---
expect_status "$(api "$RW_KEY" DELETE "/api/v1/tunnels/web")" 200 "DELETE pushed"
expect_status "$(api "$RW_KEY" GET "/api/v1/tunnels/web")" 404 "deleted tunnel is gone"
# Creating the same name again only works if the client dropped
# its entry too (otherwise it would refuse as already-exists).
expect_status "$(api "$RW_KEY" POST "/api/v1/clients/$sid_on/tunnels" "$push_web")" 200 \
  "POST after DELETE (client entry was dropped)"
wait_tcp 127.0.0.1 $PUSH_REMOTE 30

# --- pushed tunnels die with the session ---
kill "$client_on_pid" 2>/dev/null || true
wait "$client_on_pid" 2>/dev/null || true
sleep 1
start_bg "$LOG_DIR/client-push-on2.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-push-on.toml" >/dev/null
wait_tcp 127.0.0.1 $CFG_REMOTE 30
sid_on="$(session_of push-on)"
expect_status "$(api "$RW_KEY" GET "/api/v1/tunnels/web")" 404 \
  "pushed tunnel gone after client restart"
expect_status "$(api "$RW_KEY" GET "/api/v1/tunnels/cfg")" 200 \
  "config tunnel back after client restart"

# --- audit events, and the secret never reached the server log ---
for ev in tunnel.push.create tunnel.push.replace tunnel.disconnect; do
  grep -q "$ev" "$LOG_DIR/server-push.log" || {
    echo "FAIL: audit event $ev missing from server log" >&2; exit 1; }
done
if grep -q "$PUSH_SECRET" "$LOG_DIR/server-push.log"; then
  echo "FAIL: basic-auth password in server log" >&2; exit 1
fi
echo "PASS: audit events present, secret never logged"

echo "=== PUSH TUNNEL E2E PASS ==="
