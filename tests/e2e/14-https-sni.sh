#!/usr/bin/env bash
# E2E - 14: HTTPS SNI gateway hardening (#9)
# - two HTTPS tunnels on one gateway port reach the right backend by SNI;
#   each backend presents its own certificate, the server none of its own
# - large payloads pass through unchanged (checksum)
# - removing one tunnel does not disturb the other; re-adding works
# - a second client claiming the same domain is rejected with the
#   "owned by another session" message (shown in the client log)
# - unknown SNI / no SNI / garbage all close silently with zero bytes
# - a silent or partial-hello client is cut off near the configured
#   ClientHello timeout, and does not block other connections
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SERVER_PORT=49541
VHOST_PORT=49444
UPSTREAM_A=49801
UPSTREAM_B=49802
SNI_A="a-tls.test.local"
SNI_B="b-tls.test.local"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUN_DIR/key-a.pem" \
  -out    "$RUN_DIR/cert-a.pem" \
  -days 1 \
  -subj "/CN=$SNI_A" \
  -addext "subjectAltName=DNS:$SNI_A" \
  2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUN_DIR/key-b.pem" \
  -out    "$RUN_DIR/cert-b.pem" \
  -days 1 \
  -subj "/CN=$SNI_B" \
  -addext "subjectAltName=DNS:$SNI_B" \
  2>/dev/null

cat >"$RUN_DIR/server-sni.toml" <<EOF
listen       = "127.0.0.1:$SERVER_PORT"
httpsGwPort  = $VHOST_PORT
rootDomain   = "test.local"

[auth]
type  = "token"
token = "$E2E_TOKEN"

[limits]
httpsClientHelloTimeoutSecs = 2
EOF

mk_client_toml() { # <file> <tunnel-name> <domain> <upstream-port>
  cat >"$1" <<EOF
server = "127.0.0.1:$SERVER_PORT"

[auth]
type  = "token"
token = "$E2E_TOKEN"

# #12: test server uses an ephemeral self-signed cert; no CA/TOFU.
[transport.tls]
insecureSkipVerify = true

[[tunnels]]
name     = "$2"
protocol = "https"
service  = "127.0.0.1:$4"
domains  = ["$3"]
EOF
}

mk_client_toml "$RUN_DIR/client-sni-a.toml" "https-a" "$SNI_A" $UPSTREAM_A
mk_client_toml "$RUN_DIR/client-sni-b.toml" "https-b" "$SNI_B" $UPSTREAM_B
mk_client_toml "$RUN_DIR/client-sni-c.toml" "https-c" "$SNI_A" $UPSTREAM_B

start_bg "$LOG_DIR/server-sni.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-sni.toml"
wait_tcp 127.0.0.1 $SERVER_PORT
wait_tcp 127.0.0.1 $VHOST_PORT

start_bg "$LOG_DIR/upstream-a.log" \
  python3 "$script_dir/https_upstream.py" \
    "$RUN_DIR/cert-a.pem" "$RUN_DIR/key-a.pem" $UPSTREAM_A "body-a"
start_bg "$LOG_DIR/upstream-b.log" \
  python3 "$script_dir/https_upstream.py" \
    "$RUN_DIR/cert-b.pem" "$RUN_DIR/key-b.pem" $UPSTREAM_B "body-b"
wait_tcp 127.0.0.1 $UPSTREAM_A
wait_tcp 127.0.0.1 $UPSTREAM_B

start_bg "$LOG_DIR/client-sni-a.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-sni-a.toml"
pid_a=$!
start_bg "$LOG_DIR/client-sni-b.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-sni-b.toml"
pid_b=$!

curl_sni() { # <sni> <path>
  curl --noproxy '*' -kfsS \
    --resolve "$1:$VHOST_PORT:127.0.0.1" \
    "https://$1:$VHOST_PORT$2"
}

# Poll until both routes are registered.
end=$((SECONDS + 30))
while (( SECONDS < end )); do
  curl_sni "$SNI_A" "/" >/dev/null 2>&1 \
    && curl_sni "$SNI_B" "/" >/dev/null 2>&1 && break
  sleep 0.25
done

# Each name reaches its own backend (distinct body).
body_a="$(curl_sni "$SNI_A" "/" || true)"
body_b="$(curl_sni "$SNI_B" "/" || true)"
[[ "$body_a" == "body-a" ]] || { echo "FAIL: $SNI_A body is '$body_a', expected 'body-a'" >&2; exit 1; }
[[ "$body_b" == "body-b" ]] || { echo "FAIL: $SNI_B body is '$body_b', expected 'body-b'" >&2; exit 1; }

# Each backend presents its own certificate (the server has none).
# -nameopt RFC2253 pins the subject format (CN=<name>) across
# OpenSSL versions/configs; the default oneline format varies.
cert_subject() { # <sni>
  openssl s_client -connect 127.0.0.1:$VHOST_PORT -servername "$1" \
      -ignore_unexpected_eof </dev/null 2>/dev/null \
    | openssl x509 -noout -subject -nameopt RFC2253
}
subject_a="$(cert_subject "$SNI_A" || true)"
subject_b="$(cert_subject "$SNI_B" || true)"
grep -qF "CN=$SNI_A" <<<"$subject_a" \
  || { echo "FAIL: $SNI_A cert subject is '$subject_a'" >&2; exit 1; }
grep -qF "CN=$SNI_B" <<<"$subject_b" \
  || { echo "FAIL: $SNI_B cert subject is '$subject_b'" >&2; exit 1; }

# Large payload passes through unchanged (checksum).
expected_md5=$(python3 -c "import hashlib; print(hashlib.md5(bytes(range(256)) * 4096).hexdigest())")
[[ "$(curl_sni "$SNI_A" "/big" | md5sum | cut -d' ' -f1)" == "$expected_md5" ]]
[[ "$(curl_sni "$SNI_B" "/big" | md5sum | cut -d' ' -f1)" == "$expected_md5" ]]

# Removing tunnel B does not disturb tunnel A; re-adding B works.
kill "$pid_b" 2>/dev/null || true
wait "$pid_b" 2>/dev/null || true
sleep 1
[[ "$(curl_sni "$SNI_A" "/")" == "body-a" ]]
start_bg "$LOG_DIR/client-sni-b.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-sni-b.toml"
pid_b=$!
end=$((SECONDS + 30))
while (( SECONDS < end )); do
  curl_sni "$SNI_B" "/" >/dev/null 2>&1 && break
  sleep 0.25
done
[[ "$(curl_sni "$SNI_B" "/")" == "body-b" ]]

# A second client (a different session) claiming the same domain is
# rejected: the server answers "owned by another session" (#11), which
# the client logs as `tunnel start failed`.
start_bg "$LOG_DIR/client-sni-c.log" \
  "$BIN_DIR/orbien" -c "$RUN_DIR/client-sni-c.toml"
wait_log "$LOG_DIR/client-sni-c.log" "owned by another session" 30
# The first tunnel still serves after the rejected registration.
[[ "$(curl_sni "$SNI_A" "/")" == "body-a" ]]

# Uniform failures: unknown SNI, no SNI, garbage — all close silently.
python3 "$script_dir/https_sni_check.py" uniform $VHOST_PORT

# ClientHello timeout: silent and partial-hello clients are cut off
# near the configured 2s, and a slow client does not block others.
python3 "$script_dir/https_sni_check.py" timeout $VHOST_PORT
python3 "$script_dir/https_sni_check.py" hold $VHOST_PORT 4 &
hold_pid=$!
sleep 0.5
[[ "$(curl_sni "$SNI_A" "/")" == "body-a" ]]
wait $hold_pid

echo "=== HTTPS SNI E2E PASS ==="
