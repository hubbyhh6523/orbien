#!/usr/bin/env bash
# P2P direct-vs-relay benchmark (#7 slice 4).
#
# Starts a throwaway server + service client + visitor client +
# TCP echo backend on this machine and measures, for both paths:
#   relay   127.0.0.1:$REMOTE_PORT   (through the server)
#   direct  127.0.0.1:$VISITOR_PORT  (hole-punched KCP channel)
# latency (ping-pong) and throughput (echo of BENCH_BYTES).
#
# Loopback numbers are NOT representative of a real LAN/WAN: on
# loopback the relay hop is nearly free, so direct can look no
# faster (or slower — KCP + encryption overhead). The point of
# running it in CI is a smoke signal + rough magnitudes. For the
# real comparison run it on the LAN (e.g. teddysun) where the
# server is remote: point SERVER_ADDR at the real server and set
# BENCH_EXTERNAL_SERVER=1 to skip starting a local one — then
# "relay" really crosses the WAN while "direct" stays local.
# (External mode still starts both clients + echo locally; the
# service tunnel's remotePort must be free on that server.)
#
# Usage:
#   cargo build --release --locked
#   bash scripts/p2p-benchmark.sh
# Env: BIN_DIR (default target/release), BENCH_BYTES (default
# 16777216), BENCH_ROUNDS (default 200), SERVER_PORT,
# REMOTE_PORT, VISITOR_PORT, ECHO_PORT.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${BIN_DIR:-$ROOT/target/release}"
SERVER_PORT="${SERVER_PORT:-49950}"
REMOTE_PORT="${REMOTE_PORT:-19010}"
VISITOR_PORT="${VISITOR_PORT:-12232}"
ECHO_PORT="${ECHO_PORT:-18090}"
BENCH_BYTES="${BENCH_BYTES:-16777216}"
BENCH_ROUNDS="${BENCH_ROUNDS:-200}"
SERVER_ADDR="${SERVER_ADDR:-127.0.0.1:$SERVER_PORT}"
# Throwaway credentials for this local run only.
TOKEN="p2p-benchmark-throwaway"
KEY="AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

for bin in orbien orbien-server; do
  [[ -x "$BIN_DIR/$bin" ]] || {
    echo "missing $BIN_DIR/$bin — build first: cargo build --release --locked" >&2
    exit 1
  }
done
command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }

WORK="$(mktemp -d)"
pids=()
cleanup() {
  set +e
  for pid in "${pids[@]:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

start_bg() { # logfile cmd...
  local logfile="$1"; shift
  "$@" >>"$logfile" 2>&1 &
  pids+=($!)
}

wait_tcp() { # port
  local end=$((SECONDS + 30))
  while (( SECONDS < end )); do
    (echo >/dev/tcp/127.0.0.1/"$1") 2>/dev/null && return 0
    sleep 0.25
  done
  echo "timeout waiting for 127.0.0.1:$1" >&2
  return 1
}

if [[ "${BENCH_EXTERNAL_SERVER:-}" != "1" ]]; then
  cat >"$WORK/server.toml" <<EOF
listen = "127.0.0.1:$SERVER_PORT"
[auth]
type = "token"
token = "$TOKEN"
[transport]
tcpMux = false
EOF
  start_bg "$WORK/server.log" "$BIN_DIR/orbien-server" -c "$WORK/server.toml"
  wait_tcp "$SERVER_PORT"
fi

start_bg "$WORK/echo.log" python3 "$ROOT/tests/e2e/tcp_echo.py" 127.0.0.1 "$ECHO_PORT"
wait_tcp "$ECHO_PORT"

cat >"$WORK/responder.toml" <<EOF
server = "$SERVER_ADDR"
user = "p2p-bench-responder"
[auth]
type = "token"
token = "$TOKEN"
[transport]
tcpMux = false
[transport.tls]
insecureSkipVerify = true
[p2p]
stunServers = []
timeoutSecs = 5
[[tunnels]]
name = "svc"
protocol = "tcp"
service = "127.0.0.1:$ECHO_PORT"
remotePort = $REMOTE_PORT
p2p = { service = true, secretKey = "$KEY" }
EOF
start_bg "$WORK/responder.log" "$BIN_DIR/orbien" -c "$WORK/responder.toml"

sid=""
for _ in $(seq 1 80); do
  if [[ -s "$WORK/responder.toml.session_id" ]]; then
    sid="$(cat "$WORK/responder.toml.session_id")"
    [[ -n "$sid" ]] && break
  fi
  sleep 0.25
done
[[ -n "$sid" ]] || { echo "responder never logged in" >&2; tail -n 40 "$WORK/responder.log" >&2; exit 1; }

cat >"$WORK/visitor.toml" <<EOF
server = "$SERVER_ADDR"
user = "p2p-bench-visitor"
[auth]
type = "token"
token = "$TOKEN"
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
peerSessionId = "$sid"
tunnelName = "svc"
secretKey = "$KEY"
EOF
start_bg "$WORK/visitor.log" "$BIN_DIR/orbien" -c "$WORK/visitor.toml"

# Direct must actually be up before measuring it (allowRelay=false
# above, so echo via the visitor can only be the direct channel).
direct_ok=0
for _ in $(seq 1 60); do
  # Log lines carry ANSI color codes around the field names
  # (state<ESC>[0m<ESC>[2m=<ESC>[0mDirect), so strip them first.
  if sed 's/\x1b\[[0-9;]*m//g' "$WORK/visitor.log" 2>/dev/null | grep -q "state=Direct"; then
    direct_ok=1; break
  fi
  sleep 0.5
done
if [[ $direct_ok -ne 1 ]]; then
  echo "visitor never reached Direct; last visitor log lines:" >&2
  tail -n 40 "$WORK/visitor.log" >&2
  exit 1
fi
wait_tcp "$REMOTE_PORT"
wait_tcp "$VISITOR_PORT"

echo "P2P benchmark: server=$SERVER_ADDR bytes=$BENCH_BYTES rounds=$BENCH_ROUNDS"
echo "(loopback relay hop is nearly free — see script header)"
python3 - "$REMOTE_PORT" "$VISITOR_PORT" "$BENCH_BYTES" "$BENCH_ROUNDS" <<'PY'
import socket, sys, threading, time

relay_port, direct_port, total, rounds = (int(x) for x in sys.argv[1:5])

def measure(port):
    # Latency: ping-pong small messages on one connection.
    with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
        msg = b"x" * 64
        s.sendall(msg); s.recv(64)  # warm-up
        t0 = time.perf_counter()
        for _ in range(rounds):
            s.sendall(msg)
            got = b""
            while len(got) < len(msg):
                chunk = s.recv(len(msg) - len(got))
                if not chunk:
                    raise ConnectionError("echo closed early")
                got += chunk
        rtt_ms = (time.perf_counter() - t0) / rounds * 1000
    # Throughput: stream `total` bytes through the echo, full duplex.
    with socket.create_connection(("127.0.0.1", port), timeout=60) as s:
        payload = b"y" * 65536
        received = [0]
        def reader():
            next_mark = total // 4
            while received[0] < total:
                chunk = s.recv(262144)
                if not chunk:
                    break
                received[0] += len(chunk)
                if received[0] >= next_mark:
                    # Progress marks: a stall shows up as one long
                    # gap instead of a uniformly slow transfer.
                    print(f"  ... {received[0]}/{total} bytes "
                          f"at {time.perf_counter() - t0:.2f}s", flush=True)
                    next_mark += total // 4
        th = threading.Thread(target=reader)
        t0 = time.perf_counter()
        th.start()
        sent = 0
        while sent < total:
            n = min(len(payload), total - sent)
            s.sendall(payload[:n])
            sent += n
        th.join()
        elapsed = time.perf_counter() - t0
        if received[0] != total:
            raise ConnectionError(f"echo short: {received[0]}/{total}")
    return rtt_ms, total / elapsed / 1e6  # MB/s

results = {}
for name, port in [("relay", relay_port), ("direct", direct_port)]:
    rtt, mbps = measure(port)
    results[name] = (rtt, mbps)
    print(f"{name:7s} rtt {rtt:8.3f} ms   throughput {mbps:9.2f} MB/s")
r, d = results["relay"], results["direct"]
if r[1] > 0:
    print(f"direct/relay throughput ratio: {d[1] / r[1]:.2f}x "
          f"(loopback only — not a LAN/WAN claim)")
PY
