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
# 16777216), BENCH_ROUNDS (default 200 per connection),
# BENCH_CONCURRENCY (default 1; e.g. 1,16,64,256), SERVER_PORT,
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
BENCH_CONCURRENCY="${BENCH_CONCURRENCY-1}"
if [[ ! $BENCH_CONCURRENCY =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ||
      ! $BENCH_BYTES =~ ^[1-9][0-9]*$ || ! $BENCH_ROUNDS =~ ^[1-9][0-9]*$ ]]; then
  echo 'expected positive BENCH_BYTES, BENCH_ROUNDS and comma-separated positive BENCH_CONCURRENCY' >&2
  exit 2
fi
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

python3 - "$BENCH_BYTES" "$BENCH_CONCURRENCY" <<'PY'
import sys
if max(map(int, sys.argv[2].split(','))) > int(sys.argv[1]):
    sys.exit('BENCH_BYTES must allow at least one byte per connection')
PY

WORK="$(mktemp -d)"
pids=()
cleanup() {
  set +e
  for pid in "${pids[@]:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
  done
  wait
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
  # A TCP readiness probe would consume a stream at the 256-slot limit.
  if grep -Fq "P2P visitor listening (tcp)" "$WORK/visitor.log" &&
     sed 's/\x1b\[[0-9;]*m//g' "$WORK/visitor.log" 2>/dev/null | grep "state=Direct" >/dev/null; then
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

echo "P2P benchmark: server=$SERVER_ADDR bytes=$BENCH_BYTES rounds=$BENCH_ROUNDS concurrency=$BENCH_CONCURRENCY"
echo "(loopback relay hop is nearly free — see script header)"
python3 - "$REMOTE_PORT" "$VISITOR_PORT" "$BENCH_BYTES" "$BENCH_ROUNDS" "$BENCH_CONCURRENCY" <<'PY'
import asyncio
import sys
import time
from statistics import median

relay_port, direct_port, total, rounds = map(int, sys.argv[1:5])
levels = list(map(int, sys.argv[5].split(',')))
msg = b'x' * 64
payload = b'y' * 65536


async def ping(reader, writer):
    writer.write(msg)
    await writer.drain()
    if await asyncio.wait_for(reader.readexactly(len(msg)), 30) != msg:
        raise ValueError('wrong ping echo')


async def latency(reader, writer):
    samples = []
    for _ in range(rounds):
        start = time.perf_counter_ns()
        await ping(reader, writer)
        samples.append(time.perf_counter_ns() - start)
    return samples


async def send(writer, size):
    while size:
        chunk = payload[:size]
        writer.write(chunk)
        await asyncio.wait_for(writer.drain(), 60)
        size -= len(chunk)


async def receive(reader, size):
    while size:
        chunk = await asyncio.wait_for(reader.read(min(size, len(payload))), 60)
        if not chunk:
            raise ConnectionError(f'echo closed with {size} bytes outstanding')
        if chunk != payload[:len(chunk)]:
            raise ValueError('wrong throughput echo')
        size -= len(chunk)


async def measure(port, count):
    connections = []

    async def connect():
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        connections.append((reader, writer))
        await ping(reader, writer)

    try:
        # Warm every connection before starting any timed round.
        await asyncio.wait_for(asyncio.gather(*(connect() for _ in range(count))), 30)
        batches = await asyncio.gather(*(latency(r, w) for r, w in connections))
        samples = sorted(ns / 1e6 for batch in batches for ns in batch)

        # Fixed aggregate budget, full duplex to avoid echo backpressure.
        share, extra = divmod(total, count)
        streams = []
        for i, (reader, writer) in enumerate(connections):
            size = share + (i < extra)
            streams.extend((send(writer, size), receive(reader, size)))
        start = time.perf_counter()
        await asyncio.gather(*streams)
        return samples, total / (time.perf_counter() - start) / 1e6
    finally:
        for _, writer in connections:
            writer.close()


async def main():
    for count in levels:
        rates = {}
        for name, port in [('relay', relay_port), ('direct', direct_port)]:
            print(f'measuring {name} concurrency={count}', flush=True)
            samples, rate = await measure(port, count)
            n = len(samples)
            rates[name] = rate
            print(f'{name} concurrency={count} samples={n} rtt_ms '
                  f'mean={sum(samples)/n:.3f} p50={median(samples):.3f} '
                  f'p95={samples[(95*n-1)//100]:.3f} p99={samples[(99*n-1)//100]:.3f} '
                  f'throughput={rate:.2f} MB/s', flush=True)
        print(f"direct/relay throughput ratio: {rates['direct']/rates['relay']:.2f}x "
              f"(concurrency={count}, not a LAN/WAN claim)")


asyncio.run(main())
PY
