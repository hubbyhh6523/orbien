#!/usr/bin/env python3
"""E2E - 16: operator-side rate limiting (#5 slice 2).

Verifies, against a live server + clients:
- throughput: the operator's global 8 Mbps cap binds even when the
  client asks for no limit, or for a 100 Mbps server-side limit; a
  per-token 4 Mbps cap binds tighter than the global 8 Mbps;
- maxConnections: TCP 2 -> 3rd connection refused; HTTP 1 -> 2nd
  concurrent request gets 503; TCPMUX 1 -> 2nd connection closes
  silently; a freed slot admits a new connection again;
- per-token counting: /api/v1/system/tokens shows active_conns 1
  while a connection of that token lives, 0 after it closes.

Throughput is measured through the echo backend, counting only bytes
actually echoed back. The limiter's token bucket is shared by both
directions of a connection, so an echo round trip costs two tokens
per echoed byte: the expected echo rate is HALF the configured rate
(8 Mbps -> 0.5 MB/s). The bucket starts full (burst = 1 second of
rate), so each measurement drains one burst first (round-trip bytes)
and then sends for 20 s; the expected total is the steady echo rate
x 20 s within +/-5%.
"""
import hashlib
import http.client
import http.cookiejar
import json
import os
import socket
import sys
import threading
import time
import urllib.request

BASE = sys.argv[1]              # e.g. http://127.0.0.1:49571
HOST = sys.argv[2]
TCP_OP = int(sys.argv[3])
TCP_100 = int(sys.argv[4])
TCP_MAX2 = int(sys.argv[5])
TCP_TOKEN = int(sys.argv[6])
HTTP_GW = int(sys.argv[7])
MUX_PORT = int(sys.argv[8])
USER = os.environ.get("DASHBOARD_USER", "admin")
PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "e2e-op-pass-16")
E2E_TOKEN = os.environ.get("E2E_TOKEN", "e2e-accept-token")
CAPPED_TOKEN = os.environ.get("CAPPED_TOKEN", "e2e-capped-token")

CHUNK = 256 * 1024
ZERO = bytes(CHUNK)

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def api(path, data=None):
    req = urllib.request.Request(BASE + path, data=data)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with opener.open(req, timeout=10) as resp:
        return json.load(resp)


def fail(msg):
    raise SystemExit(f"OPERATOR LIMITS FAIL: {msg}")


def short_id(token):
    return hashlib.sha256(token.encode()).hexdigest()[:16]


def recv_exact(c, n):
    got = bytearray()
    while len(got) < n:
        chunk = c.recv(n - len(got))
        if not chunk:
            fail("connection closed early while reading echo")
        got.extend(chunk)
    return bytes(got)


api("/api/v1/auth/login", json.dumps({"username": USER, "password": PASSWORD}).encode())
print("login ok", flush=True)


def tunnel_info(name):
    return api(f"/api/v1/tunnels/{name}")["data"]


def wait_for(fn, desc, timeout=30):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            ok, last = fn()
        except Exception as exc:  # tunnel not registered yet, etc.
            last = f"error: {exc}"
            ok = False
        if ok:
            return last
        time.sleep(0.25)
    fail(f"{desc} (last={last!r})")


for name in ("tcp-op", "tcp-100", "tcp-max2", "tcp-tokencap", "http-max1", "mux-max1"):
    wait_for(lambda n=name: (True, tunnel_info(n)), f"tunnel {name} never appeared")
print("tunnels registered", flush=True)


def token_conns(token):
    items = api("/api/v1/system/tokens")["data"]["tokens"]
    for item in items:
        if item["token"] == short_id(token):
            return item["activeConns"]
    return None


# --- per-token counting: 1 live connection -> 1, closed -> 0 ---------
conn = socket.create_connection((HOST, TCP_OP), timeout=10)
conn.sendall(b"x" * 1024)
recv_exact(conn, 1024)


def counting_one():
    n = token_conns(E2E_TOKEN)
    return (n == 1, n)


wait_for(counting_one, "token active_conns did not reach 1 while a connection lives", 10)
print("token counting live ok: active_conns=1", flush=True)
conn.close()


def counting_zero():
    n = token_conns(E2E_TOKEN)
    return (n in (0, None), n)


wait_for(counting_zero, "token active_conns did not return to 0 after close", 10)
print("token counting closed ok: active_conns=0", flush=True)


# --- throughput: drain one burst, then 20 s of echo at half rate -----
def measure_throughput(port, drain_bytes, seconds, expected_bytes, label):
    c = socket.create_connection((HOST, port), timeout=30)
    c.settimeout(60)
    # Drain: round-trip drain_bytes through the echo. The first
    # burst-sized chunk goes at full speed, the rest at the capped rate.
    sent = 0
    while sent < drain_bytes:
        step = min(CHUNK, drain_bytes - sent)
        c.sendall(ZERO[:step])
        recv_exact(c, step)
        sent += step
    # Measure: send chunk by chunk, counting only echoed bytes, so
    # bytes still sitting in socket buffers are never counted.
    echoed = 0
    end = time.time() + seconds
    while time.time() < end:
        c.sendall(ZERO)
        recv_exact(c, CHUNK)
        echoed += CHUNK
    c.close()
    low = expected_bytes * 0.95
    high = expected_bytes * 1.05
    print(f"throughput {label}: {echoed} echoed bytes in {seconds}s "
          f"(want {low:.0f}..{high:.0f})", flush=True)
    if not low <= echoed <= high:
        fail(f"throughput {label}: {echoed} bytes, want {low:.0f}..{high:.0f}")


# Operator 8 Mbps, client asks for nothing: echo rate 0.5 MB/s.
measure_throughput(TCP_OP, 1 * 1024 * 1024, 20, 10 * 1024 * 1024, "operator-8")
# Client server-side 100 Mbps + operator 8: still 8 (echo 0.5 MB/s).
measure_throughput(TCP_100, 1 * 1024 * 1024, 20, 10 * 1024 * 1024, "client-100-operator-8")
# Per-token 4 Mbps beats the global 8: echo rate 0.25 MB/s.
measure_throughput(TCP_TOKEN, 512 * 1024, 20, 5 * 1024 * 1024, "token-4")
print("throughput ok", flush=True)


# --- TCP maxConnections: 2 live -> 3rd refused, freed slot re-admits --
def echo_check(port, payload, timeout=10):
    c = socket.create_connection((HOST, port), timeout=timeout)
    c.settimeout(timeout)
    c.sendall(payload)
    got = recv_exact(c, len(payload))
    assert got == payload
    return c


held1 = echo_check(TCP_MAX2, b"ping1")
held2 = echo_check(TCP_MAX2, b"ping2")
third = socket.create_connection((HOST, TCP_MAX2), timeout=10)
third.settimeout(5)
third.sendall(b"ping3")
try:
    data = third.recv(16)
except (socket.timeout, ConnectionResetError) as exc:
    # Either the server closed cleanly (FIN -> recv b"") or it
    # dropped the socket with our unread "ping3" still in its
    # receive buffer (RST -> ConnectionResetError). Both are a
    # refusal; which one arrives is a race on packet timing.
    if isinstance(exc, socket.timeout):
        fail("3rd TCP connection was not refused (still open after 5s)")
    data = b""
if data:
    fail(f"3rd TCP connection got data instead of a close: {data!r}")
third.close()
print("tcp maxConnections refused 3rd connection", flush=True)
held1.close()
time.sleep(0.5)
freed = echo_check(TCP_MAX2, b"ping4")
freed.close()
held2.close()
print("tcp maxConnections freed slot re-admits", flush=True)


# --- HTTP maxConnections: 1 live -> 2nd concurrent request gets 503 --
def http_raw(path, host, timeout=15):
    c = socket.create_connection((HOST, HTTP_GW), timeout=timeout)
    c.settimeout(timeout)
    c.sendall(
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    )
    return c


def read_status(c):
    buf = b""
    while b"\r\n" not in buf:
        chunk = c.recv(4096)
        if not chunk:
            return None
        buf += chunk
    return int(buf.split(b" ")[1])


slow_result = {}


def slow_request():
    c = http_raw("/slow?secs=8", "op.test.local")
    slow_result["status"] = read_status(c)
    c.close()


t = threading.Thread(target=slow_request)
t.start()
time.sleep(1.5)  # the slow request holds the route slot
second = http_raw("/", "op.test.local")
status2 = read_status(second)
second.close()
t.join(timeout=15)
if status2 != 503:
    fail(f"2nd HTTP request got {status2}, want 503")
if slow_result.get("status") != 200:
    fail(f"slow HTTP request got {slow_result.get('status')}, want 200")
print("http maxConnections 503 ok", flush=True)


# --- TCPMUX maxConnections: 1 live -> 2nd closes silently ------------
def mux_conn(name, payload, timeout=10):
    c = socket.create_connection((HOST, MUX_PORT), timeout=timeout)
    c.settimeout(timeout)
    c.sendall(f"ORBIEN-TCPMUX {name}\n".encode() + payload)
    got = recv_exact(c, len(payload))
    assert got == payload
    return c


mux1 = mux_conn("mux-max1", b"ping")
mux2 = socket.create_connection((HOST, MUX_PORT), timeout=10)
mux2.settimeout(5)
mux2.sendall(b"ORBIEN-TCPMUX mux-max1\nping")
try:
    data = mux2.recv(16)
except (socket.timeout, ConnectionResetError) as exc:
    # Same FIN-vs-RST race as the TCP cap check: the server may
    # drop the socket with the "ping" bytes still unread.
    if isinstance(exc, socket.timeout):
        fail("2nd TCPMUX connection was not refused (still open after 5s)")
    data = b""
if data:
    fail(f"2nd TCPMUX connection got data instead of a silent close: {data!r}")
mux2.close()
print("tcpmux maxConnections refused 2nd connection", flush=True)
mux1.close()
time.sleep(0.5)
mux3 = mux_conn("mux-max1", b"ping")
mux3.close()
print("tcpmux maxConnections freed slot re-admits", flush=True)

print("OPERATOR LIMITS E2E ALL PASS")
