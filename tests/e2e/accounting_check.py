#!/usr/bin/env python3
"""E2E - 15: traffic accounting (#5).

Verifies, against a live server + TCP tunnel:
- bytes of a still-open connection are visible in the API counters
  (live accounting);
- after close, cumulative totals equal the known payload exactly,
  per tunnel and server-wide, in the API and in /metrics;
- /metrics families are contiguous (all in-samples before out-samples).
"""
import http.client
import http.cookiejar
import json
import os
import socket
import sys
import time
import urllib.request

BASE = sys.argv[1]          # e.g. http://127.0.0.1:49561
REMOTE_HOST = sys.argv[2]
REMOTE_PORT = int(sys.argv[3])
TUNNEL = sys.argv[4] if len(sys.argv) > 4 else "acct-e2e"
USER = os.environ.get("DASHBOARD_USER", "admin")
PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "e2e-acct-pass-15")

HALF = 512 * 1024
TOTAL = 1024 * 1024

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def api(path, data=None):
    req = urllib.request.Request(BASE + path, data=data)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with opener.open(req, timeout=10) as resp:
        return json.load(resp)


# Login first (the checker waits for the tunnel via the API, so no
# probe connection is opened against the tunnel itself — even an
# empty probe would count toward connectionsTotal).
api("/api/v1/auth/login", json.dumps({"username": USER, "password": PASSWORD}).encode())
print("login ok", flush=True)


def tunnel_info():
    return api(f"/api/v1/tunnels/{TUNNEL}")["data"]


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
    raise SystemExit(f"ACCOUNTING FAIL: {desc} (last={last!r})")


wait_for(lambda: (True, tunnel_info()), "tunnel never appeared in the API")
print("tunnel registered", flush=True)

# Open one connection, send half the payload, keep it open.
conn = socket.create_connection((REMOTE_HOST, REMOTE_PORT), timeout=10)
half = bytes(range(256)) * 2048  # exactly 512 KiB, deterministic
assert len(half) == HALF
conn.sendall(half)
got = bytearray()
while len(got) < HALF:
    chunk = conn.recv(min(65536, HALF - len(got)))
    if not chunk:
        raise SystemExit("ACCOUNTING FAIL: echo closed early (first half)")
    got.extend(chunk)
assert bytes(got) == half, "echo mismatch (first half)"


def live_ok():
    t = tunnel_info()
    return (t["totalTrafficIn"] >= HALF, t)


info = wait_for(live_ok, "live totalTrafficIn did not move while connection open")
print(f"live accounting ok: totalTrafficIn={info['totalTrafficIn']}", flush=True)

conn.sendall(half)
got = bytearray()
while len(got) < HALF:
    chunk = conn.recv(min(65536, HALF - len(got)))
    if not chunk:
        raise SystemExit("ACCOUNTING FAIL: echo closed early (second half)")
    got.extend(chunk)
assert bytes(got) == half, "echo mismatch (second half)"
conn.close()


def totals_ok():
    t = tunnel_info()
    s = api("/api/v1/system/stats")["data"]
    ok = (
        t["totalTrafficIn"] == TOTAL
        and t["totalTrafficOut"] == TOTAL
        and t["connectionsTotal"] == 1
        and s["totalTrafficIn"] == TOTAL
        and s["totalTrafficOut"] == TOTAL
        and s["connectionsTotal"] == 1
    )
    return (ok, (t, s))


t, s = wait_for(totals_ok, "cumulative totals did not reach payload after close")
print(
    f"totals ok: tunnel in={t['totalTrafficIn']} out={t['totalTrafficOut']} "
    f"conns={t['connectionsTotal']}",
    flush=True,
)

# /metrics: cumulative totals, connections, family contiguity.
req = urllib.request.Request(BASE + "/metrics")
with opener.open(req, timeout=10) as resp:
    text = resp.read().decode()


def has(line):
    return line in text


assert has(f'orbien_proxy_traffic_in_bytes_total{{proxy="{TUNNEL}"}} {TOTAL}\n'), (
    "metrics in total"
)
assert has(f'orbien_proxy_traffic_out_bytes_total{{proxy="{TUNNEL}"}} {TOTAL}\n'), (
    "metrics out total"
)
assert has("orbien_connections_total 1\n"), "metrics connections total"
assert has(f'orbien_proxy_connections_total{{proxy="{TUNNEL}"}} 1\n'), (
    "metrics per-proxy connections total"
)
first_out = text.find("orbien_proxy_traffic_out_bytes_total{")
last_in = text.rfind("orbien_proxy_traffic_in_bytes_total{")
assert 0 <= last_in < first_out, "per-proxy traffic families interleaved"
print("metrics ok", flush=True)
print("ACCOUNTING E2E ALL PASS")
