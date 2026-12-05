#!/usr/bin/env python3
"""Hold one TCP connection open across a tunnel change: proves an
established connection keeps working after its tunnel is removed."""
import socket
import sys
import time

host = sys.argv[1]
port = int(sys.argv[2])
hold_secs = float(sys.argv[3]) if len(sys.argv) > 3 else 5


def exchange(conn, payload):
    conn.sendall(payload)
    buf = bytearray()
    while len(buf) < len(payload):
        chunk = conn.recv(len(payload) - len(buf))
        if not chunk:
            raise SystemExit(f"HELD FAIL: connection closed during {payload!r}")
        buf.extend(chunk)
    assert bytes(buf) == payload, f"HELD FAIL: echo mismatch for {payload!r}"


with socket.create_connection((host, port), timeout=10) as conn:
    conn.settimeout(10)
    exchange(conn, b"watch-held-1")
    print("HELD READY", flush=True)
    time.sleep(hold_secs)
    exchange(conn, b"watch-held-2")
print("HELD PASS")
