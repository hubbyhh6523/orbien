#!/usr/bin/env python3
"""Verify a TCPMUX tunnel (#6 slice 2) over a shared port.

Usage:
  tcpmux_check.py echo <host> <port> <name> <byte> <size>
      Send `ORBIEN-TCPMUX <name>` plus <size> bytes of <byte>, read the
      echo back and verify every byte matches (catches cross-talk
      between two services sharing the port).
  tcpmux_check.py expect-close <host> <port> <mode>
      mode is malformed | oversize | unknown | idle: send the bad
      prefix (or nothing) and expect the server to close the
      connection silently, with no bytes back.
"""
import socket
import sys
import time

host = sys.argv[1]
port = int(sys.argv[2])
cmd = sys.argv[3]


def recv_exact(conn, n, timeout=10):
    conn.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


if cmd == "echo":
    name = sys.argv[4]
    byte = sys.argv[5].encode()[0]
    size = int(sys.argv[6])
    payload = bytes([byte]) * size
    received = None
    for _ in range(40):
        try:
            with socket.create_connection((host, port), timeout=5) as conn:
                # Prefix and first payload bytes in one write, like a
                # real visitor: the server must split them itself.
                conn.sendall(b"ORBIEN-TCPMUX " + name.encode() + b"\n" + payload)
                received = recv_exact(conn, size)
            break
        except (ConnectionRefusedError, TimeoutError, OSError):
            time.sleep(0.25)
    if received != payload:
        got = 0 if received is None else len(received)
        raise SystemExit(f"TCPMUX FAIL {name}: sent={size} got={got}")
    print(f"TCPMUX PASS {name} size={size}", flush=True)

elif cmd == "expect-close":
    mode = sys.argv[4]
    with socket.create_connection((host, port), timeout=5) as conn:
        conn.settimeout(10)
        if mode == "malformed":
            conn.sendall(b"HELLO\n")
        elif mode == "oversize":
            conn.sendall(b"x" * 300)
        elif mode == "unknown":
            conn.sendall(b"ORBIEN-TCPMUX no-such-tunnel\nPING")
        elif mode == "idle":
            pass  # Send nothing; the prefix timeout must close us.
        else:
            raise SystemExit(f"unknown mode {mode}")
        try:
            data = conn.recv(4096)
        except socket.timeout:
            raise SystemExit(f"TCPMUX FAIL {mode}: connection not closed in time")
        if data != b"":
            raise SystemExit(f"TCPMUX FAIL {mode}: got bytes back: {data!r}")
    print(f"TCPMUX PASS {mode} closed silently", flush=True)

else:
    raise SystemExit(f"unknown command {cmd}")
