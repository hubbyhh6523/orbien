#!/usr/bin/env python3
"""Client-side checks for the HTTPS SNI gateway (#9 E2E).

Modes:
  uniform <port>  -- unknown SNI, no SNI, and garbage bytes must all end
                     the same way: connection closed, zero bytes received,
                     within 2s.
  timeout <port>  -- a silent connection and a partial-hello connection
                     must both be cut off near the configured 2s ClientHello
                     timeout (assert 1s < close < 5s).
  hold <port> <secs> -- open a connection and send nothing for <secs>;
                     used to prove a slow client does not block others
                     (the shell curls a good tunnel while this runs).
"""
import socket
import ssl
import sys
import time

PORT = int(sys.argv[2])


def time_close(make_conn):
    """Connect via make_conn(), return (seconds until EOF, bytes received)."""
    s = make_conn()
    start = time.monotonic()
    got = b""
    s.settimeout(10)
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            got += chunk
    except (socket.timeout, ssl.SSLError, ConnectionResetError):
        pass
    finally:
        s.close()
    return time.monotonic() - start, got


def tls_conn(server_hostname):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    try:
        return ctx.wrap_socket(raw, server_hostname=server_hostname)
    except (ssl.SSLError, ConnectionResetError, OSError):
        # The gateway closed the connection during the handshake, and
        # wrap_socket already closed the raw socket: report EOF.
        return _EofSocket()


class _EofSocket:
    """Stand-in for a socket the peer already closed: recv() -> b''."""

    def settimeout(self, *args):
        pass

    def recv(self, *args):
        return b""

    def close(self):
        pass


def raw_conn(payload: bytes):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    if payload:
        s.sendall(payload)
    return s


def uniform():
    cases = [
        ("unknown SNI", lambda: tls_conn("unknown.test.local")),
        ("no SNI", lambda: tls_conn(None)),
        ("garbage", lambda: raw_conn(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")),
    ]
    for label, make in cases:
        secs, got = time_close(make)
        assert got == b"", f"{label}: expected zero bytes, got {got!r}"
        assert secs < 2, f"{label}: took {secs:.2f}s to close, expected < 2s"
        print(f"uniform {label}: closed in {secs:.2f}s, 0 bytes")
    print("uniform: PASS")


def timeout():
    # Silent connection.
    secs, got = time_close(lambda: raw_conn(b""))
    assert got == b"", f"silent: expected zero bytes, got {got!r}"
    assert 1.0 < secs < 5.0, f"silent: closed after {secs:.2f}s, expected near the 2s timeout"
    print(f"timeout silent: closed in {secs:.2f}s")
    # Partial ClientHello, then stall.
    secs, got = time_close(lambda: raw_conn(b"\x16\x03\x01\x00\xf0\x01\x00\x00\xec\x03"))
    assert got == b"", f"partial: expected zero bytes, got {got!r}"
    assert 1.0 < secs < 5.0, f"partial: closed after {secs:.2f}s, expected near the 2s timeout"
    print(f"timeout partial: closed in {secs:.2f}s")
    print("timeout: PASS")


def hold():
    secs = float(sys.argv[3])
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    print(f"holding a silent connection for {secs}s ...", flush=True)
    time.sleep(secs)
    s.close()
    print("hold: done", flush=True)


if __name__ == "__main__":
    mode = sys.argv[1]
    {"uniform": uniform, "timeout": timeout, "hold": hold}[mode]()
