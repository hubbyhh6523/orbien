#!/usr/bin/env python3
"""Crafted-client P2P broker checks for orbien #7 slice 1.

No stock client sends P2pReq yet (the visitor side is a later
slice), so the authorization hole this slice closes is only
reachable by a hand-crafted client — which is exactly what this
script is. It logs in with a raw control stream (server must run
tcpMux=false, plain) and asserts:

  1. Pairing with a stock client whose tunnel is NOT marked
     `p2p.service` never completes: the initiator gets its
     P2pInfo, reports candidates, and no P2pReady ever arrives
     (the responder refused before reporting candidates).
  2. A duplicate broker token is rejected (P2pInfo with error,
     no second pairing).
  3. Self-pairing, a malformed token, and an unknown peer session
     are rejected the same way.
  4. A peer that never advertised `p2p-v2` (old client) is never
     paired and receives nothing.
  5. Pairing with a stock client whose tunnel IS marked
     `p2p.service = true` completes the broker handshake
     (P2pReady arrives). The data plane is not exercised.

Usage: p2p_attack.py HOST PORT TOKEN VICTIM_SESSION MARKED_SESSION
Prints PASS lines; exits non-zero on the first failure.
"""
import hashlib
import hmac as hmac_mod
import json
import secrets
import socket
import struct
import sys
import time

HOST, PORT, TOKEN, VICTIM_SID, MARKED_SID = (
    sys.argv[1],
    int(sys.argv[2]),
    sys.argv[3],
    sys.argv[4],
    sys.argv[5],
)

TYPE_P2P_REQ = ord("P")
TYPE_P2P_INFO = ord("p")
TYPE_P2P_ADDR = ord("N")
TYPE_P2P_READY = ord("R")


def send_msg(sock, type_byte, payload):
    body = json.dumps(payload).encode()
    sock.sendall(bytes([type_byte]) + struct.pack("<I", len(body)) + body)


def read_msg(sock, timeout):
    """One message, or (None, None) on timeout/close."""
    sock.settimeout(timeout)
    try:
        header = b""
        while len(header) < 5:
            chunk = sock.recv(5 - len(header))
            if not chunk:
                return None, None
            header += chunk
        mtype, length = header[0], struct.unpack("<I", header[1:5])[0]
        body = b""
        while len(body) < length:
            chunk = sock.recv(length - len(body))
            if not chunk:
                return None, None
            body += chunk
        return mtype, json.loads(body) if body else {}
    except (socket.timeout, TimeoutError):
        return None, None


def wait_for(sock, want_type, timeout):
    """Read until a message of want_type arrives or timeout.

    Returns its payload, or None. Other message types (Ping,
    ReqDataConn, ...) are skipped.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        mtype, payload = read_msg(sock, max(0.1, deadline - time.time()))
        if mtype is None:
            return None
        if mtype == want_type:
            return payload
    return None


def login(user, capabilities):
    s = socket.create_connection((HOST, PORT), timeout=10)
    send_msg(s, ord("H"), {})
    mtype, challenge = read_msg(s, 5)
    assert mtype == ord("C"), f"expected Challenge, got {mtype!r}"
    version = "0.2.0"
    hostname = "p2p-attack"
    msg = "\n".join(
        [
            "login",
            challenge["nonce"],
            "",
            user,
            hostname,
            "0",
            version,
            ",".join(capabilities),
        ]
    )
    response = hmac_mod.new(
        TOKEN.encode(), msg.encode(), hashlib.sha256
    ).hexdigest()
    send_msg(
        s,
        ord("A"),
        {
            "version": version,
            "hostname": hostname,
            "os": "linux",
            "arch": "x86_64",
            "user": user,
            "timestamp": int(time.time()),
            "session_id": "",
            "pool_count": 0,
            "challenge_response": response,
            "client_nonce": secrets.token_hex(32),
            "capabilities": capabilities,
        },
    )
    mtype, resp = read_msg(s, 5)
    assert mtype == ord("a"), f"expected LoginResp, got {mtype!r} {resp!r}"
    assert not resp.get("error"), f"login rejected: {resp}"
    return s, resp["session_id"], resp.get("capabilities", [])


def p2p_req(sock, peer_sid, token, tunnel_name):
    send_msg(
        sock,
        TYPE_P2P_REQ,
        {
            "peer_session_id": peer_sid,
            "token": token,
            "tunnel_name": tunnel_name,
        },
    )


def rejected(sock, timeout=2):
    """Broker rejection arrives as P2pInfo with a non-empty
    error (slice 2: visitors fail fast instead of timing out)."""
    info = wait_for(sock, TYPE_P2P_INFO, timeout)
    return info is not None and bool(info.get("error"))


def check(label, cond):
    if not cond:
        print(f"FAIL: {label}", file=sys.stderr)
        sys.exit(1)
    print(f"PASS: {label}")


attacker, attacker_sid, server_caps = login(
    "p2p-attacker", ["challenge-auth-v1", "p2p-v2"]
)
check("server advertises p2p-v2", "p2p-v2" in server_caps)

# 1. Unmarked tunnel on a stock client: handshake never completes.
p2p_req(attacker, VICTIM_SID, "atk-1", "cfg")
info = wait_for(attacker, TYPE_P2P_INFO, 5)
check(
    "initiator receives P2pInfo for unmarked tunnel",
    info is not None and not info.get("error"),
)
send_msg(
    attacker,
    TYPE_P2P_ADDR,
    {"token": "atk-1", "candidates": "127.0.0.1:40001"},
)
ready = wait_for(attacker, TYPE_P2P_READY, 3)
check("unmarked tunnel: responder refuses, no P2pReady", ready is None)

# 2. Duplicate token while the first pairing is still pending.
p2p_req(attacker, VICTIM_SID, "atk-1", "cfg")
check("duplicate broker token rejected", rejected(attacker))

# 3. Self-pairing, malformed token, unknown peer.
p2p_req(attacker, attacker_sid, "atk-self", "cfg")
check("self-pairing rejected", rejected(attacker))
p2p_req(attacker, VICTIM_SID, "bad token!", "cfg")
check("malformed token rejected", rejected(attacker))
p2p_req(attacker, "0123456789abcdef", "atk-unknown", "cfg")
check("unknown peer rejected", rejected(attacker))

# 4. Old client (no p2p-v2) is never paired and receives nothing.
# A slice-2 plaintext client advertises only p2p-v1: same refusal,
# no downgrade path.
old, old_sid, _ = login("p2p-old", ["challenge-auth-v1", "p2p-v1"])
p2p_req(attacker, old_sid, "atk-old", "cfg")
check("old client never paired", rejected(attacker))
check(
    "old client receives no P2pInfo",
    wait_for(old, TYPE_P2P_INFO, 1) is None,
)

# 5. Marked service tunnel: broker handshake completes.
p2p_req(attacker, MARKED_SID, "atk-marked", "svc")
info = wait_for(attacker, TYPE_P2P_INFO, 5)
check(
    "marked tunnel: initiator receives P2pInfo",
    info is not None and not info.get("error"),
)
send_msg(
    attacker,
    TYPE_P2P_ADDR,
    {"token": "atk-marked", "candidates": "127.0.0.1:40001"},
)
ready = wait_for(attacker, TYPE_P2P_READY, 5)
check("marked tunnel: P2pReady arrives", ready is not None)
check(
    "marked tunnel: P2pReady names the tunnel",
    ready.get("tunnel_name") == "svc",
)

print("p2p_attack: all checks passed")
