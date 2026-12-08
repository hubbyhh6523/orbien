#!/usr/bin/env python3
"""Minimal STUN Binding server stub for the P2P NAT E2E (#7).

Answers Binding Requests with XOR-MAPPED-ADDRESS = the source
address it observed, which is exactly what a real STUN server
reports and what the punch logic consumes.
"""
import socket
import struct
import sys

MAGIC = 0x2112A442


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 3478
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    print(f"STUN stub listening on {host}:{port}", flush=True)
    while True:
        data, addr = sock.recvfrom(2048)
        if len(data) < 20:
            continue
        msg_type, _length, cookie = struct.unpack(">HHI", data[:8])
        if msg_type != 0x0001 or cookie != MAGIC:
            continue
        txid = data[8:20]
        ip = socket.inet_aton(addr[0])
        x_port = addr[1] ^ (MAGIC >> 16)
        x_ip = bytes(b ^ c for b, c in zip(ip, struct.pack(">I", MAGIC)))
        attr = struct.pack(">HHBBH", 0x0020, 8, 0, 0x01, x_port) + x_ip
        resp = struct.pack(">HHI", 0x0101, len(attr), MAGIC) + txid + attr
        sock.sendto(resp, addr)


if __name__ == "__main__":
    main()
