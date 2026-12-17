#!/usr/bin/env python3
"""Probe loopback UDP and rerun the 14 P5 failures without skipping tests."""
from pathlib import Path
import socket
import subprocess
import sys

TESTS = [
    'p2p::hole_punch::tests::punch_accepts_kcp_segment_from_candidate',
    'p2p::hole_punch::tests::punch_loopback_pair',
    'p2p::stun::tests::forged_source_response_is_ignored',
    'forwarder_caps_sockets_per_visitor',
    'forwarder_works_with_ipv6_local_service',
    'tcp_streams_reach_backend_concurrently',
    'udp_datagrams_exact_and_boundaries_preserved',
    'tunnel::ingress_test::udp_forward_denied_datagram_dropped',
    'tunnel::ingress_test::udp_forward_allowed_datagram_reaches_send_tx',
    'tunnel::ingress_test::udp_forward_known_visitor_reply_delivered',
    'tunnel::ingress_test::udp_forward_session_cap_enforced',
    'tunnel::ingress_test::udp_forward_send_error_does_not_kill_writer',
    'tunnel::ingress_test::udp_forward_truncated_datagram_dropped_and_counted',
    'tunnel::ingress_test::udp_forward_rate_limited',
]


def probe(family, host):
    with socket.socket(family, socket.SOCK_DGRAM) as echo, socket.socket(family, socket.SOCK_DGRAM) as client:
        echo.bind((host, 0))
        echo.settimeout(1)
        client.settimeout(1)
        client.connect(echo.getsockname())
        client.send(b'ping')
        data, peer = echo.recvfrom(16)
        print(host, 'received', data, flush=True)
        echo.sendto(data, peer)
        if client.recv(16) != b'ping':
            raise OSError('unexpected UDP reply')
        print(host, 'echo OK', flush=True)


if __name__ == '__main__':
    failed = False
    for family, host in [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')]:
        try:
            probe(family, host)
        except OSError as err:
            print(host, 'UDP probe failed:', err, flush=True)
            failed = True

    result = subprocess.run(
        ['cargo', 'test', '--workspace', '--locked', '--no-fail-fast', '--',
         '--test-threads=1', '--exact', '--format=pretty', '--color=never', *TESTS],
        cwd=Path(__file__).resolve().parents[1], stdout=subprocess.PIPE, text=True,
    )
    print(result.stdout, end='')
    # Cargo also succeeds if a filter matches no tests (renamed or cfg-gated).
    lines = set(result.stdout.splitlines())
    passed = sum(f'test {name} ... ok' in lines for name in TESTS)
    print(f'P5 UDP: {passed}/{len(TESTS)} passed')
    sys.exit(result.returncode or int(failed or passed != len(TESTS)))
