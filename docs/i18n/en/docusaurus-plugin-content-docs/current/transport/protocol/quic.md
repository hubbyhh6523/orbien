---
sidebar_position: 3
sidebar_label: QUIC
title: QUIC
---

# QUIC

UDP-based. Encryption and multiplexing are built in, so `tcpMux` / `transport.tls.enable` have no effect. Certificate verification can still be configured via `transport.tls`; see [TLS](../tls.md).

## Example

Server:

```toml
# orbien-server.toml
listen = "0.0.0.0:9527"
quicPort = 9528

[transport.quic]
keepalivePeriod = 10
maxIdleTimeout = 30
maxIncomingStreams = 1000
```

Client:

```toml
# orbien.toml
server = "YOUR_SERVER_IP:9528"

[transport]
protocol = "quic"

[transport.quic]
keepalivePeriod = 10
maxIdleTimeout = 30
maxIncomingStreams = 1000
```

`server` must point at the server `quicPort`.

## Client parameters

| Parameter | Required | Default | Description |
|------|------|--------|------|
| `transport.protocol` | Yes | `tcp` | Always `quic` |
| `server` | Yes | | Server address; the port is `quicPort` |
| `transport.quic.keepalivePeriod` | No | `10` | QUIC keepalive period (seconds) |
| `transport.quic.maxIdleTimeout` | No | `30` | QUIC idle timeout (seconds) |
| `transport.quic.maxIncomingStreams` | No | `1000` | Max concurrent bidirectional QUIC streams (also set on the client dial) |

The shared client/server window defaults are 4 MiB per-stream receive, 16 MiB connection receive, and 16 MiB send. These are flow-control maxima, not preallocated memory. They can raise the throughput ceiling on high-bandwidth, high-RTT links, at the cost of allowing more memory use when a peer stalls. Override them in `[transport.quic]` with `streamRecvWindow`, `connRecvWindow`, and `sendWindow`.

## Server parameters

| Parameter | Required | Default | Description |
|------|------|--------|------|
| `quicPort` | Yes | `0` | QUIC listen port (UDP); `0` disables it; must not equal `kcpPort` |
| `transport.quic.keepalivePeriod` | No | `10` | QUIC keepalive period (seconds) |
| `transport.quic.maxIdleTimeout` | No | `30` | QUIC idle timeout (seconds) |
| `transport.quic.maxIncomingStreams` | No | `1000` | Max incoming QUIC streams |
