---
sidebar_position: 4
sidebar_label: Bandwidth Limit
title: Bandwidth Limit
---

# Bandwidth Limit

Limit forwarded bandwidth per tunnel. Configure it under `transport` on `[[tunnels]]`.

- `bandwidthLimitSide = "client"`: limit on the client
- `bandwidthLimitSide = "server"`: limit on the server

`bandwidth` is a number in Mbps (e.g. `2`, `0.5`). `0` means unlimited.

## Example: Limit on the client

```toml
# orbien.toml
[[tunnels]]
name = "web"
protocol = "tcp"
service = "127.0.0.1:80"
remotePort = 9000
transport.bandwidth = 2
transport.bandwidthLimitSide = "client"
```

## Example: Limit on the server

```toml
# orbien.toml
[[tunnels]]
name = "web"
protocol = "tcp"
service = "127.0.0.1:80"
remotePort = 9000
transport.bandwidth = 0.5
transport.bandwidthLimitSide = "server"
```

## Parameters

| Parameter                        | Required | Default  | Description                               |
|----------------------------------|----------|----------|-------------------------------------------|
| `transport.bandwidth`            | No       | `0`      | Bandwidth cap (Mbps); `0` means unlimited |
| `transport.bandwidthLimitSide`   | No       | `client` | Limit side: `client` / `server`           |

## Operator caps (enforced server-side, #5)

A client's limit is only a *request*: when the client picks the `client` side, or asks for no limit at all, the server does not limit by default. To actually control bandwidth and concurrency, the operator configures caps **on the server** — a client cannot disable or raise them. The effective rate is the minimum of all set caps (the client's `server`-side value, the global cap, and the token's cap).

```toml
# orbien-server.toml
[limits]
# Global bandwidth cap (Mbps) for all tunnels; 0 = unlimited (default).
maxBandwidthMbps = 8
# Concurrent-connection cap per TCP tunnel; 1024 by default, set 0 to disable.
maxTcpConnsPerTcpTunnel = 1024

[[auth.token_policies]]
token = "tok-xxx"
# This token's bandwidth cap (Mbps) and per-tunnel connection cap; 0 = unlimited.
maxBandwidthMbps = 4
maxConnectionsPerTunnel = 10
```

- **Only the `server` side is a security control**: a `client`-side limit is enforced by the client itself, and the server only logs it at registration; a modified client can ignore it. To limit bandwidth, the operator must configure a server-side cap.
- **Burst**: the token bucket's burst equals 1 second of rate (1 MB at 8 Mbps), and the bucket starts full; short measurements count the burst, so drain one burst first or measure over a window of at least 20 seconds.
- **Fairness**: all connections of one tunnel share a single token bucket, with no per-connection fair queueing; one connection can take the whole tunnel's bandwidth.
- **Two-sided limiting**: the client and the server each have a token bucket, applied in series; the slower one wins, with no double accounting.
- **Reload semantics**: global `[limits]` caps apply at startup only and need a restart to change (same as the #6/#9 gateway caps); `token_policies` caps take effect on config reload (a reload rebuilds the access policy).
- **Concurrent connections**: the client's `maxConnections` now applies to TCP/HTTP/HTTPS/TCPMUX (it previously only applied to UDP): TCP closes an excess connection silently right after accepting it, HTTP answers 503, HTTPS/TCPMUX close silently; each route's effective cap is the minimum of the client value, the token cap, and the gateway operator cap (`0` means that layer is unlimited). UDP `maxConnections` still follows the #14 rule (the operator's `maxUdpVisitorsPerTunnel` wins).
- **Per-token connection counting**: the Tokens page's `active_conns` now shows each token's live connection count (it used to be always 0); UDP has no connections, only visitor sessions, and is not counted.

The server refuses invalid bandwidth values outright: a client-sent `bandwidth` that is negative or non-finite fails registration; a negative or non-finite `limits.maxBandwidthMbps` or per-token `maxBandwidthMbps` in the server config fails startup and `--check-config`.
