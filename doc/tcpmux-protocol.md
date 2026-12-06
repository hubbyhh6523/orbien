# TCPMUX: several TCP services on one shared port (issue #6, slice 2)

## Contract

A `tcpmux` tunnel maps a local TCP service to a shared server port.
Several tunnels — from one client or from several — can register on
the same `remotePort`. A visitor to that port is routed to one of
them by a one-line prefix it sends first; the prefix is consumed by
the server and never forwarded to the backend.

### Wire format

```
ORBIEN-TCPMUX <tunnel-name>\n
```

- The line is ASCII. The magic word is `ORBIEN-TCPMUX`, one space,
  then the tunnel name. LF ends the line; CRLF is accepted (a
  trailing `\r` is stripped).
- The tunnel name follows the same rule as a tunnel name: 1–64
  characters of `[A-Za-z0-9_-]`. A prefix line can therefore never
  address a name registration could not have created.
- The line is at most 256 bytes including the magic, the name and
  the newline; a valid line is at most 79 bytes. Anything longer is
  malformed.
- Bytes after the newline in the same segment belong to the backend
  stream and are forwarded as-is. The visitor may send the prefix
  and the first payload bytes in one write.

### Golden bytes

Visitor `svc-a` on the shared port, payload `PING`:

```
ORBIEN-TCPMUX svc-a\r\nPING
```

The backend receives exactly `PING` — the prefix line is not
forwarded. The Rust unit tests in `server/src/tunnel/tcpmux.rs`
(`prefix_line_crlf_with_leftover`) pin these bytes.

### Failure handling

Every prefix failure closes the connection silently, with no
response bytes and only a debug log on the server:

- malformed line (wrong magic, missing or extra spaces, an illegal
  name character, no newline within 256 bytes);
- unknown tunnel name — the name is not registered on this server,
  or its session is gone;
- the client connects and sends nothing: the prefix must arrive
  within `limits.tcpMuxPrefixTimeoutSecs` (default 10 s, `0` = no
  timeout). The deadline is one total deadline from the first read,
  not a per-read timeout, so a peer dripping one byte at a time
  cannot hold the connection open — the same shape as the #6 HTTP
  head deadline and the #15 PROXY protocol header deadline.

Raw TCP has no error channel, so there is nothing to send back; and
identical handling for every failure avoids a name-existence oracle
(an attacker cannot tell an unknown name from a malformed line).

### Registration

- Tunnel names live in one global namespace across sessions: a
  name already registered by another session is rejected at
  registration, and the rejected client's other tunnels keep
  working. Re-registering the same name from the same session
  replaces the old route atomically — the old port's listener stops
  when its last route leaves, and a failed re-registration keeps
  the previous tunnel (the same half-registration fix as the #6
  HTTP gateway).
- One listener serves a port. It starts on the first route for that
  port and stops when the last route leaves. The listener is a
  detached task: it runs until its port's refcount hits zero (the
  registry aborts it) or the process exits.
- Per connection, the server enforces the #15 deny list and PROXY
  protocol (`prepare_ingress`), then the #6 concurrency caps
  (`limits.tcpMuxMaxConnsPerIp`, default 64, and
  `limits.tcpMuxMaxConnsPerRoute`, default 256; `0` = unlimited).
  The per-source slot is held for the whole exchange; the per-route
  slot is taken only after a known name resolves, so an unknown
  name does not consume one.
- Bandwidth limits, `proxyProtocolVersion`, `maxConnections` and
  `healthCheck` work as for `tcp`. The operator allowlist
  `allowedProtocols` must include `"tcpmux"` for the protocol to
  be accepted — `authorize_proxy` applies as-is with protocol
  `"tcpmux"` and the shared remote port.

### Client

The client needs no protocol change: `protocol = "tcpmux"` reuses
the `NewTunnel` message, and the data connection is a plain TCP
stream — the prefix is already consumed server-side by the time
the stream reaches the backend. A client that cannot send the
prefix (a plain `telnet`/`nc` visitor, for example) simply gets
its connection closed at the prefix deadline; it cannot reach any
backend without the line.

### Limits of this design

- Routing is by name only. There is no authentication on the
  prefix: anyone who knows a tunnel name can reach its backend.
  Do not treat a tcpmux name as a secret; protect the backend
  itself (its own auth, or the #15 deny list) if it needs it.
- There is no per-tunnel port to probe: `remoteAddr` for a tcpmux
  tunnel is the shared `:port`, and the dashboard shows it
  "online" while registered (like http/https, it has no listener
  of its own to fail).
- The prefix timeout and concurrency caps are startup-time
  `[limits]` values; a config reload does not re-apply them (same
  as the HTTP gateway).

## Tests

```sh
cargo test -p orbien-server tunnel::tcpmux
cargo test -p orbien-core config::client
bash tests/e2e/13-tcpmux.sh
```

Rust tests cover the prefix parser (LF, CRLF + leftover, garbage,
oversize, a 65-char name), the registry (register/unregister,
cross-session name conflict, same-session replace incl. the
generation guard, two names sharing one port, dead-route eviction
on lookup) and the client config (tcpmux without `remotePort` is
rejected, with it is accepted, `healthCheck` allowed).

The E2E script runs two TCP echo services on one shared port with
concurrent large transfers and checks for cross-talk, then the
failure cases: malformed prefix, oversize prefix, unknown name,
idle connect (prefix timeout), and a name conflict between two
clients.
