# SNI parser golden captures

Real ClientHellos, each recorded 2026-12-06 on this VM with a plain
TCP listener that dumps the first bytes the client sends (see the
capture script in the #9 implementation notes: connect, read until
the first TLS record is complete, save). All use SNI `example.com`.

- `openssl-tls12.bin` — `openssl s_client -connect 127.0.0.1:18443 -servername example.com -tls1_2`
- `openssl-tls13.bin` — same, `-tls1_3`
- `curl-tls13.bin` — `curl --noproxy '*' --resolve example.com:18443:127.0.0.1 https://example.com:18443/`
- `python-tls13.bin` — Python `ssl.SSLContext(PROTOCOL_TLS_CLIENT)`, `server_hostname='example.com'`
- `rustls-tls13.bin` — rustls 0.23 `ClientConnection` first flight (`write_tls`), same SNI

No real browser capture was available in this environment; the
parser only reads the standard ClientHello structure, so it is
client-agnostic, and the hand-built vectors in `sni.rs` cover the
TLS 1.2 / 1.3 structural variants.
