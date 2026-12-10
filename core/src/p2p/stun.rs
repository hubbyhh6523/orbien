use anyhow::{anyhow, bail, Context, Result};
use rand::RngExt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::{timeout_at, Instant};

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Options for a STUN Binding query.
#[derive(Debug, Clone)]
pub struct StunQueryOptions {
    /// STUN server URLs to query.  When empty, [`query_public_addrs`] returns
    /// an empty list (no public-address discovery).
    pub servers: Vec<String>,
    /// How long to wait for the server response.
    pub timeout: Duration,
}

impl Default for StunQueryOptions {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            timeout: Duration::from_secs(3),
        }
    }
}

/// Query a single STUN server and return the public `SocketAddr` seen by that server.
///
/// A new UDP socket is allocated for each call.  If you already hold a socket
/// that you intend to use for hole-punching, use [`query_public_addr_with_socket`]
/// instead so that the NAT mapping stays consistent.
pub async fn query_public_addr(server: &str, options: StunQueryOptions) -> Result<SocketAddr> {
    // `options.timeout` bounds resolution + query together
    // (#62: unbounded DNS behind a dead nameserver hung the
    // caller far past its budget).
    let deadline = Instant::now() + options.timeout;
    let server_addr = resolve_stun_server(server, deadline).await?;
    let bind_addr = match server_addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };

    let socket = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("bind UDP socket for STUN server {server_addr}"))?;

    let options = StunQueryOptions {
        timeout: deadline.saturating_duration_since(Instant::now()),
        ..options
    };
    query_public_addr_with_socket(&socket, server_addr, options).await
}

/// Query multiple STUN servers concurrently and return all unique public addresses.
///
/// Failures are silently ignored (logged at `debug` level).  Returns an empty
/// `Vec` if every server fails.
pub async fn query_public_addrs(options: StunQueryOptions) -> Vec<SocketAddr> {
    // Concurrent, as documented (#62: this used to run serially,
    // so one hanging server delayed every later one).
    let results = futures::future::join_all(
        options
            .servers
            .iter()
            .map(|server| query_public_addr(server, options.clone())),
    )
    .await;

    let mut out: Vec<SocketAddr> = Vec::new();
    for (server, result) in options.servers.iter().zip(results) {
        match result {
            Ok(addr) if !out.contains(&addr) => out.push(addr),
            Ok(_) => {}
            Err(e) => {
                tracing::debug!(server = %server, error = %e, "STUN query failed");
            }
        }
    }

    out
}

/// Run a STUN Binding Request over an existing UDP socket.
///
/// This is the preferred variant when hole-punching: using the same socket for
/// STUN and for the actual punch keeps the NAT binding stable.
pub async fn query_public_addr_with_socket(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    options: StunQueryOptions,
) -> Result<SocketAddr> {
    let txid = new_transaction_id();
    let req = build_binding_request(txid);

    socket
        .send_to(&req, server_addr)
        .await
        .with_context(|| format!("send STUN Binding Request to {server_addr}"))?;

    // #7: only a response from the exact server we queried, with
    // our transaction id, counts. Anything else — a forged packet
    // from another source, garbage, a stale response to an earlier
    // query on this socket — is dropped and we keep waiting until
    // the deadline, so one spoofed datagram can neither poison
    // the candidate set nor kill the query.
    let deadline = Instant::now() + options.timeout;
    let mut buf = [0u8; 1024];
    loop {
        let (n, from) = timeout_at(deadline, socket.recv_from(&mut buf))
            .await
            .context("STUN receive timeout")?
            .with_context(|| format!("receive STUN response from {server_addr}"))?;

        if from != server_addr {
            tracing::debug!(
                expected = %server_addr,
                actual = %from,
                "dropping STUN response from unexpected source"
            );
            continue;
        }
        match parse_binding_response(&buf[..n], txid) {
            Ok(addr) => return Ok(addr),
            Err(e) => {
                tracing::debug!(error = %e, "dropping invalid STUN response");
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ────────────────────────────────────────────────────────────────────────────

async fn resolve_stun_server(server: &str, deadline: Instant) -> Result<SocketAddr> {
    let mut addrs = timeout_at(deadline, lookup_host(server))
        .await
        .with_context(|| format!("resolve STUN server {server} timed out"))?
        .with_context(|| format!("resolve STUN server {server}"))?;

    addrs
        .next()
        .ok_or_else(|| anyhow!("no resolved address for STUN server {server}"))
}

fn build_binding_request(txid: [u8; 12]) -> [u8; 20] {
    let mut buf = [0u8; 20];
    // Message type: Binding Request (0x0001)
    buf[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    // Message length: 0 (no attributes)
    buf[2..4].copy_from_slice(&0u16.to_be_bytes());
    // Magic cookie
    buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    // Transaction ID
    buf[8..20].copy_from_slice(&txid);
    buf
}

fn parse_binding_response(buf: &[u8], txid: [u8; 12]) -> Result<SocketAddr> {
    if buf.len() < 20 {
        bail!("STUN response too short ({} bytes)", buf.len());
    }

    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let magic_cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);

    if msg_type != STUN_BINDING_SUCCESS_RESPONSE {
        bail!("unexpected STUN message type: 0x{msg_type:04x}");
    }
    if magic_cookie != STUN_MAGIC_COOKIE {
        bail!("invalid STUN magic cookie: 0x{magic_cookie:08x}");
    }
    if buf[8..20] != txid {
        bail!("STUN transaction ID mismatch");
    }
    if buf.len() < 20 + msg_len {
        bail!(
            "truncated STUN message: need {} bytes, have {}",
            20 + msg_len,
            buf.len()
        );
    }

    let attrs = &buf[20..20 + msg_len];
    let mut offset = 0usize;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while offset + 4 <= attrs.len() {
        let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
        let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
        let value_start = offset + 4;
        let value_end = value_start + attr_len;

        if value_end > attrs.len() {
            bail!("truncated STUN attribute (type=0x{attr_type:04x})");
        }

        let value = &attrs[value_start..value_end];

        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                // Preferred: return immediately on first XOR-MAPPED-ADDRESS
                return parse_xor_mapped_address(value, txid);
            }
            ATTR_MAPPED_ADDRESS => {
                // Keep as fallback in case XOR variant is absent
                fallback_mapped = Some(parse_mapped_address(value)?);
            }
            _ => {}
        }

        // Attributes are padded to 4-byte boundaries
        offset = align4(value_end);
    }

    fallback_mapped
        .ok_or_else(|| anyhow!("STUN response contains neither XOR-MAPPED-ADDRESS nor MAPPED-ADDRESS"))
}

fn parse_xor_mapped_address(value: &[u8], txid: [u8; 12]) -> Result<SocketAddr> {
    if value.len() < 4 {
        bail!("XOR-MAPPED-ADDRESS attribute too short");
    }

    let family = value[1];
    // Port is XOR-ed with the most-significant 16 bits of the magic cookie
    let x_port = u16::from_be_bytes([value[2], value[3]]);
    let port = x_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    match family {
        0x01 => {
            // IPv4: XOR with magic cookie
            if value.len() < 8 {
                bail!("XOR-MAPPED-ADDRESS IPv4 value too short");
            }
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let ip = Ipv4Addr::new(
                value[4] ^ cookie[0],
                value[5] ^ cookie[1],
                value[6] ^ cookie[2],
                value[7] ^ cookie[3],
            );
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 => {
            // IPv6: XOR with magic-cookie || transaction-id
            if value.len() < 20 {
                bail!("XOR-MAPPED-ADDRESS IPv6 value too short");
            }
            let mut raw = [0u8; 16];
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            for i in 0..4 {
                raw[i] = value[4 + i] ^ cookie[i];
            }
            for i in 0..12 {
                raw[4 + i] = value[8 + i] ^ txid[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(raw)), port))
        }
        other => bail!("unsupported address family in XOR-MAPPED-ADDRESS: 0x{other:02x}"),
    }
}

fn parse_mapped_address(value: &[u8]) -> Result<SocketAddr> {
    if value.len() < 4 {
        bail!("MAPPED-ADDRESS attribute too short");
    }

    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]);

    match family {
        0x01 => {
            if value.len() < 8 {
                bail!("MAPPED-ADDRESS IPv4 value too short");
            }
            let ip = Ipv4Addr::new(value[4], value[5], value[6], value[7]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 => {
            if value.len() < 20 {
                bail!("MAPPED-ADDRESS IPv6 value too short");
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&value[4..20]);
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(raw)), port))
        }
        other => bail!("unsupported address family in MAPPED-ADDRESS: 0x{other:02x}"),
    }
}

/// Generate a 96-bit transaction ID from the OS CSPRNG (#7). It
/// was derived from the nanosecond clock before, which made it
/// predictable enough to forge a response that passes the
/// transaction-id check.
fn new_transaction_id() -> [u8; 12] {
    rand::rng().random()
}

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

// ────────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify XOR-MAPPED-ADDRESS decoding for a hand-crafted IPv4 example.
    ///
    /// x_port = 0x3326, cookie_hi = 0x2112  → port = 0x3326 ^ 0x2112 = 0x1234 = 4660
    /// x_ip   = [0x20, 0x10, 0xa7, 0x43], cookie = [0x21, 0x12, 0xa4, 0x42]
    ///        → ip  = [0x01, 0x02, 0x03, 0x01] = 1.2.3.1
    #[test]
    fn parse_xor_mapped_address_ipv4_ok() {
        let txid = [0x01u8; 12];
        let value: [u8; 8] = [
            0x00, 0x01, // reserved, family=IPv4
            0x33, 0x26, // x-port
            0x20, 0x10, 0xa7, 0x43, // x-ip
        ];
        let addr = parse_xor_mapped_address(&value, txid).unwrap();
        assert_eq!(addr, "1.2.3.1:4660".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_binding_response_rejects_short_buf() {
        let result = parse_binding_response(&[0u8; 10], [0u8; 12]);
        assert!(result.is_err());
    }

    #[test]
    fn parse_binding_response_rejects_wrong_type() {
        let mut buf = [0u8; 24];
        // msg_type = 0x0001 (request, not response)
        buf[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        let result = parse_binding_response(&buf, [0u8; 12]);
        assert!(result.is_err());
    }

    /// #7: transaction ids come from the CSPRNG, not the clock —
    /// a burst of them must not repeat or march in step.
    #[test]
    fn transaction_ids_are_random() {
        let ids: std::collections::HashSet<[u8; 12]> =
            (0..256).map(|_| new_transaction_id()).collect();
        assert_eq!(ids.len(), 256, "transaction ids must not repeat");
    }

    fn binding_success_response(txid: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
        // XOR-MAPPED-ADDRESS for an IPv4 mapped address.
        let SocketAddr::V4(v4) = mapped else {
            panic!("test helper is IPv4-only");
        };
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip = v4.ip().octets();
        let x_port = v4.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let mut buf = Vec::new();
        buf.extend_from_slice(&STUN_BINDING_SUCCESS_RESPONSE.to_be_bytes());
        buf.extend_from_slice(&12u16.to_be_bytes()); // one 8-byte attr + header
        buf.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        buf.extend_from_slice(&txid);
        buf.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        buf.extend_from_slice(&8u16.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x01]);
        buf.extend_from_slice(&x_port.to_be_bytes());
        for i in 0..4 {
            buf.push(ip[i] ^ cookie[i]);
        }
        buf
    }

    /// #7: a forged response from a different source address —
    /// even with the right transaction id — is dropped, and the
    /// query still returns the real server's answer.
    #[tokio::test]
    async fn forged_source_response_is_ignored() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let forger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let fake_server = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 20, "binding request is 20 bytes");
            let mut txid = [0u8; 12];
            txid.copy_from_slice(&buf[8..20]);
            // Forged answer first, from the wrong source.
            let forged = binding_success_response(
                txid,
                "203.0.113.99:9999".parse().unwrap(),
            );
            forger.send_to(&forged, from).await.unwrap();
            // Then the real answer from the queried server.
            let real = binding_success_response(
                txid,
                "198.51.100.7:12345".parse().unwrap(),
            );
            server.send_to(&real, from).await.unwrap();
        });

        let addr = query_public_addr_with_socket(
            &client,
            server_addr,
            StunQueryOptions {
                servers: Vec::new(),
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .unwrap();
        assert_eq!(addr, "198.51.100.7:12345".parse::<SocketAddr>().unwrap());
        fake_server.await.unwrap();
    }
}
