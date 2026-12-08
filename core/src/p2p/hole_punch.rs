//! UDP hole-punching for P2P direct tunnels (#7).
//!
//! # Model
//!
//! Each side binds one UDP socket per address family
//! ([`bind_punch_sockets`]), gathers candidates on those exact
//! sockets ([`gather_candidates`]: STUN public address via
//! `query_public_addr_with_socket`, so the NAT mapping the peer
//! punches toward is the mapping of the socket that will carry
//! the traffic, plus local interface addresses for the same-LAN
//! case), exchanges them through the broker, filters the peer's
//! list ([`filter_remote_candidates`]), then both sides call
//! [`punch`] concurrently: probes go to every remote candidate
//! from the family-matching socket while both sockets listen.
//! The first verified probe from a candidate address wins; that
//! socket (connected to the peer) carries the KCP channel.
//!
//! There is deliberately **no TCP connect path**: connecting to
//! peer-supplied candidates without a handshake made the client
//! probe arbitrary internal addresses. Direct = UDP punch + KCP
//! only; TCP tunnels ride KCP streams.
//!
//! # Probe format
//!
//! `ORBP2P1` + first 16 bytes of SHA-256(broker token) = 23
//! bytes. Shorter than a KCP segment header (24), so a probe
//! that arrives after the peer switched its socket to KCP is
//! dropped by the KCP layer instead of disturbing the session,
//! and the token itself never crosses the direct path in
//! plaintext. The token is a correlation hint, not a credential
//! (the broker knows it too) — peer authentication is the
//! pairing secret's job in a later slice.
//!
//! A side that receives a probe transitions to KCP and starts
//! sending KCP segments; the other side may not have received a
//! probe yet (its NAT only opened for the first side's address
//! once it probed). So [`punch`] also accepts a KCP-looking
//! segment (cmd 81..=84) from a candidate address as success:
//! the peer has already transitioned. Source must still be one
//! of the filtered candidates.

use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::{sleep_until, timeout_at, Instant};

use super::stun::{query_public_addr_with_socket, StunQueryOptions};

/// Hard cap on candidates per side, advertised or accepted.
/// Matches the broker's `P2pAddr` limit; each candidate becomes
/// a probe target, so the list stays short.
pub const MAX_CANDIDATES: usize = 16;

const PROBE_MAGIC: &[u8; 7] = b"ORBP2P1";
const PROBE_LEN: usize = 23;
const PROBE_INTERVAL: Duration = Duration::from_millis(200);
/// Per-server STUN wait during candidate gathering. Gathering
/// also has the caller's overall deadline; this just stops one
/// dead server from eating the whole budget.
const STUN_QUERY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Parse a comma-separated list of `IP:port` strings into
/// `SocketAddr`s, silently skipping entries that fail to parse.
/// The broker already rejected unparseable candidates, so a skip
/// here means an old/foreign peer — never punch toward garbage.
pub fn parse_candidates(s: &str) -> Vec<SocketAddr> {
    s.split(',').filter_map(|c| c.trim().parse().ok()).collect()
}

/// Bind one punch socket per family: `0.0.0.0:0` always, plus
/// `[::]:0` when IPv6 is available. Sockets are bound to local
/// wildcard addresses — never to the STUN-discovered public
/// address, which is not a local interface behind NAT (the old
/// code bound candidates directly and silently failed there).
pub async fn bind_punch_sockets() -> std::io::Result<Vec<UdpSocket>> {
    let v4 = UdpSocket::bind("0.0.0.0:0").await?;
    let mut sockets = vec![v4];
    if let Ok(v6) = UdpSocket::bind("[::]:0").await {
        sockets.push(v6);
    }
    Ok(sockets)
}

/// Gather this side's candidates on the punch sockets: STUN
/// public address per family (same socket, so the mapping
/// matches), then local interface addresses with the socket's
/// port. Bounded by `deadline`; STUN failures just mean fewer
/// candidates (LAN-only still works).
pub async fn gather_candidates(
    sockets: &[UdpSocket],
    stun_servers: &[String],
    deadline: Instant,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    let push = |addr: SocketAddr, out: &mut Vec<SocketAddr>| {
        if !out.contains(&addr) && out.len() < MAX_CANDIDATES {
            out.push(addr);
        }
    };

    // STUN first (the candidate that matters across NATs), one
    // answer per family is enough; try servers in order until
    // each family has one or the deadline looms.
    for sock in sockets {
        let want_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
        for server in stun_servers {
            if Instant::now() >= deadline {
                break;
            }
            let Some(server_addr) = resolve_family(server, want_v6).await else {
                continue;
            };
            let wait = STUN_QUERY_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
            if wait.is_zero() {
                break;
            }
            let opts = StunQueryOptions {
                servers: Vec::new(),
                timeout: wait,
            };
            match query_public_addr_with_socket(sock, server_addr, opts).await {
                Ok(addr) => {
                    push(addr, &mut out);
                    break;
                }
                Err(e) => {
                    tracing::debug!(server = %server, error = %e, "STUN query failed");
                }
            }
        }
    }

    // Local interface addresses (same-LAN path). No interface
    // enumeration dependency: route probes (a UDP connect picks
    // the egress interface for that destination without sending)
    // plus hostname resolution cover the primary interface.
    // ponytail: secondary interfaces on multi-homed hosts may be
    // missed; upgrade path is an if-addrs dependency.
    for sock in sockets {
        let Ok(local) = sock.local_addr() else {
            continue;
        };
        let port = local.port();
        for ip in local_interface_ips(local.is_ipv6()).await {
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            push(SocketAddr::new(ip, port), &mut out);
        }
    }
    out
}

async fn resolve_family(server: &str, want_v6: bool) -> Option<SocketAddr> {
    let mut addrs = lookup_host(server).await.ok()?;
    addrs.find(|a| a.is_ipv6() == want_v6)
}

async fn local_interface_ips(want_v6: bool) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::new();
    // Route probes: connect() on UDP sends nothing, it just asks
    // the kernel which source address a packet to that
    // destination would use.
    let probes: &[&str] = if want_v6 {
        &["[2606:4700:4700::1111]:53"]
    } else {
        &["1.1.1.1:53"]
    };
    for probe in probes {
        let bind = if want_v6 { "[::]:0" } else { "0.0.0.0:0" };
        if let Ok(sock) = UdpSocket::bind(bind).await {
            if sock.connect(probe).await.is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    if !ips.contains(&addr.ip()) {
                        ips.push(addr.ip());
                    }
                }
            }
        }
    }
    // Hostname addresses catch LAN IPs the default route probe
    // misses (e.g. no default route, LAN-only host).
    if let Ok(host) = hostname() {
        if let Ok(addrs) = lookup_host((host.as_str(), 0)).await {
            for addr in addrs {
                if addr.is_ipv6() == want_v6 && !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
        }
    }
    ips
}

fn hostname() -> std::io::Result<String> {
    // /etc/hostname first (no dependency in core); the env var
    // covers containers that set it without the file.
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim().to_string();
        if !h.is_empty() {
            return Ok(h);
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::NotFound, "no hostname"))
}

/// Filter peer-supplied candidates before probing any of them
/// (#7): loopback, link-local, unspecified, multicast and
/// broadcast are never punch targets; private ranges (RFC1918,
/// CGNAT, ULA) only when both peers share a NAT/LAN
/// (`same_lan`, decided by equal server-observed IPs). Capped
/// at [`MAX_CANDIDATES`], deduplicated, order preserved.
pub fn filter_remote_candidates(cands: &[SocketAddr], same_lan: bool) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for &cand in cands {
        if out.len() >= MAX_CANDIDATES {
            break;
        }
        if cand.port() == 0 || out.contains(&cand) {
            continue;
        }
        if !candidate_allowed(cand.ip(), same_lan) {
            continue;
        }
        out.push(cand);
    }
    out
}

fn candidate_allowed(ip: IpAddr, same_lan: bool) -> bool {
    // IPv4-mapped IPv6 is judged as the IPv4 it carries, so a
    // mapped loopback/private cannot slip past the v6 checks.
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    };
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_broadcast() || v4.is_link_local() || v4.is_documentation() {
                return false;
            }
            if v4.is_private() || is_cgnat(v4) {
                return same_lan;
            }
            true
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if seg[0] & 0xffc0 == 0xfe80 {
                return false; // link-local fe80::/10
            }
            if seg[0] & 0xfe00 == 0xfc00 {
                return same_lan; // ULA fc00::/7
            }
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false; // documentation 2001:db8::/32
            }
            true
        }
    }
}

fn is_cgnat(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn probe_payload(token: &str) -> [u8; PROBE_LEN] {
    let digest = Sha256::digest(token.as_bytes());
    let mut probe = [0u8; PROBE_LEN];
    probe[..7].copy_from_slice(PROBE_MAGIC);
    probe[7..].copy_from_slice(&digest[..16]);
    probe
}

fn is_probe(buf: &[u8], expected: &[u8; PROBE_LEN]) -> bool {
    buf == expected
}

/// A KCP segment from the peer means it already transitioned
/// (it received our probe first). Header is 24 bytes, cmd at
/// offset 4: PUSH/ACK/WASK/WINS = 81..=84.
fn is_kcp_segment(buf: &[u8]) -> bool {
    buf.len() >= 24 && matches!(buf[4], 81..=84)
}

/// Punch toward `remote` (already filtered) from `sockets`
/// until `deadline`. On success returns the winning socket
/// connected to the peer address that answered, plus that
/// address. Probe volume is bounded: at most
/// [`MAX_CANDIDATES`] targets × one probe per
/// [`PROBE_INTERVAL`] per target until the deadline.
///
/// Note: a KCP segment that triggered success is consumed here
/// and lost to the KCP layer; KCP retransmission covers it
/// (the peer's first frame is retransmitted until ACKed).
pub async fn punch(
    sockets: Vec<UdpSocket>,
    remote: &[SocketAddr],
    token: &str,
    deadline: Instant,
) -> Option<(UdpSocket, SocketAddr)> {
    if sockets.is_empty() || remote.is_empty() {
        return None;
    }
    let probe = probe_payload(token);
    let remotes: Vec<SocketAddr> = remote.iter().take(MAX_CANDIDATES).copied().collect();

    // One task per socket: probe its family-matching remotes
    // while listening. First success wins; dropping the losers'
    // tasks closes their sockets.
    let mut tasks = tokio::task::JoinSet::new();
    for sock in sockets {
        let want_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
        let targets: Vec<SocketAddr> = remotes
            .iter()
            .copied()
            .filter(|a| a.is_ipv6() == want_v6)
            .collect();
        if targets.is_empty() {
            continue;
        }
        tasks.spawn(async move { punch_one(sock, targets, probe, deadline).await });
    }
    if tasks.is_empty() {
        return None;
    }
    let result = timeout_at(deadline, async {
        while let Some(res) = tasks.join_next().await {
            if let Ok(Some(hit)) = res {
                tasks.abort_all();
                return Some(hit);
            }
        }
        None
    })
    .await
    .ok()
    .flatten()?;
    let (sock, peer) = result;
    // Connect so the KCP transport only talks to the peer and
    // ICMP errors surface on this socket.
    sock.connect(peer).await.ok()?;
    Some((sock, peer))
}

async fn punch_one(
    sock: UdpSocket,
    targets: Vec<SocketAddr>,
    probe: [u8; PROBE_LEN],
    deadline: Instant,
) -> Option<(UdpSocket, SocketAddr)> {
    let mut buf = [0u8; 2048];
    let mut next_probe = Instant::now();
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        tokio::select! {
            _ = sleep_until(next_probe) => {
                for target in &targets {
                    // Ignore send errors (unreachable family/route):
                    // other candidates may still work.
                    let _ = sock.send_to(&probe, target).await;
                }
                next_probe = Instant::now() + PROBE_INTERVAL;
            }
            recv = sock.recv_from(&mut buf) => {
                let (n, from) = match recv {
                    Ok(v) => v,
                    // Transient (ICMP refused on some OSes): keep going.
                    Err(_) => continue,
                };
                if !targets.contains(&from) {
                    continue;
                }
                if is_probe(&buf[..n], &probe) || is_kcp_segment(&buf[..n]) {
                    return Some((sock, from));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs(s: &str) -> Vec<SocketAddr> {
        parse_candidates(s)
    }

    #[test]
    fn parse_candidates_valid_and_invalid() {
        assert_eq!(addrs("127.0.0.1:1234, 10.0.0.1:5678").len(), 2);
        assert_eq!(addrs("not-an-addr, 127.0.0.1:9000, :").len(), 1);
        assert!(addrs("").is_empty());
    }

    #[test]
    fn filter_drops_special_ranges_across_networks() {
        let cands = addrs(
            "127.0.0.1:1,169.254.1.1:2,0.0.0.0:3,224.0.0.1:4,255.255.255.255:5,\
             192.0.2.1:6,10.0.0.5:7,192.168.1.5:8,172.16.0.5:9,100.64.0.5:10,\
             203.0.113.7:11,[::1]:12,[fe80::1]:13,[fd00::1]:14,[2001:db8::1]:15,\
             [2606:4700:4700::1111]:16,[::ffff:127.0.0.1]:17,[::ffff:10.0.0.1]:18",
        );
        // Note: 203.0.113.0/24 is documentation too — is_documentation
        // covers 192.0.2/24, 198.51.100/24, 203.0.113/24.
        let kept = filter_remote_candidates(&cands, false);
        assert_eq!(
            kept,
            addrs("[2606:4700:4700::1111]:16"),
            "only the public candidate survives across networks"
        );
    }

    #[test]
    fn filter_allows_private_on_same_lan_only() {
        let cands =
            addrs("192.168.1.5:7,10.0.0.5:8,100.64.0.5:9,[fd00::1]:10,127.0.0.1:11,[fe80::1]:12");
        assert!(filter_remote_candidates(&cands, false).is_empty());
        let kept = filter_remote_candidates(&cands, true);
        assert_eq!(
            kept.len(),
            4,
            "private+ULA kept, loopback/link-local never: {kept:?}"
        );
    }

    #[test]
    fn filter_caps_and_dedupes() {
        let many: Vec<SocketAddr> = (0..100)
            .map(|i| {
                format!("8.8.8.{}:{}", i % 250 + 1, 1000 + i)
                    .parse()
                    .unwrap()
            })
            .collect();
        assert_eq!(filter_remote_candidates(&many, false).len(), MAX_CANDIDATES);
        let dup = addrs("8.8.4.4:53,8.8.4.4:53,8.8.4.4:0");
        assert_eq!(filter_remote_candidates(&dup, false).len(), 1);
    }

    #[test]
    fn probe_is_shorter_than_kcp_header_and_token_free() {
        let probe = probe_payload("550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(probe.len(), 23);
        assert!(!probe.windows(4).any(|w| w == b"550e"));
        assert!(is_probe(&probe, &probe));
        assert!(!is_kcp_segment(&probe));
        let mut kcp = vec![0u8; 24];
        kcp[4] = 81;
        assert!(is_kcp_segment(&kcp));
        kcp[4] = 80;
        assert!(!is_kcp_segment(&kcp));
    }

    /// Two punchers on loopback find each other. (Loopback
    /// candidates are filtered in production; here punch() is fed
    /// directly, as the filter is the caller's job.)
    #[tokio::test]
    async fn punch_loopback_pair() {
        let socks_a = bind_punch_sockets().await.unwrap();
        let socks_b = bind_punch_sockets().await.unwrap();
        let cand_a: Vec<SocketAddr> = socks_a
            .iter()
            .map(|s| {
                let p = s.local_addr().unwrap().port();
                if s.local_addr().unwrap().is_ipv6() {
                    format!("[::1]:{p}").parse().unwrap()
                } else {
                    format!("127.0.0.1:{p}").parse().unwrap()
                }
            })
            .collect();
        let cand_b: Vec<SocketAddr> = socks_b
            .iter()
            .map(|s| {
                let p = s.local_addr().unwrap().port();
                if s.local_addr().unwrap().is_ipv6() {
                    format!("[::1]:{p}").parse().unwrap()
                } else {
                    format!("127.0.0.1:{p}").parse().unwrap()
                }
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (ra, rb) = tokio::join!(
            punch(socks_a, &cand_b, "tok-loopback", deadline),
            punch(socks_b, &cand_a, "tok-loopback", deadline),
        );
        assert!(ra.is_some() && rb.is_some(), "both sides punch through");
    }

    #[tokio::test]
    async fn punch_fails_within_deadline_on_unreachable() {
        let socks = bind_punch_sockets().await.unwrap();
        let start = Instant::now();
        let res = punch(
            socks,
            &addrs("192.0.2.1:9999"),
            "tok",
            start + Duration::from_millis(300),
        )
        .await;
        assert!(res.is_none());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "shared deadline honoured"
        );
    }

    /// A peer that already transitioned to KCP (its probes
    /// stopped) still completes our punch via its KCP segment.
    #[tokio::test]
    async fn punch_accepts_kcp_segment_from_candidate() {
        let socks = bind_punch_sockets().await.unwrap();
        let v4_port = socks[0].local_addr().unwrap().port();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            // Wait for a probe, then answer with a KCP-looking segment.
            let (_n, from) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(from.port(), v4_port);
            let mut seg = vec![0u8; 24];
            seg[4] = 81;
            peer.send_to(&seg, from).await.unwrap();
        });
        let res = punch(
            socks,
            &[peer_addr],
            "tok-kcp",
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(res.map(|(_, peer)| peer), Some(peer_addr));
    }
}
