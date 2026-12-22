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
//!
//! # Peer-reflexive candidates
//!
//! Behind a symmetric NAT the peer's probe arrives from a
//! mapping created for us, whose port differs from the STUN
//! candidate it advertised (that mapping was created for the
//! STUN server). ICE calls the observed source a
//! peer-reflexive candidate; without learning it, one-side
//! symmetric NAT can never punch (moonshade retest,
//! 2026-12-22). Learning is deliberately narrow: the probe
//! must carry the valid token (and, multipath, this socket's
//! diagonal index), and the source IP must equal an advertised
//! candidate's IP — only the port may differ. That keeps a
//! token holder from injecting arbitrary probe targets or
//! reflecting probes at third parties: learned targets are
//! addresses on the peer's own NAT that just probed us.
//! Learned candidates are capped and expire; success still
//! needs a later packet from the learned address, so a single
//! spoofed probe cannot fake a one-way "Direct".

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
/// Multipath probe: legacy probe + sender socket index
/// (within its address family) + reserved byte. Pairing is
/// diagonal by index — socket i only accepts indexed probes
/// from peer socket i — because completion order is
/// independent per side and arbitrary pairing leaves each
/// side with peer addresses it never verified (cross-
/// pairing blackhole, netns retest). Legacy probes are sent
/// only from socket 0 and accepted only on socket 0, so an
/// old single-path peer pairs deterministically with
/// socket 0 and extra sockets simply time out.
const INDEXED_PROBE_LEN: usize = PROBE_LEN + 2;
const PROBE_INTERVAL: Duration = Duration::from_millis(200);
/// Peer-reflexive candidates learned per socket. One symmetric
/// mapping is the norm; the cap only bounds a token holder
/// spraying source ports at us.
const MAX_LEARNED: usize = 4;
/// A learned candidate that sends nothing more within this
/// window is dropped (the peer probes every
/// [`PROBE_INTERVAL`] while punching, so a live mapping
/// refreshes itself long before this).
const LEARNED_TTL: Duration = Duration::from_secs(3);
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
    bind_punch_sockets_n(1).await
}

/// Multipath variant (P3): `n` sockets per family, each with
/// its own source port, so candidate flows hash onto
/// different router paths. `n = 1` is exactly the historical
/// behaviour. Candidates from every socket are gathered and
/// advertised (broker cap [`MAX_CANDIDATES`] still applies;
/// config validation caps `paths` so STUN candidates fit).
pub async fn bind_punch_sockets_n(n: usize) -> std::io::Result<Vec<UdpSocket>> {
    bind_punch_sockets_range(n, None).await
}

/// Port-range variant: when `range` is set, each punch socket
/// binds inside it (rotating start, conflicts skipped) so a
/// firewall / cloud security group can allow exactly that UDP
/// range inbound — the public-side peer behind such a group
/// otherwise never receives probes on its ephemeral punch
/// port (moonshade retest, 2026-12-23: peer-reflexive
/// learning was live but probes never arrived). A full range
/// falls back to an ephemeral port with a WARN instead of
/// failing the negotiation. `None` is exactly the historical
/// ephemeral behaviour. Candidates always advertise the
/// socket's actual bound port, range or not.
pub async fn bind_punch_sockets_range(
    n: usize,
    range: Option<(u16, u16)>,
) -> std::io::Result<Vec<UdpSocket>> {
    let n = n.max(1);
    let mut sockets = Vec::new();
    for _ in 0..n {
        sockets.push(bind_one(false, range).await?);
    }
    for _ in 0..n {
        if let Ok(v6) = bind_one(true, range).await {
            sockets.push(v6);
        }
    }
    Ok(sockets)
}

async fn bind_one(v6: bool, range: Option<(u16, u16)>) -> std::io::Result<UdpSocket> {
    let wildcard = if v6 { "[::]" } else { "0.0.0.0" };
    let Some((lo, hi)) = range else {
        return UdpSocket::bind(format!("{wildcard}:0")).await;
    };
    let span = u32::from(hi) - u32::from(lo) + 1;
    // Rotate the start so concurrent negotiations do not all
    // contend for `lo` first.
    let start = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        ^ std::process::id())
        % span;
    for i in 0..span {
        let port = lo + ((start + i) % span) as u16;
        if let Ok(sock) = UdpSocket::bind(format!("{wildcard}:{port}")).await {
            return Ok(sock);
        }
    }
    tracing::warn!(
        range = %format!("{lo}-{hi}"),
        v6,
        "punch port range exhausted; falling back to ephemeral port"
    );
    UdpSocket::bind(format!("{wildcard}:0")).await
}

/// Gather this side's candidates on the punch sockets: STUN
/// public address per family (same socket, so the mapping
/// matches), then local interface addresses with the socket's
/// port. Bounded by `deadline` — DNS resolution included
/// (#62: an unbounded `lookup_host` behind a dead first
/// nameserver ate the whole budget before any STUN query was
/// sent); STUN failures just mean fewer candidates (LAN-only
/// still works).
pub async fn gather_candidates(
    sockets: &[UdpSocket],
    stun_servers: &[String],
    deadline: Instant,
) -> Vec<SocketAddr> {
    let started = Instant::now();
    let mut out: Vec<SocketAddr> = Vec::new();
    let push = |addr: SocketAddr, out: &mut Vec<SocketAddr>| {
        if !out.contains(&addr) && out.len() < MAX_CANDIDATES {
            out.push(addr);
        }
    };

    // Resolve each server once, concurrently, bounded by the
    // deadline; the v4/v6 results are shared by both sockets
    // (previously 2 sockets × N servers re-resolved serially).
    let resolved = resolve_servers_with(stun_servers, deadline, |server| async move {
        lookup_host(&server).await.map(|addrs| addrs.collect())
    })
    .await;

    // STUN first (the candidate that matters across NATs), one
    // answer per family is enough. Sockets query concurrently;
    // servers on one socket stay serial — concurrent queries on
    // a shared socket would race `recv_from` and drop each
    // other's responses on transaction-id mismatch.
    let stun_results = futures::future::join_all(
        sockets
            .iter()
            .map(|sock| gather_stun_one(sock, stun_servers, &resolved, deadline)),
    )
    .await;
    let mut stun_count = 0;
    for addr in stun_results.into_iter().flatten() {
        stun_count += 1;
        push(addr, &mut out);
    }
    if !stun_servers.is_empty() && stun_count == 0 {
        tracing::warn!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "STUN gathered no public candidate; local candidates only"
        );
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
        for ip in local_interface_ips(local.is_ipv6(), deadline).await {
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            push(SocketAddr::new(ip, port), &mut out);
        }
    }
    out
}

/// Resolve every STUN server concurrently, each bounded by
/// `deadline`. A server whose resolution hangs (dead
/// nameserver) or fails yields an empty list and does not
/// delay the others past the deadline. The resolver is
/// injected so tests can fake a hanging DNS.
async fn resolve_servers_with<F, Fut>(
    servers: &[String],
    deadline: Instant,
    resolve: F,
) -> Vec<Vec<SocketAddr>>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    futures::future::join_all(servers.iter().map(|server| {
        let fut = resolve(server.clone());
        async move {
            match timeout_at(deadline, fut).await {
                Ok(Ok(addrs)) => addrs,
                Ok(Err(e)) => {
                    tracing::warn!(server = %server, error = %e, "STUN server resolution failed");
                    Vec::new()
                }
                Err(_) => {
                    tracing::warn!(
                        server = %server,
                        "STUN server resolution exceeded gather deadline; skipping"
                    );
                    Vec::new()
                }
            }
        }
    }))
    .await
}

/// One socket's STUN gathering: try servers in order until one
/// answers or the deadline looms.
async fn gather_stun_one(
    sock: &UdpSocket,
    stun_servers: &[String],
    resolved: &[Vec<SocketAddr>],
    deadline: Instant,
) -> Option<SocketAddr> {
    let want_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    // No global IPv6 route: a v6 STUN query can only fail
    // (ENETUNREACH), so don't spend budget on it (#62). Local
    // ULA/link-local candidates are still gathered separately.
    if want_v6 && !has_global_ipv6().await {
        tracing::debug!("no global IPv6; skipping IPv6 STUN");
        return None;
    }
    for (server, addrs) in stun_servers.iter().zip(resolved) {
        let Some(&server_addr) = addrs.iter().find(|a| a.is_ipv6() == want_v6) else {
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
            Ok(addr) => return Some(addr),
            Err(e) => {
                tracing::warn!(server = %server, error = %e, "STUN query failed");
            }
        }
    }
    None
}

/// Whether this host has a global IPv6 source address, via a
/// route probe (UDP connect sends nothing).
async fn has_global_ipv6() -> bool {
    let Ok(sock) = UdpSocket::bind("[::]:0").await else {
        return false;
    };
    if sock.connect("[2606:4700:4700::1111]:53").await.is_err() {
        return false;
    }
    sock.local_addr()
        .map(|a| is_global_ipv6(a.ip()))
        .unwrap_or(false)
}

fn is_global_ipv6(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
                && (v6.segments()[0] & 0xfe00) != 0xfc00 // ULA fc00::/7
        }
        IpAddr::V4(_) => false,
    }
}

async fn local_interface_ips(want_v6: bool, deadline: Instant) -> Vec<IpAddr> {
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
    // misses (e.g. no default route, LAN-only host). Bounded
    // by the gather deadline like STUN resolution (#62); the
    // route probe above already covers the primary interface
    // if this times out.
    if let Ok(host) = hostname() {
        if let Ok(Ok(addrs)) = timeout_at(deadline, lookup_host((host.as_str(), 0))).await {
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

fn indexed_probe(probe: &[u8; PROBE_LEN], index: usize) -> [u8; INDEXED_PROBE_LEN] {
    let mut out = [0u8; INDEXED_PROBE_LEN];
    out[..PROBE_LEN].copy_from_slice(probe);
    out[PROBE_LEN] = index as u8;
    out
}

/// Indexed probe from peer socket `index`, or a legacy probe
/// on socket 0 (old single-path peer).
fn probe_matches(buf: &[u8], expected: &[u8; PROBE_LEN], index: usize) -> bool {
    if buf.len() == INDEXED_PROBE_LEN {
        &buf[..PROBE_LEN] == expected && buf[PROBE_LEN] as usize == index
    } else {
        index == 0 && is_probe(buf, expected)
    }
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
    punch_multi(sockets, remote, token, deadline, 1)
        .await
        .into_iter()
        .next()
}

/// Multipath punch (P3): collect up to `max_paths` verified
/// flows (distinct local sockets) instead of stopping at the
/// first. After the first success a short grace window lets
/// sibling sockets finish without delaying setup by the full
/// deadline; the first flow is the primary, exactly the one
/// single-path mode would have picked. `max_paths = 1` is the
/// historical behaviour with no grace wait.
pub async fn punch_multi(
    sockets: Vec<UdpSocket>,
    remote: &[SocketAddr],
    token: &str,
    deadline: Instant,
    max_paths: usize,
) -> Vec<(UdpSocket, SocketAddr)> {
    if sockets.is_empty() || remote.is_empty() || max_paths == 0 {
        return Vec::new();
    }
    let probe = probe_payload(token);
    let remotes: Vec<SocketAddr> = remote.iter().take(MAX_CANDIDATES).copied().collect();

    let mut tasks = tokio::task::JoinSet::new();
    let mut family_index = [0usize; 2];
    for sock in sockets {
        let want_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
        let index = family_index[want_v6 as usize];
        family_index[want_v6 as usize] += 1;
        let targets: Vec<SocketAddr> = remotes
            .iter()
            .copied()
            .filter(|a| a.is_ipv6() == want_v6)
            .collect();
        if targets.is_empty() {
            continue;
        }
        tasks.spawn(async move { punch_one(sock, targets, probe, deadline, index).await });
    }
    let mut flows: Vec<(UdpSocket, SocketAddr)> = Vec::new();
    let mut grace_deadline = deadline;
    while flows.len() < max_paths && !tasks.is_empty() {
        let wait_until = if flows.is_empty() {
            deadline
        } else {
            grace_deadline
        };
        match timeout_at(wait_until, tasks.join_next()).await {
            Ok(Some(Ok(Some(hit)))) => {
                if flows.is_empty() && max_paths > 1 {
                    grace_deadline = (Instant::now() + Duration::from_millis(750)).min(deadline);
                }
                flows.push(hit);
            }
            Ok(Some(_)) => continue, // a socket failed; others may win
            _ => break,              // deadline / grace expired
        }
    }
    tasks.abort_all();
    if max_paths > 1 {
        // Multipath flows must stay unconnected: each local
        // socket probes every candidate and the two sides
        // finish in independent order, so flow pairing is
        // arbitrary (both local sockets may verify against
        // the same peer socket). A connected UDP socket
        // kernel-filters every other source, which black-
        // holes cross-paired data/probes. The multipath
        // transport validates sources against the verified
        // peer set itself.
        return flows;
    }
    let mut connected = Vec::new();
    for (sock, peer) in flows {
        if sock.connect(peer).await.is_ok() {
            connected.push((sock, peer));
        }
    }
    connected
}

/// IPv4-mapped IPv6 judged as the IPv4 it carries (same
/// normalisation as [`candidate_allowed`]).
fn normalized_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// May `from` be learned as a peer-reflexive candidate? The
/// caller has already verified the probe token/index; here:
/// not already a target, port non-zero, source IP equal to an
/// advertised candidate's IP (only the port may differ), and
/// the unexpired learned count under [`MAX_LEARNED`].
fn learnable(
    advertised: &[SocketAddr],
    learned: &[(SocketAddr, Instant)],
    from: SocketAddr,
    now: Instant,
) -> bool {
    if from.port() == 0
        || advertised.contains(&from)
        || learned.iter().any(|(addr, _)| *addr == from)
    {
        return false;
    }
    if learned.iter().filter(|(_, expiry)| *expiry > now).count() >= MAX_LEARNED {
        return false;
    }
    advertised
        .iter()
        .any(|cand| normalized_ip(cand.ip()) == normalized_ip(from.ip()))
}

async fn punch_one(
    sock: UdpSocket,
    targets: Vec<SocketAddr>,
    probe: [u8; PROBE_LEN],
    deadline: Instant,
    index: usize,
) -> Option<(UdpSocket, SocketAddr)> {
    let indexed = indexed_probe(&probe, index);
    let advertised = targets;
    // Probe targets: advertised candidates plus peer-reflexive
    // ones learned from valid probes (see module docs).
    let mut targets = advertised.clone();
    let mut learned: Vec<(SocketAddr, Instant)> = Vec::new();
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
                    // other candidates may still work. Legacy
                    // probe only from socket 0 (see
                    // INDEXED_PROBE_LEN).
                    let _ = sock.send_to(&indexed, target).await;
                    if index == 0 {
                        let _ = sock.send_to(&probe, target).await;
                    }
                }
                next_probe = Instant::now() + PROBE_INTERVAL;
            }
            recv = sock.recv_from(&mut buf) => {
                let (n, from) = match recv {
                    Ok(v) => v,
                    // Transient (ICMP refused on some OSes): keep going.
                    Err(_) => continue,
                };
                let now = Instant::now();
                learned.retain(|(_, expiry)| *expiry > now);
                targets.retain(|addr| {
                    advertised.contains(addr)
                        || learned.iter().any(|(learned_addr, _)| learned_addr == addr)
                });
                if targets.contains(&from) {
                    // Advertised candidate, or a learned one
                    // sending again after we started probing it
                    // (the learning packet itself never reaches
                    // this branch, so one spoofed probe cannot
                    // fake success).
                    if probe_matches(&buf[..n], &probe, index) || is_kcp_segment(&buf[..n]) {
                        return Some((sock, from));
                    }
                    continue;
                }
                // Peer-reflexive learning: valid probe token
                // (and diagonal index) from the peer NAT's IP
                // on an unadvertised port. KCP segments never
                // teach — they carry no token to verify.
                if probe_matches(&buf[..n], &probe, index)
                    && learnable(&advertised, &learned, from, now)
                {
                    tracing::info!(
                        peer_reflexive = %from,
                        "learned peer-reflexive candidate (symmetric NAT?)"
                    );
                    learned.push((from, now + LEARNED_TTL));
                    targets.push(from);
                    // Probe it at once instead of waiting out
                    // the interval: the peer's mapping is open
                    // for us right now.
                    let _ = sock.send_to(&indexed, from).await;
                    if index == 0 {
                        let _ = sock.send_to(&probe, from).await;
                    }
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

    /// #62: a hanging resolution (dead first nameserver) is cut
    /// at the gather deadline and does not eat the budget of
    /// the other servers; each server resolves exactly once
    /// (the result is shared by the v4/v6 sockets).
    #[tokio::test]
    async fn hanging_resolution_is_bounded_and_others_still_resolve() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let calls = Arc::new(AtomicUsize::new(0));
        let servers = vec![
            "hang.example:3478".to_string(),
            "fast.example:3478".to_string(),
        ];
        let start = Instant::now();
        let resolved =
            resolve_servers_with(&servers, start + Duration::from_millis(200), |server| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    if server.starts_with("hang") {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Ok(vec![
                        "203.0.113.7:3478".parse().unwrap(),
                        "[2606:4700:4700::1111]:3478".parse().unwrap(),
                    ])
                }
            })
            .await;
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "deadline honoured, took {:?}",
            start.elapsed()
        );
        assert!(resolved[0].is_empty(), "hanging server skipped");
        assert_eq!(resolved[1].len(), 2, "fast server kept both families");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "one resolution per server");
    }

    #[test]
    fn global_ipv6_detection() {
        assert!(is_global_ipv6("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_global_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_global_ipv6("fd00::1".parse().unwrap()));
        assert!(!is_global_ipv6("::1".parse().unwrap()));
        assert!(!is_global_ipv6("::".parse().unwrap()));
        assert!(!is_global_ipv6("203.0.113.7".parse().unwrap()));
    }

    #[tokio::test]
    async fn punch_sockets_bind_inside_range() {
        let socks = bind_punch_sockets_range(2, Some((31_000, 31_063)))
            .await
            .unwrap();
        assert!(socks.len() >= 2);
        for s in &socks {
            let port = s.local_addr().unwrap().port();
            assert!((31_000..=31_063).contains(&port), "port {port} in range");
        }
    }

    #[tokio::test]
    async fn punch_range_conflict_rotates_and_full_range_falls_back() {
        // Occupy the first ports of a small range; binding must
        // rotate past them, and a fully occupied range must
        // fall back to an ephemeral port instead of failing.
        let range = (31_100u16, 31_103u16);
        let _held: Vec<std::net::UdpSocket> = (range.0..range.1)
            .map(|p| std::net::UdpSocket::bind(("0.0.0.0", p)).unwrap())
            .collect();
        let socks = bind_punch_sockets_range(1, Some(range)).await.unwrap();
        let v4 = socks
            .iter()
            .find(|s| s.local_addr().unwrap().is_ipv4())
            .unwrap();
        assert_eq!(v4.local_addr().unwrap().port(), range.1);
        drop(socks);
        let _last = std::net::UdpSocket::bind(("0.0.0.0", range.1)).unwrap();
        let socks = bind_punch_sockets_range(1, Some(range)).await.unwrap();
        let v4 = socks
            .iter()
            .find(|s| s.local_addr().unwrap().is_ipv4())
            .unwrap();
        assert!(
            !(range.0..=range.1).contains(&v4.local_addr().unwrap().port()),
            "full range falls back outside the range"
        );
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

    /// Multipath punch collects multiple verified flows
    /// (distinct local sockets) in one round.
    #[tokio::test]
    async fn punch_multi_collects_multiple_flows() {
        let socks_a = bind_punch_sockets_n(2).await.unwrap();
        let socks_b = bind_punch_sockets_n(2).await.unwrap();
        let cand = |socks: &[UdpSocket]| -> Vec<SocketAddr> {
            socks
                .iter()
                .filter(|s| !s.local_addr().unwrap().is_ipv6())
                .map(|s| {
                    format!("127.0.0.1:{}", s.local_addr().unwrap().port())
                        .parse()
                        .unwrap()
                })
                .collect()
        };
        let (cand_a, cand_b) = (cand(&socks_a), cand(&socks_b));
        let deadline = Instant::now() + Duration::from_secs(5);
        let (ra, rb) = tokio::join!(
            punch_multi(socks_a, &cand_b, "tok-multi", deadline, 2),
            punch_multi(socks_b, &cand_a, "tok-multi", deadline, 2),
        );
        assert_eq!(ra.len(), 2, "two flows punched");
        assert_eq!(rb.len(), 2, "two flows punched");
        // Regression (cross-pairing): multipath sockets stay
        // unconnected, or the kernel drops cross-paired
        // sources before the transport can accept them.
        for (sock, _) in ra.iter().chain(rb.iter()) {
            assert!(
                sock.peer_addr().is_err(),
                "multipath socket must not be connected"
            );
        }
        // Diagonal pairing: distinct peer sockets per side,
        // never both flows verified against the same peer.
        for flows in [&ra, &rb] {
            let peers: Vec<SocketAddr> = flows.iter().map(|(_, p)| *p).collect();
            assert_ne!(peers[0], peers[1], "cross-paired flows: {peers:?}");
        }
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

    #[test]
    fn learnable_same_ip_other_port_only() {
        let now = Instant::now();
        let advertised = addrs("45.0.1.2:40000,[2606:4700:4700::1111]:40000");
        // Symmetric-NAT mapping: same IP, unadvertised port.
        assert!(learnable(
            &advertised,
            &[],
            "45.0.1.2:51234".parse().unwrap(),
            now
        ));
        assert!(learnable(
            &advertised,
            &[],
            "[2606:4700:4700::1111]:51234".parse().unwrap(),
            now
        ));
        // IPv4-mapped source judged as its IPv4.
        assert!(learnable(
            &advertised,
            &[],
            "[::ffff:45.0.1.2]:51234".parse().unwrap(),
            now
        ));
        // Different IP: never learned (no arbitrary targets).
        assert!(!learnable(
            &advertised,
            &[],
            "45.0.1.3:51234".parse().unwrap(),
            now
        ));
        // Already advertised / port 0: nothing to learn.
        assert!(!learnable(&advertised, &[], advertised[0], now));
        assert!(!learnable(
            &advertised,
            &[],
            "45.0.1.2:0".parse().unwrap(),
            now
        ));
    }

    #[test]
    fn learnable_cap_and_expiry() {
        let now = Instant::now();
        let advertised = addrs("45.0.1.2:40000");
        let learned: Vec<(SocketAddr, Instant)> = (0..MAX_LEARNED)
            .map(|i| {
                (
                    format!("45.0.1.2:{}", 50000 + i).parse().unwrap(),
                    now + LEARNED_TTL,
                )
            })
            .collect();
        let extra: SocketAddr = "45.0.1.2:60000".parse().unwrap();
        assert!(!learnable(&advertised, &learned, extra, now), "cap hit");
        // Already-learned address is not re-learned.
        assert!(!learnable(&advertised, &learned, learned[0].0, now));
        // Once the entries expire, a slot frees up.
        let later = now + LEARNED_TTL + Duration::from_secs(1);
        assert!(learnable(&advertised, &learned, extra, later));
    }

    /// Peer-reflexive learning over loopback: the peer probes
    /// from an unadvertised port on the advertised IP (its
    /// symmetric-NAT mapping); punch learns it, probes back,
    /// and the peer's next probe completes the punch.
    #[tokio::test]
    async fn punch_learns_peer_reflexive_candidate() {
        let socks = bind_punch_sockets().await.unwrap();
        let v4_port = socks[0].local_addr().unwrap().port();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        // Advertised candidate: same IP, a port nobody listens
        // on (the STUN mapping). Punch must not need it.
        let advertised: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert_ne!(advertised, peer_addr);
        tokio::spawn(async move {
            let probe = indexed_probe(&probe_payload("tok-prflx"), 0);
            let target: SocketAddr = format!("127.0.0.1:{v4_port}").parse().unwrap();
            // Probe until the punch side answers toward our
            // real (learned) address, then probe once more.
            let mut buf = [0u8; 64];
            for _ in 0..50 {
                peer.send_to(&probe, target).await.unwrap();
                if let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_millis(100), peer.recv_from(&mut buf)).await
                {
                    peer.send_to(&probe, target).await.unwrap();
                    return;
                }
            }
        });
        let res = punch(
            socks,
            &[advertised],
            "tok-prflx",
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(
            res.map(|(_, peer)| peer),
            Some(peer_addr),
            "punched to the learned address, not the advertised one"
        );
    }

    /// A valid-token probe from a different IP than every
    /// advertised candidate teaches nothing.
    #[tokio::test]
    async fn punch_rejects_peer_reflexive_other_ip() {
        // 127.0.0.2 is loopback on Linux/Windows; skip where
        // the bind is not available (e.g. stock macOS).
        let Ok(peer) = UdpSocket::bind("127.0.0.2:0").await else {
            return;
        };
        let socks = bind_punch_sockets().await.unwrap();
        let v4_port = socks[0].local_addr().unwrap().port();
        tokio::spawn(async move {
            let probe = indexed_probe(&probe_payload("tok-prflx"), 0);
            let target: SocketAddr = format!("127.0.0.1:{v4_port}").parse().unwrap();
            for _ in 0..20 {
                let _ = peer.send_to(&probe, target).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let res = punch(
            socks,
            &addrs("127.0.0.1:9"),
            "tok-prflx",
            Instant::now() + Duration::from_millis(600),
        )
        .await;
        assert!(res.is_none(), "other-IP source must not be learned");
    }

    /// A same-IP probe with the wrong token teaches nothing.
    #[tokio::test]
    async fn punch_rejects_peer_reflexive_bad_token() {
        let socks = bind_punch_sockets().await.unwrap();
        let v4_port = socks[0].local_addr().unwrap().port();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tokio::spawn(async move {
            let probe = indexed_probe(&probe_payload("tok-wrong"), 0);
            let target: SocketAddr = format!("127.0.0.1:{v4_port}").parse().unwrap();
            for _ in 0..20 {
                let _ = peer.send_to(&probe, target).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let res = punch(
            socks,
            &addrs("127.0.0.1:9"),
            "tok-prflx",
            Instant::now() + Duration::from_millis(600),
        )
        .await;
        assert!(res.is_none(), "bad-token probe must not be learned");
    }
}
