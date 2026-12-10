use super::{ConnectionInfo, Plugin, PluginContext};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use fast_socks5::{
    server::{DnsResolveHelper, Socks5ServerProtocol, SocksServerError},
    util::target_addr::TargetAddr,
    ReplyError, Socks5Command,
};
use orbien_core::auth::constant_time_eq;
use orbien_core::config::PluginConfig;
use orbien_core::io::{join_counted, join_counted_idle};
use orbien_core::limit::BandwidthLimiter;
use orbien_core::msg::{self, Message, UdpPacket};
use orbien_core::net::Cidr;
use orbien_core::ratelimit::LogThrottle;
use orbien_core::transport::DynStream;
use orbien_core::udp::spawn_data_ping;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};

/// Connect timeout for the outbound dial (unchanged from before #17).
const RELAY_TIMEOUT_SECS: u64 = 30;
/// Simultaneous SOCKS5 sessions per tunnel when `maxConnections` is 0.
const DEFAULT_SESSION_CAP: usize = 64;
/// Sources tracked for auth failures; stale entries are swept lazily.
const MAX_TRACKED_SOURCES: usize = 1024;
/// Log at most one auth-failure line per interval (per plugin instance).
const FAIL_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Key for failures whose source address is empty or unparseable.
const UNKNOWN_SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));
/// Live UDP associations from one visitor IP (#72), on top of the
/// plugin-wide session cap.
const MAX_ASSOC_PER_SOURCE: usize = 16;
/// Datagrams queued per association; a full queue drops (#72).
const ASSOC_QUEUE: usize = 64;
/// Largest SOCKS5 UDP datagram (header + payload) relayed either way
/// (#72). Inbound is usually bounded lower by the server's
/// `udpPacketSize`; this caps what the plugin will emit or accept.
const MAX_UDP_DATAGRAM: usize = 16 * 1024;
/// Per-association datagram rate, each direction (#72). The server
/// sidecar applies its own per-source/per-tunnel pps limits first.
const ASSOC_PPS: u64 = 1000;
/// Reply frames queued toward the UDP data connection (#72).
const REPLY_QUEUE: usize = 256;
/// Association idle cap when `idleTimeoutSecs = 0` (#72): a UDP
/// association always expires, unlike a TCP relay.
const UDP_IDLE_DEFAULT: Duration = Duration::from_secs(300);
/// Per-datagram DNS resolution budget (#72).
const UDP_DNS_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Socks5Plugin {
    tunnel_name: String,
    allow_private_targets: bool,
    allowed_targets: Vec<Cidr>,
    server_addrs: Vec<IpAddr>,
    idle_timeout: Option<Duration>,
    /// Credential check + per-source failure tracking (#17).
    auth: Arc<AuthGate>,
    /// Concurrent relay cap (#17): `maxConnections` when > 0, else 64.
    /// UDP associations hold a permit too (#72).
    sessions: Arc<Semaphore>,
    /// `plugin.udpAssociate` opt-in (#72).
    udp_associate: bool,
    /// Server advertised `socks5-udp-v1` (#72); see `PluginContext`.
    udp_supported: Arc<AtomicBool>,
    /// Live UDP associations, keyed by pinned visitor address (#72).
    associations: Arc<Mutex<AssocRegistry>>,
    /// Writer side of the current UDP data connection (#72), replaced
    /// when the server reconnects it. The id stops a stale session
    /// from clearing a newer session's writer on exit.
    reply_tx: Arc<Mutex<Option<ReplyTx>>>,
    next_reply_id: AtomicU64,
}

/// One live UDP association (#72): datagrams from its visitor are
/// queued to the association task, which owns the outbound sockets
/// and the TCP control connection.
/// (session id, writer) of the current UDP data connection (#72).
type ReplyTx = (u64, mpsc::Sender<Message>);
/// Datagrams queued to one association: (visitor address, raw
/// SOCKS5 UDP datagram) (#72).
type AssocRx = mpsc::Receiver<(SocketAddr, Vec<u8>)>;

struct AssocEntry {
    id: u64,
    /// Visitor IP from the authenticated TCP control connection.
    ip: IpAddr,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

/// Association routing table (#72). An association starts unpinned
/// unless the ASSOCIATE request named the client's UDP port; the
/// first datagram from the visitor IP pins it to that exact address,
/// and later datagrams must match it exactly. Datagrams matching no
/// association are dropped without a reply, so the relay cannot be
/// used for reflection/amplification by unauthenticated senders.
#[derive(Default)]
struct AssocRegistry {
    next_id: u64,
    pinned: HashMap<SocketAddr, AssocEntry>,
    unpinned: Vec<AssocEntry>,
}

impl AssocRegistry {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.pinned.len() + self.unpinned.len()
    }

    /// Register an association for visitor `ip`, optionally pre-pinned
    /// to `pin`. `None` when the per-source cap is reached or the
    /// pinned address is already claimed.
    fn register(
        &mut self,
        ip: IpAddr,
        pin: Option<SocketAddr>,
    ) -> Option<(u64, AssocRx)> {
        let from_source = self
            .pinned
            .values()
            .chain(self.unpinned.iter())
            .filter(|e| e.ip == ip)
            .count();
        if from_source >= MAX_ASSOC_PER_SOURCE {
            return None;
        }
        if let Some(addr) = pin {
            if self.pinned.contains_key(&addr) {
                return None;
            }
        }
        self.next_id += 1;
        let id = self.next_id;
        let (tx, rx) = mpsc::channel(ASSOC_QUEUE);
        let entry = AssocEntry { id, ip, tx };
        match pin {
            Some(addr) => {
                self.pinned.insert(addr, entry);
            }
            None => self.unpinned.push(entry),
        }
        Some((id, rx))
    }

    /// Route one visitor datagram to its association. Returns false
    /// when no association matches (drop, no reply) or its queue is
    /// full (drop; the association itself stays).
    fn dispatch(&mut self, visitor: SocketAddr, data: Vec<u8>) -> bool {
        if let Some(entry) = self.pinned.get(&visitor) {
            return entry.tx.try_send((visitor, data)).is_ok();
        }
        // First datagram from this IP claims the oldest unpinned
        // association for it and pins the exact address.
        let ip = normalize_ip(visitor.ip());
        if let Some(pos) = self.unpinned.iter().position(|e| e.ip == ip) {
            let entry = self.unpinned.remove(pos);
            let sent = entry.tx.try_send((visitor, data)).is_ok();
            self.pinned.insert(visitor, entry);
            return sent;
        }
        false
    }

    fn remove(&mut self, id: u64) {
        self.pinned.retain(|_, e| e.id != id);
        self.unpinned.retain(|e| e.id != id);
    }
}

/// Constant-time credential check with per-source failure counting and
/// lockout (#17). Runs synchronously: the fast-socks5 auth callback is
/// `FnMut`, so the gate is shared with the `serve` future through an
/// `Arc` instead of `&self`.
struct AuthGate {
    tunnel: String,
    expected_user: String,
    expected_pass: String,
    max_failures: u32,
    lockout: Duration,
    fail_log: LogThrottle,
    state: Mutex<HashMap<IpAddr, FailState>>,
}

struct FailState {
    failures: u32,
    last_failure: Instant,
    locked_until: Option<Instant>,
}

impl AuthGate {
    fn new(
        tunnel: String,
        expected_user: String,
        expected_pass: String,
        max_failures: u32,
        lockout: Duration,
    ) -> Self {
        Self {
            tunnel,
            expected_user,
            expected_pass,
            max_failures,
            lockout,
            fail_log: LogThrottle::new(FAIL_LOG_INTERVAL),
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Source key: the #15 visitor address from `StartDataConn`; empty or
    /// unparseable sources share one bucket so guessing is still limited
    /// when the address is missing.
    fn source_key(src_addr: &str) -> IpAddr {
        src_addr.trim().parse().unwrap_or(UNKNOWN_SOURCE)
    }

    /// True when this source is locked out. Also sweeps stale entries so
    /// the map cannot grow without bound.
    fn is_locked(&self, src: IpAddr) -> bool {
        let mut state = self.state.lock().expect("auth gate lock");
        let now = Instant::now();
        let keep_for = self.lockout.max(Duration::from_secs(1));
        state.retain(|_, st| {
            st.locked_until.is_some_and(|until| until > now)
                || now.duration_since(st.last_failure) < keep_for
        });
        state
            .get(&src)
            .is_some_and(|st| st.locked_until.is_some_and(|until| until > now))
    }

    /// Constant-time credential check that records the outcome. A good
    /// login clears the source's failure state.
    fn check(&self, src: IpAddr, user: &str, pass: &str) -> bool {
        let user_ok = constant_time_eq(user.as_bytes(), self.expected_user.as_bytes());
        let pass_ok = constant_time_eq(pass.as_bytes(), self.expected_pass.as_bytes());
        if user_ok && pass_ok {
            self.state.lock().expect("auth gate lock").remove(&src);
            return true;
        }
        let failures = {
            let mut state = self.state.lock().expect("auth gate lock");
            if state.len() >= MAX_TRACKED_SOURCES && !state.contains_key(&src) {
                // Bound the map: drop an arbitrary entry rather than
                // tracking unboundedly. `is_locked` already swept stale.
                if let Some(k) = state.keys().next().copied() {
                    state.remove(&k);
                }
            }
            let st = state.entry(src).or_insert_with(|| FailState {
                failures: 0,
                last_failure: Instant::now(),
                locked_until: None,
            });
            st.failures += 1;
            st.last_failure = Instant::now();
            if self.max_failures > 0 && st.failures >= self.max_failures {
                st.locked_until = Some(Instant::now() + self.lockout);
            }
            st.failures
        };
        if self.fail_log.should_log() {
            tracing::warn!(
                tunnel = %self.tunnel,
                src = %src,
                failures,
                "socks5 login failed"
            );
        }
        false
    }
}

impl Socks5Plugin {
    pub fn new(ctx: PluginContext, cfg: &PluginConfig) -> Result<Self> {
        let (username, password) = required_credentials(cfg)?;
        // Config validation already parsed these; fail closed if it didn't.
        let allowed_targets = cfg
            .allowed_targets
            .iter()
            .map(|s| Cidr::parse(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("socks5 allowedTargets: {e}"))?;
        let cap = if ctx.max_connections > 0 {
            ctx.max_connections
        } else {
            DEFAULT_SESSION_CAP
        };
        tracing::info!(
            tunnel = %ctx.name,
            username = %username,
            sessions = cap,
            idle_timeout_secs = cfg.idle_timeout_secs,
            allow_private_targets = cfg.allow_private_targets,
            udp_associate = cfg.udp_associate,
            "plugin socks5 ready"
        );
        Ok(Self {
            tunnel_name: ctx.name.clone(),
            allow_private_targets: cfg.allow_private_targets,
            allowed_targets,
            server_addrs: ctx.server_addrs,
            idle_timeout: if cfg.idle_timeout_secs == 0 {
                None
            } else {
                Some(Duration::from_secs(cfg.idle_timeout_secs))
            },
            auth: Arc::new(AuthGate::new(
                ctx.name,
                username,
                password,
                cfg.auth_max_failures,
                Duration::from_secs(cfg.auth_lockout_secs),
            )),
            sessions: Arc::new(Semaphore::new(cap)),
            udp_associate: cfg.udp_associate,
            udp_supported: ctx.socks5_udp_supported,
            associations: Arc::new(Mutex::new(AssocRegistry::default())),
            reply_tx: Arc::new(Mutex::new(None)),
            next_reply_id: AtomicU64::new(0),
        })
    }

    /// Destination policy (#17), applied to the resolved IP. The
    /// allow-list wins over every refusal; the client's own server
    /// address is always refused; non-public destinations (loopback,
    /// link-local, private, unspecified, multicast, broadcast,
    /// documentation, benchmarking, reserved, CGNAT) need the
    /// `allowPrivateTargets` opt-in.
    fn check_destination(&self, target: &TargetAddr) -> Result<(), String> {
        let TargetAddr::Ip(sock) = target else {
            return Err("target was not resolved to an IP".to_string());
        };
        self.check_destination_ip(sock.ip())
    }

    /// The #17 policy on one resolved IP; shared by TCP CONNECT and
    /// every UDP datagram (#72).
    fn check_destination_ip(&self, ip: IpAddr) -> Result<(), String> {
        let ip = normalize_ip(ip);
        if self.allowed_targets.iter().any(|c| c.contains(ip)) {
            return Ok(());
        }
        if self.server_addrs.iter().any(|a| normalize_ip(*a) == ip) {
            return Err(format!("target {ip} is the orbien server address"));
        }
        if !self.allow_private_targets && is_non_public(ip) {
            return Err(format!("target {ip} is not a public address"));
        }
        Ok(())
    }

    async fn serve(&self, conn: ConnectionInfo) -> Result<()> {
        let src = AuthGate::source_key(&conn.src_addr);
        // Refuse locked-out sources before reading credentials: no
        // credential oracle, and the attempt costs no auth round-trip.
        // (The lockout itself was already logged when it was triggered.)
        if self.auth.is_locked(src) {
            tracing::debug!(
                tunnel = %self.tunnel_name,
                src = %conn.src_addr,
                "socks5 source locked out; dropping connection"
            );
            return Err(anyhow!("socks5 source locked out"));
        }
        // Fail fast when the session cap is full instead of queueing: a
        // queued connection would hold a data conn while waiting.
        let _permit = match self.sessions.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::debug!(
                    tunnel = %self.tunnel_name,
                    src = %conn.src_addr,
                    "socks5 session cap reached"
                );
                return Err(anyhow!("socks5 session cap reached"));
            }
        };

        let auth = Arc::clone(&self.auth);
        let (proto, cmd, target_addr) =
            Socks5ServerProtocol::accept_password_auth(conn.stream, move |user, pass| {
                auth.check(src, &user, &pass)
            })
            .await
            .map_err(map_server_err)?
            .0
            .read_command()
            .await
            .map_err(map_server_err)?;

        match cmd {
            Socks5Command::TCPConnect => {
                // DNS resolution is TCP-only here: an ASSOCIATE
                // request's DST is the client's expected UDP address,
                // not a target to resolve (#72).
                let (proto, _cmd, target_addr) = (proto, cmd, target_addr)
                    .resolve_dns()
                    .await
                    .map_err(map_server_err)?;
                if let Err(reason) = self.check_destination(&target_addr) {
                    tracing::debug!(
                        tunnel = %self.tunnel_name,
                        src = %conn.src_addr,
                        target = %target_addr,
                        reason = %reason,
                        "socks5 destination refused"
                    );
                    let _ = proto.reply_error(&ReplyError::ConnectionNotAllowed).await;
                    return Err(anyhow!("socks5 destination refused: {reason}"));
                }
                tracing::debug!(
                    tunnel = %self.tunnel_name,
                    target = %target_addr,
                    "socks5 relay starting"
                );
                if let Err(e) = self.relay(proto, &target_addr).await {
                    tracing::debug!(
                        tunnel = %self.tunnel_name,
                        error = %e,
                        "socks5 relay ended"
                    );
                }
            }
            Socks5Command::UDPAssociate => {
                // The session permit is held for the association's
                // whole life, like a TCP relay (#72).
                self.associate(proto, &conn.src_addr, &conn.dst_addr, conn.dst_port, &target_addr)
                    .await?;
            }
            _ => {
                let _ = proto.reply_error(&ReplyError::CommandNotSupported).await;
                return Err(anyhow!("socks5 unsupported command {:?}", cmd));
            }
        }
        Ok(())
    }

    /// UDP ASSOCIATE (#72), reached only after password auth. The
    /// association is bound to this TCP control connection: it is
    /// registered before the success reply (so a datagram racing the
    /// reply still routes), and `run_association` returns — dropping
    /// the registration and the outbound sockets — when the control
    /// connection closes, errors, sends unexpected bytes, or the
    /// association idles out.
    async fn associate(
        &self,
        proto: Socks5ServerProtocol<DynStream, fast_socks5::server::states::CommandRead>,
        src_addr: &str,
        dst_addr: &str,
        dst_port: u16,
        dst: &TargetAddr,
    ) -> Result<()> {
        if !self.udp_associate || !self.udp_supported.load(Ordering::SeqCst) {
            // Opt-in off, or an old server with no UDP listener on the
            // tunnel port: refuse explicitly instead of replying
            // success while datagrams black-hole (#72).
            let _ = proto.reply_error(&ReplyError::CommandNotSupported).await;
            return Err(anyhow!(
                "socks5 UDP ASSOCIATE refused (udpAssociate={}, server socks5-udp-v1={})",
                self.udp_associate,
                self.udp_supported.load(Ordering::SeqCst)
            ));
        }
        // Source validation needs the visitor IP the server reported
        // for this control connection; without it no datagram could
        // ever be attributed to this authenticated association.
        let Some(src_ip) = src_addr
            .trim()
            .parse::<IpAddr>()
            .ok()
            .map(normalize_ip)
        else {
            let _ = proto.reply_error(&ReplyError::ConnectionNotAllowed).await;
            return Err(anyhow!("socks5 UDP ASSOCIATE without a visitor address"));
        };
        // RFC 1928: DST is the address the client will send datagrams
        // from. A concrete port pre-pins the association; the IP must
        // be the control connection's own (or unspecified), never a
        // third party the client asks us to accept datagrams from.
        let pin = match dst {
            TargetAddr::Ip(addr) if addr.port() != 0 => {
                let ip = normalize_ip(addr.ip());
                if !ip.is_unspecified() && ip != src_ip {
                    let _ = proto.reply_error(&ReplyError::ConnectionNotAllowed).await;
                    return Err(anyhow!(
                        "socks5 UDP ASSOCIATE DST {addr} is not the visitor address {src_ip}"
                    ));
                }
                Some(SocketAddr::new(src_ip, addr.port()))
            }
            _ => None,
        };
        let registered = self
            .associations
            .lock()
            .expect("associations lock")
            .register(src_ip, pin);
        let Some((id, rx)) = registered else {
            let _ = proto.reply_error(&ReplyError::ConnectionNotAllowed).await;
            return Err(anyhow!("socks5 UDP association cap reached for {src_ip}"));
        };
        // Outbound sockets: one per family. IPv6 may be unavailable
        // on the client host; IPv4 failing is fatal to the request.
        let v4 = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(sock) => sock,
            Err(e) => {
                self.associations
                    .lock()
                    .expect("associations lock")
                    .remove(id);
                let _ = proto.reply_error(&ReplyError::GeneralFailure).await;
                return Err(anyhow!("socks5 UDP bind: {e}"));
            }
        };
        let v6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok();
        let bnd = self.bnd_addr(dst_addr, dst_port);
        let control = match proto.reply_success(bnd).await {
            Ok(stream) => stream,
            Err(e) => {
                self.associations
                    .lock()
                    .expect("associations lock")
                    .remove(id);
                return Err(map_server_err(e));
            }
        };
        tracing::debug!(
            tunnel = %self.tunnel_name,
            src = %src_ip,
            pin = ?pin,
            bnd = %bnd,
            "socks5 UDP association established"
        );
        let result = self.run_association(control, rx, v4, v6).await;
        self.associations
            .lock()
            .expect("associations lock")
            .remove(id);
        tracing::debug!(
            tunnel = %self.tunnel_name,
            src = %src_ip,
            "socks5 UDP association ended"
        );
        result
    }

    /// BND.ADDR for the ASSOCIATE reply (#72): the address the visitor
    /// already reached us on (the server's tunnel listener, reported
    /// as the data connection's dst), so datagrams sent there hit the
    /// server's UDP sidecar on the same port. Falls back to the
    /// resolved server address, then unspecified (clients substitute
    /// the proxy address they connected to).
    fn bnd_addr(&self, dst_addr: &str, dst_port: u16) -> SocketAddr {
        if let Ok(ip) = dst_addr.trim().parse::<IpAddr>() {
            if !ip.is_unspecified() {
                return SocketAddr::new(ip, dst_port);
            }
        }
        if let Some(ip) = self.server_addrs.first() {
            return SocketAddr::new(*ip, dst_port);
        }
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dst_port)
    }

    /// One association's relay loop (#72). Ends on control-connection
    /// close/error/unexpected bytes, idle timeout, or the registry
    /// channel closing. Every inbound datagram's target passes the
    /// #17 destination policy (domains resolved per datagram, never
    /// cached, so a rebinding answer is checked as resolved); denied,
    /// fragmented, oversized, or rate-limited datagrams are dropped
    /// silently — UDP has no error channel and a reply would aid
    /// reflection.
    async fn run_association(
        &self,
        mut control: DynStream,
        mut rx: AssocRx,
        v4: UdpSocket,
        v6: Option<UdpSocket>,
    ) -> Result<()> {
        let idle = self.idle_timeout.unwrap_or(UDP_IDLE_DEFAULT);
        let mut deadline = tokio::time::Instant::now() + idle;
        let inbound_limiter = BandwidthLimiter::new(ASSOC_PPS);
        let reply_limiter = BandwidthLimiter::new(ASSOC_PPS);
        // The visitor address replies go to: the pinned source of the
        // most recent accepted datagram. No datagram yet = no replies
        // can be addressed, so early target traffic is dropped.
        let mut visitor: Option<SocketAddr> = None;
        let mut cbuf = [0u8; 64];
        let mut buf4 = vec![0u8; MAX_UDP_DATAGRAM + 1];
        let mut buf6 = vec![0u8; MAX_UDP_DATAGRAM + 1];
        loop {
            tokio::select! {
                // Any control-connection activity ends the association:
                // EOF/error is the RFC termination, and bytes after the
                // ASSOCIATE reply are a protocol violation.
                r = control.read(&mut cbuf) => {
                    match r {
                        Ok(0) => return Ok(()),
                        Ok(_) => return Err(anyhow!("socks5 UDP control connection sent data")),
                        Err(e) => return Err(anyhow!("socks5 UDP control connection: {e}")),
                    }
                }
                d = rx.recv() => {
                    let Some((from, data)) = d else { return Ok(()) };
                    if data.len() > MAX_UDP_DATAGRAM || !inbound_limiter.try_wait_n(1) {
                        continue;
                    }
                    let Some((target, payload)) = parse_udp_datagram(&data) else {
                        continue;
                    };
                    let Some(addr) = self.resolve_udp_target(&target).await else {
                        tracing::debug!(
                            tunnel = %self.tunnel_name,
                            target = ?target,
                            "socks5 UDP datagram target refused or unresolvable"
                        );
                        continue;
                    };
                    let sock = if addr.is_ipv6() { v6.as_ref() } else { Some(&v4) };
                    let Some(sock) = sock else { continue };
                    if sock.send_to(payload, addr).await.is_ok() {
                        visitor = Some(from);
                        deadline = tokio::time::Instant::now() + idle;
                    }
                }
                r = v4.recv_from(&mut buf4) => {
                    if let Ok((n, from)) = r {
                        if n <= MAX_UDP_DATAGRAM
                            && reply_limiter.try_wait_n(1)
                            && self.send_udp_reply(visitor, from, &buf4[..n])
                        {
                            deadline = tokio::time::Instant::now() + idle;
                        }
                    }
                }
                r = async {
                    match &v6 {
                        Some(sock) => sock.recv_from(&mut buf6).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok((n, from)) = r {
                        if n <= MAX_UDP_DATAGRAM
                            && reply_limiter.try_wait_n(1)
                            && self.send_udp_reply(visitor, from, &buf6[..n])
                        {
                            deadline = tokio::time::Instant::now() + idle;
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    tracing::debug!(
                        tunnel = %self.tunnel_name,
                        "socks5 UDP association idle timeout"
                    );
                    return Ok(());
                }
            }
        }
    }

    /// Resolve and policy-check one datagram target (#72). Domains
    /// are resolved fresh for every datagram and every answer is
    /// checked; the first answer passing the #17 policy wins, so a
    /// name resolving to a mix of public and private addresses can
    /// only reach the public ones (unless allow-listed).
    async fn resolve_udp_target(&self, target: &UdpTarget) -> Option<SocketAddr> {
        match target {
            UdpTarget::Ip(addr) => self.check_destination_ip(addr.ip()).ok().map(|()| *addr),
            UdpTarget::Domain(host, port) => {
                let resolved = tokio::time::timeout(
                    UDP_DNS_TIMEOUT,
                    tokio::net::lookup_host((host.as_str(), *port)),
                )
                .await
                .ok()?
                .ok()?;
                resolved
                    .into_iter()
                    .find(|addr| self.check_destination_ip(addr.ip()).is_ok())
            }
        }
    }

    /// Frame one target reply back to the visitor (#72): SOCKS UDP
    /// header carries the real target address, the tunnel frame's
    /// remote is the visitor, so the server's visitor table delivers
    /// it only to an address that sent datagrams. False when there is
    /// no visitor yet, no live UDP data connection, or its bounded
    /// queue is full (drop, never block the association).
    fn send_udp_reply(
        &self,
        visitor: Option<SocketAddr>,
        from: SocketAddr,
        payload: &[u8],
    ) -> bool {
        let Some(visitor) = visitor else { return false };
        let content = encode_udp_datagram(from, payload);
        if content.len() > MAX_UDP_DATAGRAM {
            return false;
        }
        let tx = self
            .reply_tx
            .lock()
            .expect("reply tx lock")
            .as_ref()
            .map(|(_, tx)| tx.clone());
        match tx {
            Some(tx) => tx
                .try_send(Message::UdpPacket(UdpPacket::new(content, Some(visitor))))
                .is_ok(),
            None => false,
        }
    }

    /// Serve the UDP sidecar data connection (#72): visitor datagrams
    /// arrive as `UdpPacket` frames and are routed to associations by
    /// source address; association replies leave through the bounded
    /// reply queue. A data ping keeps the server's UDP read deadline
    /// from recycling an idle-but-healthy connection, exactly like a
    /// UDP tunnel's client session.
    async fn serve_udp(&self, stream: DynStream) -> Result<()> {
        if !self.udp_associate {
            return Err(anyhow!(
                "socks5 UDP data connection but udpAssociate is off"
            ));
        }
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Message>(REPLY_QUEUE);
        let id = self.next_reply_id.fetch_add(1, Ordering::SeqCst) + 1;
        *self.reply_tx.lock().expect("reply tx lock") = Some((id, tx.clone()));
        let ping = spawn_data_ping(tx);
        let writer_task = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if msg::write_msg(&mut writer, &m).await.is_err() {
                    break;
                }
            }
        });
        let result = loop {
            match msg::read_msg(&mut reader).await {
                Ok(Message::UdpPacket(pkt)) => {
                    // No remote = unattributable; oversized = drop.
                    // No association = unauthenticated sender: drop
                    // without a reply (no reflection, #72).
                    if pkt.content.len() > MAX_UDP_DATAGRAM {
                        continue;
                    }
                    if let Some(visitor) = pkt.remote_addr.as_ref().and_then(|a| a.to_std()) {
                        self.associations
                            .lock()
                            .expect("associations lock")
                            .dispatch(visitor, pkt.content);
                    }
                }
                Ok(Message::Ping(_)) => {}
                Ok(other) => {
                    tracing::debug!(
                        tunnel = %self.tunnel_name,
                        ty = other.type_byte(),
                        "socks5 UDP data connection unexpected message"
                    );
                }
                Err(e) => break Err(anyhow!("socks5 UDP data connection read: {e}")),
            }
        };
        {
            let mut slot = self.reply_tx.lock().expect("reply tx lock");
            if slot.as_ref().is_some_and(|(cur, _)| *cur == id) {
                *slot = None;
            }
        }
        ping.abort();
        writer_task.abort();
        result
    }

    /// Same connect + success reply as `run_tcp_proxy`, but the copy uses
    /// `join_counted_idle` so a silent connection ends on the idle
    /// timeout instead of living forever.
    async fn relay(
        &self,
        proto: Socks5ServerProtocol<DynStream, fast_socks5::server::states::CommandRead>,
        target: &TargetAddr,
    ) -> Result<()> {
        let addr = target
            .to_socket_addrs()
            .map_err(|e| anyhow!("socks5 target address: {e}"))?
            .next()
            .ok_or_else(|| anyhow!("socks5 target has no socket address"))?;
        let outbound = match tokio::time::timeout(
            Duration::from_secs(RELAY_TIMEOUT_SECS),
            TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let code = match e.kind() {
                    ErrorKind::TimedOut => ReplyError::HostUnreachable,
                    ErrorKind::ConnectionRefused => ReplyError::ConnectionRefused,
                    _ => ReplyError::GeneralFailure,
                };
                let _ = proto.reply_error(&code).await;
                return Err(anyhow!("socks5 connect {addr}: {e}"));
            }
            Err(_) => {
                let _ = proto.reply_error(&ReplyError::HostUnreachable).await;
                return Err(anyhow!("socks5 connect {addr} timed out"));
            }
        };
        orbien_core::net::enable_nodelay(&outbound);
        let mut inner = proto
            .reply_success(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0))
            .await
            .map_err(map_server_err)?;
        let (sent, received, err) = match self.idle_timeout {
            Some(idle) => join_counted_idle(&mut inner, outbound, idle).await,
            None => join_counted(&mut inner, outbound).await,
        };
        tracing::debug!(
            tunnel = %self.tunnel_name,
            sent,
            received,
            error = ?err,
            "socks5 relay ended"
        );
        Ok(())
    }
}

#[async_trait]
impl Plugin for Socks5Plugin {
    fn name(&self) -> &str {
        "socks5"
    }

    async fn handle(&self, conn: ConnectionInfo) -> Result<()> {
        self.serve(conn).await
    }

    async fn handle_udp(&self, stream: DynStream) -> Result<()> {
        self.serve_udp(stream).await
    }
}

/// One SOCKS5 UDP datagram's target (#72).
#[derive(Debug)]
enum UdpTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

/// Parse a SOCKS5 UDP datagram header (RFC 1928 §7): RSV(2) FRAG(1)
/// ATYP DST.ADDR DST.PORT, then payload. Fragmented datagrams
/// (FRAG != 0) are dropped — reassembly is optional in the RFC and
/// not implemented; nonzero RSV, unknown ATYP, truncated headers,
/// and empty payloads are dropped the same way.
fn parse_udp_datagram(data: &[u8]) -> Option<(UdpTarget, &[u8])> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    let (target, header_len) = match data[3] {
        0x01 => {
            if data.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            let port = u16::from_be_bytes([data[8], data[9]]);
            (UdpTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 10)
        }
        0x03 => {
            let name_len = *data.get(4)? as usize;
            if name_len == 0 || data.len() < 5 + name_len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&data[5..5 + name_len]).ok()?;
            let port = u16::from_be_bytes([data[5 + name_len], data[6 + name_len]]);
            (UdpTarget::Domain(host.to_string(), port), 7 + name_len)
        }
        0x04 => {
            if data.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[4..20]);
            let port = u16::from_be_bytes([data[20], data[21]]);
            (
                UdpTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                22,
            )
        }
        _ => return None,
    };
    let payload = &data[header_len..];
    if payload.is_empty() {
        return None;
    }
    Some((target, payload))
}

/// Build a SOCKS5 UDP reply datagram (#72): RSV/FRAG zero, ATYP and
/// address of the real target that sent the payload.
fn encode_udp_datagram(from: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 22);
    out.extend_from_slice(&[0, 0, 0]);
    match from.ip() {
        IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&from.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is the same host as the IPv4
/// address; normalize before any range check (#15 pattern).
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        ip => ip,
    }
}

/// True for addresses that are not globally routable unicast
/// destinations. `IpAddr` itself only exposes `is_unspecified` /
/// `is_loopback` / `is_multicast`, so match on the family (#17).
fn is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                // No stable std helpers for these three (still behind the
                // `ip` feature); check the prefixes directly.
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
                || (o[0] & 0xf0) == 0xf0 // 240.0.0.0/4 reserved
                || (o[0] == 100 && (o[1] & 0xc0) == 0x40) // 100.64.0.0/10 shared (CGNAT)
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                // 2001:db8::/32 documentation range (no std helper).
                || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8)
        }
    }
}

fn required_credentials(cfg: &PluginConfig) -> Result<(String, String)> {
    let user = cfg.username.trim();
    let pass = cfg.password.trim();
    if user.is_empty() || pass.is_empty() {
        bail!("socks5 plugin requires username and password");
    }
    Ok((user.to_string(), pass.to_string()))
}

fn map_server_err(err: SocksServerError) -> anyhow::Error {
    anyhow::Error::new(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbien_core::transport::boxed_stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn context() -> PluginContext {
        PluginContext {
            name: "socks5-test".to_owned(),
            cert_common_name: "localhost".to_owned(),
            server_addrs: vec!["10.9.8.7".parse().unwrap()],
            max_connections: 0,
            // #72 tests exercise ASSOCIATE; the capability-off path
            // flips the plugin's flag directly.
            socks5_udp_supported: Arc::new(AtomicBool::new(true)),
        }
    }

    fn config() -> PluginConfig {
        PluginConfig {
            plugin_type: "socks5".to_owned(),
            username: "admin".to_owned(),
            password: "correct-horse-battery".to_owned(),
            ..Default::default()
        }
    }

    fn plugin_with(cfg: PluginConfig) -> Socks5Plugin {
        Socks5Plugin::new(context(), &cfg).unwrap()
    }

    fn dest(ip: &str) -> TargetAddr {
        TargetAddr::Ip(SocketAddr::new(ip.parse().unwrap(), 80))
    }

    #[test]
    fn private_targets_refused_by_default() {
        let p = plugin_with(config());
        for ip in [
            "127.0.0.1",
            "127.9.9.9",
            "10.0.0.5",
            "172.16.4.4",
            "192.168.1.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "::ffff:10.0.0.5",
        ] {
            assert!(
                p.check_destination(&dest(ip)).is_err(),
                "{ip} must be refused"
            );
        }
        assert!(p.check_destination(&dest("8.8.8.8")).is_ok());
        assert!(p.check_destination(&dest("2606:4700:4700::1111")).is_ok());
    }

    #[test]
    fn allow_list_wins_over_refusals() {
        let mut cfg = config();
        cfg.allowed_targets = vec!["10.0.0.0/8".to_string(), "192.168.1.100".to_string()];
        let p = plugin_with(cfg);
        assert!(p.check_destination(&dest("10.9.9.9")).is_ok());
        assert!(p.check_destination(&dest("192.168.1.100")).is_ok());
        assert!(p.check_destination(&dest("192.168.1.101")).is_err());
        // The server address is refused unless it is on the allow list.
        assert!(p.check_destination(&dest("10.9.8.7")).is_ok());
    }

    #[test]
    fn server_address_refused_even_with_private_opt_in() {
        let mut cfg = config();
        cfg.allow_private_targets = true;
        let p = plugin_with(cfg);
        assert!(p.check_destination(&dest("10.0.0.5")).is_ok());
        assert!(p.check_destination(&dest("10.9.8.7")).is_err());
    }

    #[test]
    fn credentials_compare_in_constant_time() {
        let p = plugin_with(config());
        let src = "203.0.113.7".parse().unwrap();
        assert!(p.auth.check(src, "admin", "correct-horse-battery"));
        assert!(!p.auth.check(src, "admin", "correct-horse-batterx"));
        assert!(!p.auth.check(src, "admix", "correct-horse-battery"));
        assert!(!p.auth.check(src, "admin", "short"));
    }

    #[test]
    fn failures_lock_out_and_success_resets() {
        let mut cfg = config();
        cfg.auth_max_failures = 3;
        cfg.auth_lockout_secs = 60;
        let p = plugin_with(cfg);
        let src: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(!p.auth.is_locked(src));
        assert!(!p.auth.check(src, "admin", "nope"));
        assert!(!p.auth.check(src, "admin", "nope"));
        assert!(!p.auth.is_locked(src));
        assert!(!p.auth.check(src, "admin", "nope"));
        assert!(p.auth.is_locked(src));
        // A second plugin with a 1 s lockout proves expiry and reset.
        let mut cfg2 = config();
        cfg2.auth_max_failures = 2;
        cfg2.auth_lockout_secs = 1;
        let p2 = plugin_with(cfg2);
        let src2: IpAddr = "203.0.113.8".parse().unwrap();
        assert!(!p2.auth.check(src2, "admin", "nope"));
        assert!(!p2.auth.check(src2, "admin", "nope"));
        assert!(p2.auth.is_locked(src2));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(!p2.auth.is_locked(src2));
        assert!(p2.auth.check(src2, "admin", "correct-horse-battery"));
        assert!(!p2.auth.is_locked(src2));
    }

    #[test]
    fn unknown_source_shares_one_bucket() {
        let mut cfg = config();
        cfg.auth_max_failures = 2;
        cfg.auth_lockout_secs = 60;
        let p = plugin_with(cfg);
        let unknown = AuthGate::source_key("");
        assert_eq!(unknown, UNKNOWN_SOURCE);
        assert!(!p.auth.check(unknown, "admin", "nope"));
        assert!(!p.auth.check(unknown, "admin", "nope"));
        assert!(p.auth.is_locked(unknown));
    }

    /// Drive `serve` over a duplex stream with a hand-rolled minimal
    /// SOCKS5 client: greeting, user/pass subnegotiation, CONNECT.
    struct Socks5Client {
        stream: tokio::io::DuplexStream,
    }

    impl Socks5Client {
        async fn greet(&mut self) {
            self.stream.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut buf = [0u8; 2];
            self.stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [0x05, 0x02], "server must select password auth");
        }

        /// Returns the auth status byte (0 = ok).
        async fn login(&mut self, user: &str, pass: &str) -> u8 {
            let mut req = vec![0x01, user.len() as u8];
            req.extend_from_slice(user.as_bytes());
            req.push(pass.len() as u8);
            req.extend_from_slice(pass.as_bytes());
            self.stream.write_all(&req).await.unwrap();
            let mut buf = [0u8; 2];
            self.stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf[0], 0x01);
            buf[1]
        }

        /// UDP ASSOCIATE with an unspecified DST (0.0.0.0:0); returns
        /// the 10-byte reply.
        async fn associate(&mut self) -> Vec<u8> {
            self.stream
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            self.read_reply().await
        }

        async fn connect_to(&mut self, ip: [u8; 4], port: u16) {
            let mut req = vec![0x05, 0x01, 0x00, 0x01];
            req.extend_from_slice(&ip);
            req.extend_from_slice(&port.to_be_bytes());
            self.stream.write_all(&req).await.unwrap();
        }

        async fn read_reply(&mut self) -> Vec<u8> {
            let mut buf = vec![0u8; 10];
            self.stream.read_exact(&mut buf).await.unwrap();
            buf
        }
    }

    fn run_plugin(
        plugin: Arc<Socks5Plugin>,
        stream: tokio::io::DuplexStream,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let conn = ConnectionInfo {
                stream: boxed_stream(stream),
                src_addr: "203.0.113.7".to_string(),
                src_port: 50000,
                dst_addr: String::new(),
                dst_port: 0,
            };
            let _ = plugin.handle(conn).await;
        })
    }

    #[tokio::test]
    async fn serve_refuses_loopback_target() {
        let plugin = Arc::new(plugin_with(config()));
        let (a, b) = tokio::io::duplex(4096);
        let task = run_plugin(Arc::clone(&plugin), b);
        let mut client = Socks5Client { stream: a };
        client.greet().await;
        assert_eq!(client.login("admin", "correct-horse-battery").await, 0);
        client.connect_to([127, 0, 0, 1], 80).await;
        let reply = client.read_reply().await;
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x02, "loopback must be refused (not allowed)");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn serve_relay_to_allowed_target_and_idle_timeout() {
        // Allow-list the loopback range so a local listener is reachable.
        let mut cfg = config();
        cfg.allowed_targets = vec!["127.0.0.0/8".to_string()];
        cfg.idle_timeout_secs = 1;
        let plugin = Arc::new(plugin_with(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            // Then stay silent: the plugin must end the relay on the idle
            // timeout instead of holding it forever.
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let (a, b) = tokio::io::duplex(65536);
        let task = run_plugin(Arc::clone(&plugin), b);
        let mut client = Socks5Client { stream: a };
        client.greet().await;
        assert_eq!(client.login("admin", "correct-horse-battery").await, 0);
        client.connect_to([127, 0, 0, 1], port).await;
        let reply = client.read_reply().await;
        assert_eq!(reply[1], 0x00, "allowed target must connect: {reply:?}");
        client.stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        client.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // Silence from here: the idle timeout (1 s) must end the relay.
        let done = tokio::time::timeout(Duration::from_secs(5), task).await;
        assert!(done.is_ok(), "relay must end on the idle timeout");
        echo.abort();
    }

    #[tokio::test]
    async fn serve_locks_out_after_failures() {
        let mut cfg = config();
        cfg.auth_max_failures = 2;
        cfg.auth_lockout_secs = 60;
        let plugin = Arc::new(plugin_with(cfg));
        for _ in 0..2 {
            let (a, b) = tokio::io::duplex(4096);
            let task = run_plugin(Arc::clone(&plugin), b);
            let mut client = Socks5Client { stream: a };
            client.greet().await;
            // Any non-zero status means failure (fast-socks5 sends 0xFF).
            assert_ne!(client.login("admin", "wrong").await, 0);
            task.await.unwrap();
        }
        // Third attempt from the same source is dropped before auth: the
        // server never answers the greeting.
        let (mut a, b) = tokio::io::duplex(4096);
        let task = run_plugin(Arc::clone(&plugin), b);
        a.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), a.read(&mut [0u8; 2])).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "locked-out source must get no greeting reply, got {closed:?}"
        );
        task.await.unwrap();
    }

    // ── UDP ASSOCIATE (#72) ──────────────────────────────────────────
    // The visitor side is simulated at the tunnel-frame level: the
    // test writes `UdpPacket` frames (remote = visitor address) into
    // the plugin's UDP data connection and reads reply frames back,
    // exactly what the server sidecar does. The target side is a real
    // loopback UDP echo socket, so these need working loopback UDP
    // (CI has it; a sandbox that blocks UDP sendto fails here
    // environmentally, like the P2P hole-punch tests).

    fn udp_config() -> PluginConfig {
        let mut cfg = config();
        cfg.udp_associate = true;
        cfg.allowed_targets = vec!["127.0.0.0/8".to_string()];
        cfg
    }

    /// Visitor address used by `run_plugin` (src 203.0.113.7) with a
    /// concrete UDP port.
    fn visitor() -> SocketAddr {
        "203.0.113.7:40000".parse().unwrap()
    }

    fn udp_datagram(target: SocketAddr, frag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = encode_udp_datagram(target, payload);
        out[2] = frag;
        out
    }

    fn domain_datagram(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0, 0, 0x03, host.len() as u8];
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Spawn the plugin's UDP data connection; returns the test's end
    /// of the frame stream.
    fn run_udp_session(plugin: Arc<Socks5Plugin>) -> tokio::io::DuplexStream {
        let (a, b) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let _ = plugin.handle_udp(boxed_stream(b)).await;
        });
        a
    }

    async fn send_frame(peer: &mut tokio::io::DuplexStream, from: SocketAddr, content: Vec<u8>) {
        msg::write_msg(
            peer,
            &Message::UdpPacket(UdpPacket::new(content, Some(from))),
        )
        .await
        .unwrap();
    }

    /// Next reply frame's content, or None on timeout (a dropped
    /// datagram produces no frame at all).
    async fn recv_frame(
        peer: &mut tokio::io::DuplexStream,
        wait: Duration,
    ) -> Option<(SocketAddr, Vec<u8>)> {
        match tokio::time::timeout(wait, msg::read_msg(peer)).await {
            Ok(Ok(Message::UdpPacket(pkt))) => Some((
                pkt.remote_addr.as_ref().and_then(|a| a.to_std()).unwrap(),
                pkt.content,
            )),
            Ok(other) => panic!("expected UdpPacket frame, got {other:?}"),
            Err(_) => None,
        }
    }

    /// This VM blocks UDP `sendto` even on loopback (EPERM), so the
    /// echo tests cannot run here; CI (ubuntu/windows) can. Probe
    /// once and skip loudly instead of failing environmentally —
    /// the same treatment the P2P hole-punch tests need here.
    fn udp_loopback_available() -> bool {
        let Ok(sock) = std::net::UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(addr) = sock.local_addr() else {
            return false;
        };
        match sock.send_to(b"probe", addr) {
            Ok(_) => true,
            Err(e) => {
                eprintln!("skipping UDP echo test: loopback sendto unavailable: {e}");
                false
            }
        }
    }

    async fn spawn_udp_echo() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    /// Authenticate + ASSOCIATE; returns the client (holding the
    /// control connection open) and the plugin task.
    async fn associated(plugin: &Arc<Socks5Plugin>) -> (Socks5Client, tokio::task::JoinHandle<()>) {
        let (a, b) = tokio::io::duplex(4096);
        let task = run_plugin(Arc::clone(plugin), b);
        let mut client = Socks5Client { stream: a };
        client.greet().await;
        assert_eq!(client.login("admin", "correct-horse-battery").await, 0);
        let reply = client.associate().await;
        assert_eq!(reply[1], 0x00, "ASSOCIATE must succeed: {reply:?}");
        (client, task)
    }

    #[tokio::test]
    async fn udp_echo_roundtrip_ip_and_domain() {
        if !udp_loopback_available() {
            return;
        }
        let plugin = Arc::new(plugin_with(udp_config()));
        let mut peer = run_udp_session(Arc::clone(&plugin));
        let echo = spawn_udp_echo().await;
        let (_client, _task) = associated(&plugin).await;

        send_frame(&mut peer, visitor(), udp_datagram(echo, 0, b"ping")).await;
        let (to, content) = recv_frame(&mut peer, Duration::from_secs(2))
            .await
            .expect("echo reply frame");
        assert_eq!(to, visitor(), "reply must be addressed to the visitor");
        let (target, payload) = parse_udp_datagram(&content).unwrap();
        assert!(
            matches!(target, UdpTarget::Ip(addr) if addr == echo),
            "reply header must carry the real target, got {target:?}"
        );
        assert_eq!(payload, b"ping");

        // Domain target: resolved per datagram and policy-checked.
        // `localhost` may also resolve to ::1, which is not on the
        // allow list here, so only the 127.0.0.1 answer may be used.
        send_frame(
            &mut peer,
            visitor(),
            domain_datagram("localhost", echo.port(), b"pong"),
        )
        .await;
        let (_to, content) = recv_frame(&mut peer, Duration::from_secs(2))
            .await
            .expect("domain echo reply frame");
        let (_target, payload) = parse_udp_datagram(&content).unwrap();
        assert_eq!(payload, b"pong");
    }

    #[tokio::test]
    async fn udp_denied_fragmented_and_wrong_source_dropped() {
        if !udp_loopback_available() {
            return;
        }
        let plugin = Arc::new(plugin_with(udp_config()));
        let mut peer = run_udp_session(Arc::clone(&plugin));
        let echo = spawn_udp_echo().await;
        let (_client, _task) = associated(&plugin).await;

        // Policy-denied target (private, not allow-listed): dropped.
        let denied: SocketAddr = "10.0.0.5:53".parse().unwrap();
        send_frame(&mut peer, visitor(), udp_datagram(denied, 0, b"dns")).await;
        assert!(
            recv_frame(&mut peer, Duration::from_millis(300))
                .await
                .is_none(),
            "denied target must produce no reply"
        );

        // Fragmented datagram (FRAG != 0): dropped per RFC allowance.
        send_frame(&mut peer, visitor(), udp_datagram(echo, 1, b"frag")).await;
        assert!(
            recv_frame(&mut peer, Duration::from_millis(300))
                .await
                .is_none(),
            "fragmented datagram must produce no reply"
        );

        // Wrong source IP (no association): dropped, no reflection.
        let stranger: SocketAddr = "198.51.100.9:40000".parse().unwrap();
        send_frame(&mut peer, stranger, udp_datagram(echo, 0, b"spoof")).await;
        assert!(
            recv_frame(&mut peer, Duration::from_millis(300))
                .await
                .is_none(),
            "unauthenticated source must produce no reply"
        );

        // The association is still alive and now pins visitor()'s
        // exact address; the same IP on another port is then refused.
        send_frame(&mut peer, visitor(), udp_datagram(echo, 0, b"ok")).await;
        assert!(recv_frame(&mut peer, Duration::from_secs(2))
            .await
            .is_some());
        let other_port: SocketAddr = "203.0.113.7:40001".parse().unwrap();
        send_frame(&mut peer, other_port, udp_datagram(echo, 0, b"late")).await;
        assert!(
            recv_frame(&mut peer, Duration::from_millis(300))
                .await
                .is_none(),
            "datagram from an unpinned port must be dropped after pinning"
        );
    }

    #[tokio::test]
    async fn udp_control_close_kills_association() {
        if !udp_loopback_available() {
            return;
        }
        let plugin = Arc::new(plugin_with(udp_config()));
        let mut peer = run_udp_session(Arc::clone(&plugin));
        let echo = spawn_udp_echo().await;
        let (client, task) = associated(&plugin).await;
        send_frame(&mut peer, visitor(), udp_datagram(echo, 0, b"ping")).await;
        assert!(recv_frame(&mut peer, Duration::from_secs(2))
            .await
            .is_some());

        // Closing the TCP control connection ends the association.
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("association task must end with the control connection")
            .unwrap();
        assert_eq!(
            plugin.associations.lock().unwrap().len(),
            0,
            "association must be deregistered"
        );
        send_frame(&mut peer, visitor(), udp_datagram(echo, 0, b"ping")).await;
        assert!(
            recv_frame(&mut peer, Duration::from_millis(300))
                .await
                .is_none(),
            "datagram after control close must produce no reply"
        );
    }

    #[tokio::test]
    async fn udp_associate_refused_when_disabled_or_unsupported() {
        // Opt-in off (default): CommandNotSupported (0x07).
        let plugin = Arc::new(plugin_with(config()));
        let (a, b) = tokio::io::duplex(4096);
        let task = run_plugin(Arc::clone(&plugin), b);
        let mut client = Socks5Client { stream: a };
        client.greet().await;
        assert_eq!(client.login("admin", "correct-horse-battery").await, 0);
        assert_eq!(client.associate().await[1], 0x07);
        task.await.unwrap();

        // Opt-in on but the server never advertised socks5-udp-v1:
        // same explicit refusal, never a black-hole success.
        let plugin = Arc::new(plugin_with(udp_config()));
        plugin.udp_supported.store(false, Ordering::SeqCst);
        let (a, b) = tokio::io::duplex(4096);
        let task = run_plugin(Arc::clone(&plugin), b);
        let mut client = Socks5Client { stream: a };
        client.greet().await;
        assert_eq!(client.login("admin", "correct-horse-battery").await, 0);
        assert_eq!(client.associate().await[1], 0x07);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_associate_requires_auth() {
        // Wrong password: auth fails and the connection is closed
        // before any command (ASSOCIATE included) is read.
        let plugin = Arc::new(plugin_with(udp_config()));
        let (a, b) = tokio::io::duplex(4096);
        let task = run_plugin(Arc::clone(&plugin), b);
        let mut client = Socks5Client { stream: a };
        client.greet().await;
        assert_ne!(client.login("admin", "wrong").await, 0);
        task.await.unwrap();
        assert_eq!(plugin.associations.lock().unwrap().len(), 0);
    }

    #[test]
    fn udp_registry_caps_and_pinning() {
        let mut reg = AssocRegistry::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // Per-source cap.
        let mut keep = Vec::new();
        for _ in 0..MAX_ASSOC_PER_SOURCE {
            keep.push(reg.register(ip, None).expect("under cap"));
        }
        assert!(reg.register(ip, None).is_none(), "per-source cap");
        // A different source is unaffected.
        let other: IpAddr = "198.51.100.9".parse().unwrap();
        assert!(reg.register(other, None).is_some());
        // Dispatch from an unknown IP matches nothing.
        let stranger: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        assert!(!reg.dispatch(stranger, vec![1]));
        // First datagram pins; a second port from the same IP then
        // claims the next unpinned association, not the pinned one.
        let first: SocketAddr = "203.0.113.7:1000".parse().unwrap();
        assert!(reg.dispatch(first, vec![1]));
        assert!(reg.dispatch(first, vec![2]));
        // Duplicate pre-pin is refused.
        let pinned: SocketAddr = "198.51.100.9:2000".parse().unwrap();
        assert!(reg.register(other, Some(pinned)).is_some());
        assert!(reg.register(other, Some(pinned)).is_none());
        drop(keep);
    }

    #[test]
    fn udp_datagram_parse_and_encode() {
        let addr: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        let wire = encode_udp_datagram(addr, b"query");
        let (target, payload) = parse_udp_datagram(&wire).unwrap();
        assert!(matches!(target, UdpTarget::Ip(a) if a == addr));
        assert_eq!(payload, b"query");
        // Nonzero RSV, FRAG, unknown ATYP, truncation, empty payload.
        let mut bad = wire.clone();
        bad[0] = 1;
        assert!(parse_udp_datagram(&bad).is_none());
        let mut bad = wire.clone();
        bad[2] = 0x80;
        assert!(parse_udp_datagram(&bad).is_none());
        assert!(parse_udp_datagram(&[0, 0, 0, 0x02, 1, 2, 3]).is_none());
        assert!(parse_udp_datagram(&wire[..10]).is_none());
        assert!(parse_udp_datagram(&encode_udp_datagram(addr, b"")).is_none());
    }
}
