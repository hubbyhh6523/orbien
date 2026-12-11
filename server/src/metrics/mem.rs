use super::counter::Counter;
use super::date_counter::DateCounter;
use super::hour_counter::HourCounter;
use super::traits::ServerMetrics;
use super::{ClockFn, CLOSED_TUNNEL_RETENTION_SECS, RESERVE_DAYS, RESERVE_HOURS};
use chrono::{Duration, Local, NaiveDate, Timelike};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficWindow {
    Days7,
    Hours24,
}

impl TrafficWindow {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "24h" | "hour" | "hours" | "1d" => Self::Hours24,
            _ => Self::Days7,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ServerSnapshot {
    /// #5: cumulative bytes since process start (monotonic — the old
    /// "today" value dropped to zero at local midnight, so the
    /// `*_bytes_total` metrics built on it were not real counters).
    pub total_traffic_in: u64,
    pub total_traffic_out: u64,
    /// #5: accepted connections since process start (failed accepts
    /// are not counted — only `open_connection` bumps this).
    pub connections_total: u64,
    pub active_connections: usize,
    pub client_counts: usize,
    pub total_client_counts: usize,
    pub tunnel_type_counts: HashMap<String, usize>,
    /// Rejections by the #13/#14/#15 limits, keyed by the fixed reason set:
    /// pre_login_timeout, first_message_too_large, pre_login_cap,
    /// waiting_visitors, idle_timeout, unexpected_message, deny_src_cidrs,
    /// udp_no_visitor, udp_session_cap, udp_rate_limited, udp_channel_full,
    /// udp_send_error, udp_truncated, udp_recv_reset, auth_failed,
    /// and the #9 HTTPS
    /// gateway failures: https_no_match, https_no_sni, https_invalid_hello,
    /// https_tunnel_unavailable, https_conn_cap.
    pub limit_rejections: HashMap<String, u64>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TunnelSnapshot {
    pub name: String,
    pub tunnel_type: String,
    pub user: String,
    pub session_id: String,
    pub today_traffic_in: u64,
    pub today_traffic_out: u64,
    /// #5: cumulative bytes for this tunnel name since process start.
    /// Unlike `today_traffic_*` these never reset at midnight; a
    /// re-registration (even with a different type) keeps them.
    pub total_traffic_in: u64,
    pub total_traffic_out: u64,
    /// #5: accepted connections for this tunnel since process start.
    pub connections_total: u64,
    pub active_connections: usize,
    pub last_start_at: Option<i64>,
    pub last_close_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct TrafficPoint {
    pub date: String,
    pub traffic_in: u64,
    pub traffic_out: u64,
}

#[derive(Debug, Clone)]
pub struct TunnelTrafficHistory {
    pub name: String,
    pub unit: &'static str,
    pub granularity: &'static str,
    pub history: Vec<TrafficPoint>,
}

/// Live connections counted against one session token (#5 slice 2).
/// `token` is the token id (SHA-256 hex), never the raw token — the
/// dashboard endpoint joins it against the configured policies by id.
#[derive(Debug, Clone)]
pub struct TokenConnSnapshot {
    pub token: String,
    pub active_conns: usize,
}

/// One live visitor connection through a tunnel (#3, slice 3).
/// `trafficIn`/`trafficOut` are deliberately absent: byte counts are
/// only known when the join finishes, so a live entry cannot report
/// them; the dashboard UI treats the fields as optional.
#[derive(Debug, Clone)]
pub struct ConnRecord {
    pub id: u64,
    pub remote_addr: std::net::SocketAddr,
    /// Unix seconds when the connection was established.
    pub connected_at_unix: i64,
}

/// #3, slice 3: at most this many live entries are listed per tunnel.
/// A connection past the cap still works — it is just not listed.
pub(crate) const MAX_LIVE_CONNECTIONS_PER_TUNNEL: usize = 1024;

/// #4, slice 2: at most this many distinct tunnel names are tracked.
/// A client that registers and closes tunnels in a loop used to grow
/// this map without bound; past the cap the oldest *closed* entry is
/// evicted (never a live one — live entries have no close time, so
/// they sort last). `/metrics` iterates this map, so the cap also
/// bounds scrape cost.
pub(crate) const MAX_TUNNEL_METRICS: usize = 4096;

/// The fixed `limit_rejections` reason set (see `ServerSnapshot`);
/// persisted counters naming anything else are dropped on import.
pub(crate) const KNOWN_LIMIT_REJECT_REASONS: &[&str] = &[
    "pre_login_timeout",
    "first_message_too_large",
    "pre_login_cap",
    "waiting_visitors",
    "idle_timeout",
    "unexpected_message",
    "deny_src_cidrs",
    "auth_failed",
    "udp_no_visitor",
    "udp_session_cap",
    "udp_rate_limited",
    "udp_channel_full",
    "udp_send_error",
    "udp_truncated",
    "udp_recv_reset",
    "https_no_match",
    "https_no_sni",
    "https_invalid_hello",
    "https_tunnel_unavailable",
    "https_conn_cap",
    "tcp_conn_cap",
];

struct TunnelStats {
    tunnel_type: String,
    user: String,
    session_id: String,
    traffic_in: DateCounter,
    traffic_out: DateCounter,
    traffic_in_hourly: HourCounter,
    traffic_out_hourly: HourCounter,
    /// #5: cumulative bytes and accepted connections since process
    /// start. `Counter` is atomic, so these are monotonic even though
    /// the day/hour buckets rotate; they are only reset by a restart.
    total_in: Counter,
    total_out: Counter,
    total_connections: Counter,
    active_connections: Counter,
    last_start_unix: Option<i64>,
    last_close_unix: Option<i64>,
}

impl TunnelStats {
    fn new(tunnel_type: &str, user: &str, session_id: &str, clock: &ClockFn) -> Self {
        Self {
            tunnel_type: tunnel_type.to_string(),
            user: user.to_string(),
            session_id: session_id.to_string(),
            traffic_in: DateCounter::with_clock(RESERVE_DAYS, clock.clone()),
            traffic_out: DateCounter::with_clock(RESERVE_DAYS, clock.clone()),
            traffic_in_hourly: HourCounter::with_clock(RESERVE_HOURS, clock.clone()),
            traffic_out_hourly: HourCounter::with_clock(RESERVE_HOURS, clock.clone()),
            total_in: Counter::new(),
            total_out: Counter::new(),
            total_connections: Counter::new(),
            active_connections: Counter::new(),
            last_start_unix: None,
            last_close_unix: None,
        }
    }
}

struct State {
    total_traffic_in: DateCounter,
    total_traffic_out: DateCounter,
    total_traffic_in_hourly: HourCounter,
    total_traffic_out_hourly: HourCounter,
    /// #5: cumulative server-wide bytes and accepted connections
    /// since process start (see `ServerSnapshot`).
    total_in: Counter,
    total_out: Counter,
    total_connections: Counter,
    active_connections: Counter,
    client_counts: Counter,
    token_conns: HashMap<String, Counter>,
    seen_clients: HashSet<String>,
    tunnel_type_counts: HashMap<String, Counter>,
    tunnels: HashMap<String, TunnelStats>,
    limit_rejections: HashMap<&'static str, u64>,
    /// Live connections per tunnel (#3, slice 3), keyed by registry id.
    connections: HashMap<String, HashMap<u64, ConnRecord>>,
    next_conn_id: u64,
}

pub struct MemMetrics {
    state: Mutex<State>,
    /// #5: injected clock (wall time in production).
    clock: ClockFn,
}

impl MemMetrics {
    pub fn new() -> Arc<Self> {
        Self::new_with_clock(ClockFn::real())
    }

    /// Test constructor: `clock` is consulted for day/hour rotation
    /// and for tunnel start/close timestamps, so tests can cross a
    /// day boundary and age out closed entries without waiting.
    pub fn new_with_clock(clock: ClockFn) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                total_traffic_in: DateCounter::with_clock(RESERVE_DAYS, clock.clone()),
                total_traffic_out: DateCounter::with_clock(RESERVE_DAYS, clock.clone()),
                total_traffic_in_hourly: HourCounter::with_clock(RESERVE_HOURS, clock.clone()),
                total_traffic_out_hourly: HourCounter::with_clock(RESERVE_HOURS, clock.clone()),
                total_in: Counter::new(),
                total_out: Counter::new(),
                total_connections: Counter::new(),
                active_connections: Counter::new(),
                client_counts: Counter::new(),
                token_conns: HashMap::new(),
                seen_clients: HashSet::new(),
                tunnel_type_counts: HashMap::new(),
                tunnels: HashMap::new(),
                limit_rejections: HashMap::new(),
                connections: HashMap::new(),
                next_conn_id: 1,
            }),
            clock,
        })
    }

    /// #3, slice 3: register one live connection for the dashboard's
    /// connections endpoint. Returns `None` when the per-tunnel cap is
    /// reached — the connection itself is unaffected, it is just not
    /// listed. The id is unique per metrics instance.
    pub fn register_connection(
        &self,
        tunnel: &str,
        remote_addr: std::net::SocketAddr,
    ) -> Option<u64> {
        let mut g = self.state.lock().expect("metrics lock");
        if g.connections.get(tunnel).map(|e| e.len()).unwrap_or(0)
            >= MAX_LIVE_CONNECTIONS_PER_TUNNEL
        {
            return None;
        }
        let id = g.next_conn_id;
        g.next_conn_id = g.next_conn_id.wrapping_add(1).max(1);
        let entries = g.connections.entry(tunnel.to_string()).or_default();
        entries.insert(
            id,
            ConnRecord {
                id,
                remote_addr,
                connected_at_unix: self.clock.now().timestamp(),
            },
        );
        Some(id)
    }

    /// Remove one live connection entry; a no-op when it was never
    /// registered (cap reached) or was already cleared with its tunnel.
    pub fn unregister_connection(&self, tunnel: &str, id: u64) {
        let mut g = self.state.lock().expect("metrics lock");
        if let Some(entries) = g.connections.get_mut(tunnel) {
            entries.remove(&id);
        }
    }

    /// Live connections of one tunnel, oldest first.
    pub fn connections_snapshot(&self, tunnel: &str) -> Vec<ConnRecord> {
        let g = self.state.lock().expect("metrics lock");
        let mut out: Vec<ConnRecord> = g
            .connections
            .get(tunnel)
            .map(|entries| entries.values().cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|c| (c.connected_at_unix, c.id));
        out
    }

    /// Count one rejection by a #13/#14/#15 limit, or one #9 HTTPS
    /// gateway failure. `reason` must be one of the fixed reasons
    /// listed on [`ServerSnapshot::limit_rejections`].
    pub fn inc_limit_reject(&self, reason: &'static str) {
        let mut g = self.state.lock().expect("metrics lock");
        *g.limit_rejections.entry(reason).or_insert(0) += 1;
    }

    /// Snapshot the cumulative counters for persistence (see
    /// `persist`): server totals, per-tunnel totals, limit
    /// rejections. Live/bucketed state is deliberately excluded.
    pub fn export_counters(&self) -> super::persist::PersistedCounters {
        let g = self.state.lock().expect("metrics lock");
        super::persist::PersistedCounters {
            version: 1,
            total_in: g.total_in.count().max(0) as u64,
            total_out: g.total_out.count().max(0) as u64,
            total_connections: g.total_connections.count().max(0) as u64,
            tunnels: g
                .tunnels
                .iter()
                .map(|(name, p)| {
                    (
                        name.clone(),
                        super::persist::PersistedTunnel {
                            tunnel_type: p.tunnel_type.clone(),
                            total_in: p.total_in.count().max(0) as u64,
                            total_out: p.total_out.count().max(0) as u64,
                            total_connections: p.total_connections.count().max(0) as u64,
                        },
                    )
                })
                .collect(),
            limit_rejections: g
                .limit_rejections
                .iter()
                .map(|(k, v)| (k.to_string(), *v))
                .collect(),
        }
    }

    /// Seed cumulative counters from a persisted snapshot at startup.
    /// Restored tunnels start closed (no live connections); a later
    /// re-registration keeps the totals, exactly like an in-process
    /// re-registration. Unknown rejection reasons are dropped so the
    /// fixed reason set stays fixed.
    pub fn import_counters(&self, counters: &super::persist::PersistedCounters) {
        let mut g = self.state.lock().expect("metrics lock");
        g.total_in.inc(counters.total_in as i64);
        g.total_out.inc(counters.total_out as i64);
        g.total_connections.inc(counters.total_connections as i64);
        for (reason, n) in &counters.limit_rejections {
            if let Some(key) = KNOWN_LIMIT_REJECT_REASONS
                .iter()
                .find(|known| **known == reason.as_str())
            {
                *g.limit_rejections.entry(key).or_insert(0) += n;
            }
        }
        let now_unix = self.clock.now().timestamp();
        for (name, saved) in &counters.tunnels {
            if g.tunnels.len() >= MAX_TUNNEL_METRICS {
                break;
            }
            let mut stats = TunnelStats::new(&saved.tunnel_type, "", "", &self.clock);
            stats.total_in.inc(saved.total_in as i64);
            stats.total_out.inc(saved.total_out as i64);
            stats.total_connections.inc(saved.total_connections as i64);
            stats.last_close_unix = Some(now_unix);
            g.tunnels.insert(name.clone(), stats);
        }
    }

    pub fn server_snapshot(&self) -> ServerSnapshot {
        let g = self.state.lock().expect("metrics lock");
        let mut tunnel_type_counts = HashMap::new();
        for (k, v) in &g.tunnel_type_counts {
            let n = v.count().max(0) as usize;
            if n > 0 {
                tunnel_type_counts.insert(k.clone(), n);
            }
        }
        ServerSnapshot {
            total_traffic_in: g.total_in.count().max(0) as u64,
            total_traffic_out: g.total_out.count().max(0) as u64,
            connections_total: g.total_connections.count().max(0) as u64,
            active_connections: g.active_connections.count().max(0) as usize,
            client_counts: g.client_counts.count().max(0) as usize,
            total_client_counts: g.seen_clients.len(),
            tunnel_type_counts,
            limit_rejections: g
                .limit_rejections
                .iter()
                .map(|(k, v)| (k.to_string(), *v))
                .collect(),
        }
    }

    pub fn tunnel_snapshot(&self, name: &str) -> Option<TunnelSnapshot> {
        let g = self.state.lock().expect("metrics lock");
        g.tunnels.get(name).map(|p| to_tunnel_snapshot(name, p))
    }

    /// #4, slice 2: all tracked tunnels, by name — the `/metrics`
    /// scrape uses this instead of the dashboard snapshot, so scrape
    /// cost no longer grows with the offline-client table. Bounded by
    /// `MAX_TUNNEL_METRICS`.
    pub fn tunnel_snapshots(&self) -> Vec<TunnelSnapshot> {
        let g = self.state.lock().expect("metrics lock");
        let mut out: Vec<TunnelSnapshot> = g
            .tunnels
            .iter()
            .map(|(name, p)| to_tunnel_snapshot(name, p))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn tunnel_traffic(
        &self,
        name: &str,
        window: TrafficWindow,
    ) -> Option<TunnelTrafficHistory> {
        let g = self.state.lock().expect("metrics lock");
        let p = g.tunnels.get(name)?;
        Some(match window {
            TrafficWindow::Days7 => {
                let inbound = p.traffic_in.last_days(RESERVE_DAYS);
                let outbound = p.traffic_out.last_days(RESERVE_DAYS);
                build_daily_history(name, &inbound, &outbound)
            }
            TrafficWindow::Hours24 => {
                let inbound = p.traffic_in_hourly.last_hours(RESERVE_HOURS);
                let outbound = p.traffic_out_hourly.last_hours(RESERVE_HOURS);
                build_hourly_history(name, &inbound, &outbound)
            }
        })
    }

    pub fn server_traffic(&self, window: TrafficWindow) -> TunnelTrafficHistory {
        let g = self.state.lock().expect("metrics lock");
        match window {
            TrafficWindow::Days7 => {
                let inbound = g.total_traffic_in.last_days(RESERVE_DAYS);
                let outbound = g.total_traffic_out.last_days(RESERVE_DAYS);
                build_daily_history("server", &inbound, &outbound)
            }
            TrafficWindow::Hours24 => {
                let inbound = g.total_traffic_in_hourly.last_hours(RESERVE_HOURS);
                let outbound = g.total_traffic_out_hourly.last_hours(RESERVE_HOURS);
                build_hourly_history("server", &inbound, &outbound)
            }
        }
    }

    pub fn inc_token_conn(&self, token: &str) {
        let token = token.trim();
        if token.is_empty() {
            return;
        }
        let mut g = self.state.lock().expect("metrics lock");
        // fix: unwrap_or_default replaces or_insert_with(Counter::new)
        g.token_conns.entry(token.to_string()).or_default().inc(1);
    }

    pub fn dec_token_conn(&self, token: &str) {
        let token = token.trim();
        if token.is_empty() {
            return;
        }
        let mut g = self.state.lock().expect("metrics lock");
        if let Some(counter) = g.token_conns.get(token) {
            counter.dec(1);
            if counter.count() <= 0 {
                g.token_conns.remove(token);
            }
        }
    }

    pub fn token_conn_snapshot(&self) -> Vec<TokenConnSnapshot> {
        let g = self.state.lock().expect("metrics lock");
        let mut items: Vec<TokenConnSnapshot> = g
            .token_conns
            .iter()
            .filter_map(|(token, counter)| {
                let n = counter.count().max(0) as usize;
                (n > 0).then(|| TokenConnSnapshot {
                    token: token.clone(),
                    active_conns: n,
                })
            })
            .collect();
        items.sort_by(|a, b| {
            b.active_conns
                .cmp(&a.active_conns)
                .then_with(|| a.token.cmp(&b.token))
        });
        items
    }

    /// Count one live connection against its session token (#5 slice 2).
    /// Returns a guard that decrements the count on drop; an empty
    /// token is ignored (a session with no token has nothing to count
    /// against). The dashboard's `GET /api/v1/system/tokens` reads the
    /// snapshot this feeds. `token` is the token id (SHA-256 hex),
    /// never the raw token.
    pub fn track_token_connection(self: &Arc<Self>, token: &str) -> TokenConnGuard {
        self.inc_token_conn(token);
        TokenConnGuard {
            metrics: Arc::clone(self),
            token: token.trim().to_string(),
        }
    }

    /// Count one connection and, when `remote` is `Some`, list it in the
    /// live-connections registry (#3, slice 3). Pass `None` for
    /// connections with no visitor address (the UDP data-conn loop,
    /// whose visitors are registered separately through the
    /// `UdpForwardHooks`).
    pub fn track_connection(
        self: &Arc<Self>,
        name: impl Into<String>,
        tunnel_type: impl Into<String>,
        remote: Option<std::net::SocketAddr>,
    ) -> ConnGuard {
        let name = name.into();
        let tunnel_type = tunnel_type.into();
        self.open_connection(&name, &tunnel_type);
        let conn_id = remote.and_then(|addr| self.register_connection(&name, addr));
        ConnGuard {
            metrics: Arc::clone(self),
            name,
            tunnel_type,
            conn_id,
        }
    }
}

pub struct ConnGuard {
    metrics: Arc<MemMetrics>,
    name: String,
    tunnel_type: String,
    conn_id: Option<u64>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(id) = self.conn_id {
            self.metrics.unregister_connection(&self.name, id);
        }
        self.metrics.close_connection(&self.name, &self.tunnel_type);
    }
}

/// One live connection counted against its session token (#5 slice 2);
/// dropping it decrements the token's active-connection count, so a
/// connection that ends any way at all — clean close, error, idle
/// timeout — is always uncounted. Modeled on `ConnGuard`.
pub struct TokenConnGuard {
    metrics: Arc<MemMetrics>,
    token: String,
}

impl Drop for TokenConnGuard {
    fn drop(&mut self) {
        self.metrics.dec_token_conn(&self.token);
    }
}

impl ServerMetrics for MemMetrics {
    fn new_client(&self, session_id: &str) {
        let mut g = self.state.lock().expect("metrics lock");
        if !session_id.is_empty() {
            g.seen_clients.insert(session_id.to_string());
            // #4, slice 2: one cap for tracked clients — the same
            // `MAX_TRACKED_CLIENTS` as the offline table and the
            // reconnect history, so the limits stay in step (the old
            // 256 no longer lines up with the offline 1000).
            if g.seen_clients.len() > crate::service::MAX_TRACKED_CLIENTS {
                let overflow = g.seen_clients.len() - crate::service::MAX_TRACKED_CLIENTS;
                let drop_keys: Vec<String> =
                    g.seen_clients.iter().take(overflow).cloned().collect();
                for k in drop_keys {
                    g.seen_clients.remove(&k);
                }
            }
        }
        g.client_counts.inc(1);
    }

    fn close_client(&self) {
        self.state
            .lock()
            .expect("metrics lock")
            .client_counts
            .dec(1);
    }

    fn new_tunnel(&self, name: &str, tunnel_type: &str, user: &str, session_id: &str) {
        let mut g = self.state.lock().expect("metrics lock");
        let now_unix = self.clock.now().timestamp();
        // #5: drop entries of tunnels closed longer than the
        // retention period before inserting (see `prune_closed`).
        prune_closed(&mut g, now_unix);

        // #4, slice 2: cap distinct tracked tunnel names (see
        // `MAX_TUNNEL_METRICS`) before inserting a new one. Evict the
        // oldest closed entry; a live entry has no close time and is
        // only evicted when every entry is live, oldest start first.
        if !g.tunnels.contains_key(name) && g.tunnels.len() >= MAX_TUNNEL_METRICS {
            let victim = g
                .tunnels
                .iter()
                .min_by_key(|(_, p)| {
                    (
                        p.last_close_unix.is_none(),
                        p.last_close_unix.unwrap_or(0),
                        p.last_start_unix.unwrap_or(0),
                    )
                })
                .map(|(k, _)| k.clone());
            if let Some(victim) = victim {
                g.tunnels.remove(&victim);
            }
        }
        // #5: a re-registration keeps the entry — including its
        // cumulative counters. The old code rebuilt the entry when
        // the type changed, which zeroed the counters and broke the
        // monotonicity the `*_total` metrics promise. Only the
        // metadata moves; the type count follows the new type.
        // The old type is read first so the entry borrow below never
        // overlaps the type-count update.
        let old_type = g.tunnels.get(name).map(|e| e.tunnel_type.clone());
        match old_type {
            Some(old) if old != tunnel_type => {
                if let Some(c) = g.tunnel_type_counts.get(&old) {
                    c.dec(1);
                }
                g.tunnel_type_counts
                    .entry(tunnel_type.to_string())
                    .or_default()
                    .inc(1);
                let entry = g.tunnels.get_mut(name).expect("entry checked above");
                entry.tunnel_type = tunnel_type.to_string();
                entry.user = user.to_string();
                entry.session_id = session_id.to_string();
                entry.last_start_unix = Some(now_unix);
            }
            Some(_) => {
                let entry = g.tunnels.get_mut(name).expect("entry checked above");
                entry.user = user.to_string();
                entry.session_id = session_id.to_string();
                entry.last_start_unix = Some(now_unix);
            }
            None => {
                g.tunnel_type_counts
                    .entry(tunnel_type.to_string())
                    .or_default()
                    .inc(1);
                let mut stats = TunnelStats::new(tunnel_type, user, session_id, &self.clock);
                stats.last_start_unix = Some(now_unix);
                g.tunnels.insert(name.to_string(), stats);
            }
        }
    }

    fn close_tunnel(&self, name: &str, tunnel_type: &str) {
        let mut g = self.state.lock().expect("metrics lock");
        if let Some(counter) = g.tunnel_type_counts.get(tunnel_type) {
            counter.dec(1);
        }
        if let Some(entry) = g.tunnels.get_mut(name) {
            entry.last_close_unix = Some(self.clock.now().timestamp());
        }
        // #3, slice 3: a closed tunnel has no live connections; drop any
        // registry entries whose guards never ran (e.g. UDP visitors).
        g.connections.remove(name);
    }

    fn open_connection(&self, name: &str, _tunnel_type: &str) {
        let mut g = self.state.lock().expect("metrics lock");
        g.active_connections.inc(1);
        // #5: every accepted connection bumps the cumulative total;
        // failed accepts never reach `open_connection`, so they are
        // not counted.
        g.total_connections.inc(1);
        if let Some(p) = g.tunnels.get_mut(name) {
            p.active_connections.inc(1);
            p.total_connections.inc(1);
        }
    }

    fn close_connection(&self, name: &str, _tunnel_type: &str) {
        let mut g = self.state.lock().expect("metrics lock");
        g.active_connections.dec(1);
        if let Some(p) = g.tunnels.get_mut(name) {
            p.active_connections.dec(1);
        }
    }

    fn add_traffic_in(&self, name: &str, _tunnel_type: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let delta = bytes as i64;
        let mut g = self.state.lock().expect("metrics lock");
        g.total_traffic_in.inc(delta);
        g.total_traffic_in_hourly.inc(delta);
        // #5: the cumulative counter moves with every add, so the
        // exported `*_bytes_total` never drops at midnight.
        g.total_in.inc(delta);
        if let Some(p) = g.tunnels.get_mut(name) {
            p.traffic_in.inc(delta);
            p.traffic_in_hourly.inc(delta);
            p.total_in.inc(delta);
        }
    }

    fn add_traffic_out(&self, name: &str, _tunnel_type: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let delta = bytes as i64;
        let mut g = self.state.lock().expect("metrics lock");
        g.total_traffic_out.inc(delta);
        g.total_traffic_out_hourly.inc(delta);
        g.total_out.inc(delta);
        if let Some(p) = g.tunnels.get_mut(name) {
            p.traffic_out.inc(delta);
            p.traffic_out_hourly.inc(delta);
            p.total_out.inc(delta);
        }
    }
}

fn to_tunnel_snapshot(name: &str, p: &TunnelStats) -> TunnelSnapshot {
    TunnelSnapshot {
        name: name.to_string(),
        tunnel_type: p.tunnel_type.clone(),
        user: p.user.clone(),
        session_id: p.session_id.clone(),
        today_traffic_in: p.traffic_in.today_count().max(0) as u64,
        today_traffic_out: p.traffic_out.today_count().max(0) as u64,
        total_traffic_in: p.total_in.count().max(0) as u64,
        total_traffic_out: p.total_out.count().max(0) as u64,
        connections_total: p.total_connections.count().max(0) as u64,
        active_connections: p.active_connections.count().max(0) as usize,
        last_start_at: p.last_start_unix,
        last_close_at: p.last_close_unix,
    }
}

/// #5: drop entries of tunnels closed longer than the retention
/// period. Running tunnels (no close time) are never pruned, and
/// the 4096-entry cap in `new_tunnel` is the backstop for entries
/// that never close.
fn prune_closed(g: &mut State, now_unix: i64) {
    let cutoff = now_unix.saturating_sub(CLOSED_TUNNEL_RETENTION_SECS as i64);
    g.tunnels.retain(|_, p| match p.last_close_unix {
        Some(closed_at) => closed_at > cutoff,
        None => true,
    });
}

fn build_daily_history(name: &str, inbound: &[i64], outbound: &[i64]) -> TunnelTrafficHistory {
    let today = Local::now().date_naive();
    let n = RESERVE_DAYS.min(inbound.len()).min(outbound.len());
    let mut history = Vec::with_capacity(n);
    for age in (0..n).rev() {
        let date = today
            .checked_sub_signed(Duration::days(age as i64))
            .unwrap_or(NaiveDate::from_ymd_opt(1970, 1, 1).unwrap());
        history.push(TrafficPoint {
            date: date.format("%Y-%m-%d").to_string(),
            traffic_in: inbound[age].max(0) as u64,
            traffic_out: outbound[age].max(0) as u64,
        });
    }
    TunnelTrafficHistory {
        name: name.to_string(),
        unit: "bytes",
        granularity: "day",
        history,
    }
}

fn build_hourly_history(name: &str, inbound: &[i64], outbound: &[i64]) -> TunnelTrafficHistory {
    let now_hour = Local::now()
        .with_minute(0)
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or_else(Local::now);
    let n = RESERVE_HOURS.min(inbound.len()).min(outbound.len());
    let mut history = Vec::with_capacity(n);
    for age in (0..n).rev() {
        let ts = now_hour - Duration::hours(age as i64);
        history.push(TrafficPoint {
            date: ts.format("%Y-%m-%dT%H:00").to_string(),
            traffic_in: inbound[age].max(0) as u64,
            traffic_out: outbound[age].max(0) as u64,
        });
    }
    TunnelTrafficHistory {
        name: name.to_string(),
        unit: "bytes",
        granularity: "hour",
        history,
    }
}
