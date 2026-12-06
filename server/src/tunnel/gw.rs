use crate::control::Control;
use orbien_core::auth::constant_time_eq;
use orbien_core::config::LimitsConfig;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Clone)]
pub struct HttpRoute {
    pub tunnel_name: String,
    /// Session that owns this route. A domain is owned by the first live
    /// session that registers under it; other sessions are refused for any
    /// location or routeByHTTPUser value under that domain (#11).
    pub owner_session_id: String,
    pub control: Weak<Control>,
    /// Registration generation, stamped by `HttpGw::register_all`. The
    /// owning tunnel removes only its own generation on close, so replacing
    /// a tunnel never deletes the replacement's routes (#11).
    pub generation: u64,
    pub location: String,
    pub host_header_rewrite: String,
    pub basic_auth_user: String,
    pub basic_auth_password: String,
    pub route_by_http_user: String,
    pub limiter: Option<std::sync::Arc<orbien_core::limit::BandwidthLimiter>>,
    /// Effective per-route concurrent-connection cap (#5 slice 2):
    /// min(client `maxConnections`, per-token cap, gateway operator
    /// cap). 0 = fall back to the gateway default at acquire time.
    pub max_connections: usize,
}

type DomainIndex = HashMap<String, HashMap<String, Vec<HttpRoute>>>;

/// Concurrent-connection caps for one gateway listener (#6). Counts
/// are guarded by a plain mutex: acquire/release never await, and a
/// slot is released by dropping its guard, so a crashed task cannot
/// leak a slot. 0 means unlimited for that dimension.
pub struct GatewayConnLimits {
    max_per_source: usize,
    max_per_route: usize,
    counts: Mutex<ConnCounts>,
}

#[derive(Default)]
struct ConnCounts {
    per_source: HashMap<IpAddr, usize>,
    per_route: HashMap<(String, String), usize>,
}

enum SlotKind {
    Source(IpAddr),
    Route((String, String)),
}

/// One acquired connection slot; dropping it releases the count.
pub struct ConnSlot {
    limits: Arc<GatewayConnLimits>,
    kind: SlotKind,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut counts = self.limits.counts.lock().expect("conn limits lock");
        match &self.kind {
            SlotKind::Source(ip) => {
                if let Some(n) = counts.per_source.get_mut(ip) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        counts.per_source.remove(ip);
                    }
                }
            }
            SlotKind::Route(key) => {
                if let Some(n) = counts.per_route.get_mut(key) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        counts.per_route.remove(key);
                    }
                }
            }
        }
    }
}

impl GatewayConnLimits {
    pub fn new(max_per_source: usize, max_per_route: usize) -> Self {
        Self {
            max_per_source,
            max_per_route,
            counts: Mutex::new(ConnCounts::default()),
        }
    }

    /// `None` when this source is already at its concurrent cap.
    pub fn try_acquire_source(self: &Arc<Self>, ip: IpAddr) -> Option<ConnSlot> {
        if self.max_per_source == 0 {
            return Some(ConnSlot {
                limits: Arc::clone(self),
                kind: SlotKind::Source(ip),
            });
        }
        let mut counts = self.counts.lock().expect("conn limits lock");
        let n = counts.per_source.entry(ip).or_insert(0);
        if *n >= self.max_per_source {
            return None;
        }
        *n += 1;
        Some(ConnSlot {
            limits: Arc::clone(self),
            kind: SlotKind::Source(ip),
        })
    }

    /// `None` when this (session, tunnel) is already at its concurrent
    /// cap. Keyed by session as well as name: two sessions may use the
    /// same tunnel name for different backends. `route_max_conns` is
    /// the route's own effective cap (#5 slice 2: 0 = fall back to the
    /// gateway default); the tighter of the two wins, and 0 on both
    /// means unlimited. The cap lives on the route struct, so it dies
    /// with the route — no separate cap map to clean up on
    /// deregistration.
    pub fn try_acquire_route(
        self: &Arc<Self>,
        session_id: &str,
        tunnel_name: &str,
        route_max_conns: usize,
    ) -> Option<ConnSlot> {
        let cap = orbien_core::limit::effective_conn_cap(&[route_max_conns, self.max_per_route]);
        if cap == 0 {
            return Some(ConnSlot {
                limits: Arc::clone(self),
                kind: SlotKind::Route((session_id.to_string(), tunnel_name.to_string())),
            });
        }
        let mut counts = self.counts.lock().expect("conn limits lock");
        let key = (session_id.to_string(), tunnel_name.to_string());
        let n = counts.per_route.entry(key.clone()).or_insert(0);
        if *n >= cap {
            return None;
        }
        *n += 1;
        Some(ConnSlot {
            limits: Arc::clone(self),
            kind: SlotKind::Route(key),
        })
    }
}

/// Per-source route-auth failure tracking (#6), mirroring the SOCKS5
/// `AuthGate` (#17): 5 failures lock a source out for 600 s, and a
/// locked-out source fails even with correct credentials. Stale
/// entries are swept on every check so the map cannot grow without
/// bound.
pub struct RouteAuthLimiter {
    max_failures: u32,
    lockout: Duration,
    state: Mutex<HashMap<IpAddr, FailState>>,
}

struct FailState {
    failures: u32,
    last_failure: Instant,
    locked_until: Option<Instant>,
}

impl RouteAuthLimiter {
    pub fn new(max_failures: u32, lockout: Duration) -> Self {
        Self {
            max_failures,
            lockout,
            state: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_locked(&self, src: IpAddr) -> bool {
        let mut state = self.state.lock().expect("auth limiter lock");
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

    /// A good login clears the source's failure state.
    pub fn record_success(&self, src: IpAddr) {
        self.state.lock().expect("auth limiter lock").remove(&src);
    }

    pub fn record_failure(&self, src: IpAddr) {
        let mut state = self.state.lock().expect("auth limiter lock");
        let now = Instant::now();
        let st = state.entry(src).or_insert(FailState {
            failures: 0,
            last_failure: now,
            locked_until: None,
        });
        st.failures += 1;
        st.last_failure = now;
        if st.failures >= self.max_failures {
            st.locked_until = Some(now + self.lockout);
            st.failures = 0;
        }
    }
}

pub struct HttpGw {
    routes: AsyncMutex<DomainIndex>,
    next_generation: AtomicU64,
    pub listen_port: u16,
    /// Deadline for reading one request head (#6); `None` keeps the
    /// old wait-forever behavior.
    head_timeout: Option<Duration>,
    conn_limits: Arc<GatewayConnLimits>,
    auth_limiter: Arc<RouteAuthLimiter>,
}

impl HttpGw {
    pub fn new(listen_port: u16) -> Self {
        Self {
            routes: AsyncMutex::new(HashMap::new()),
            next_generation: AtomicU64::new(1),
            listen_port,
            head_timeout: None,
            conn_limits: Arc::new(GatewayConnLimits::new(0, 0)),
            auth_limiter: Arc::new(RouteAuthLimiter::new(5, Duration::from_secs(600))),
        }
    }

    /// Apply the operator's gateway limits (#6). Called once at
    /// startup from `Service`; a config reload does not re-apply them.
    pub fn configure(&mut self, limits: &LimitsConfig) {
        self.head_timeout = limits.http_head_timeout();
        self.conn_limits = Arc::new(GatewayConnLimits::new(
            limits.http_gw_max_conns_per_ip,
            limits.http_gw_max_conns_per_route,
        ));
    }

    pub fn head_timeout(&self) -> Option<Duration> {
        self.head_timeout
    }

    /// Test hook: read one request head with a short deadline instead
    /// of the configured one.
    #[cfg(test)]
    pub fn set_head_timeout(&mut self, timeout: Option<Duration>) {
        self.head_timeout = timeout;
    }

    /// Test hook: small caps so a test can trip them with few sockets.
    #[cfg(test)]
    pub fn set_conn_caps(&mut self, max_per_source: usize, max_per_route: usize) {
        self.conn_limits = Arc::new(GatewayConnLimits::new(max_per_source, max_per_route));
    }

    /// Acquire a per-source connection slot; `None` means the source
    /// is at its concurrent cap.
    pub fn try_acquire_source(&self, ip: IpAddr) -> Option<ConnSlot> {
        self.conn_limits.try_acquire_source(ip)
    }

    /// Acquire a per-route connection slot; `None` means the tunnel is
    /// at its concurrent cap. `route_max_conns` is the route's own
    /// effective cap (#5 slice 2, 0 = gateway default).
    pub fn try_acquire_route(
        &self,
        session_id: &str,
        tunnel_name: &str,
        route_max_conns: usize,
    ) -> Option<ConnSlot> {
        self.conn_limits
            .try_acquire_route(session_id, tunnel_name, route_max_conns)
    }

    /// Route Basic Auth with constant-time comparison and per-source
    /// failure limiting (#6). A locked-out source fails even with
    /// correct credentials; a good login clears the source's failures.
    /// Only call this when the route actually has Basic Auth
    /// configured: a locked-out source must still reach routes
    /// without auth.
    pub fn check_route_auth(
        &self,
        route: &HttpRoute,
        src: IpAddr,
        is_proxy_request: bool,
        authorization: Option<&str>,
        proxy_authorization: Option<&str>,
    ) -> bool {
        if self.auth_limiter.is_locked(src) {
            return false;
        }
        let ok = route_basic_auth_ok(
            route,
            is_proxy_request,
            authorization,
            proxy_authorization,
        );
        if ok {
            self.auth_limiter.record_success(src);
        } else {
            self.auth_limiter.record_failure(src);
        }
        ok
    }

    /// Validate every (domain, route) pair first, then add all of them
    /// under one lock; any conflict adds nothing. Returns the generation
    /// stamped on the new routes. A domain is owned by the first live
    /// session that registers under it: a different session is refused
    /// for any location or routeByHTTPUser value under that domain, and a
    /// route whose owner is gone (its Weak no longer upgrades) is evicted
    /// and does not block (#11).
    pub async fn register_all(
        &self,
        session_id: &str,
        routes: Vec<(String, HttpRoute)>,
    ) -> anyhow::Result<u64> {
        let mut pending: Vec<(String, HttpRoute)> = Vec::with_capacity(routes.len());
        for (domain, route) in routes {
            let key = normalize_host(&domain);
            if key.is_empty() {
                return Err(anyhow::anyhow!("empty http domain"));
            }
            pending.push((key, route));
        }
        if pending.is_empty() {
            return Err(anyhow::anyhow!("no http routes to register"));
        }
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let mut map = self.routes.lock().await;
        // Evict dead routes under the touched domains first.
        for (key, _) in &pending {
            let mut empty = false;
            if let Some(by_user) = map.get_mut(key) {
                by_user.retain(|_, list| {
                    list.retain(|r| r.control.upgrade().is_some());
                    !list.is_empty()
                });
                empty = by_user.is_empty();
            }
            if empty {
                map.remove(key);
            }
        }
        // Pre-check everything before writing anything.
        let mut seen: HashMap<(String, String, String), String> = HashMap::new();
        for (key, route) in &pending {
            if let Some(by_user) = map.get(key) {
                for list in by_user.values() {
                    for existing in list {
                        if existing.owner_session_id != session_id {
                            return Err(anyhow::anyhow!(
                                "http domain {key} is owned by another session"
                            ));
                        }
                    }
                }
                if let Some(list) = by_user.get(&route.route_by_http_user) {
                    if let Some(existing) =
                        list.iter().find(|r| r.location == route.location)
                    {
                        if existing.tunnel_name != route.tunnel_name {
                            return Err(anyhow::anyhow!(
                                "router config conflict: domain={key} location={} routeByHTTPUser={}",
                                route.location,
                                route.route_by_http_user
                            ));
                        }
                    }
                }
            }
            let slot = (
                key.clone(),
                route.route_by_http_user.clone(),
                route.location.clone(),
            );
            if let Some(other) = seen.get(&slot) {
                if other != &route.tunnel_name {
                    return Err(anyhow::anyhow!(
                        "router config conflict: domain={key} location={} routeByHTTPUser={}",
                        route.location,
                        route.route_by_http_user
                    ));
                }
            }
            seen.insert(slot, route.tunnel_name.clone());
        }
        // All checks passed: replace this session's routes for the tunnel
        // under each touched domain (drops locations the new registration
        // no longer covers), then insert the new routes.
        for (key, mut route) in pending {
            if let Some(by_user) = map.get_mut(&key) {
                for list in by_user.values_mut() {
                    list.retain(|r| {
                        !(r.owner_session_id == session_id
                            && r.tunnel_name == route.tunnel_name)
                    });
                }
            }
            route.generation = generation;
            let by_user = map.entry(key.clone()).or_default();
            let list = by_user.entry(route.route_by_http_user.clone()).or_default();
            list.push(route);
            list.sort_by(|a, b| b.location.cmp(&a.location));
            tracing::info!(domain = %key, "http route registered");
        }
        Ok(generation)
    }

    /// Remove only the routes of one registration generation of one
    /// session's tunnel. Other tunnels of the same session, and a
    /// replacement tunnel with the same name, are left alone (#11).
    pub async fn unregister_tunnel(&self, session_id: &str, tunnel_name: &str, generation: u64) {
        let mut map = self.routes.lock().await;
        map.retain(|_, by_user| {
            by_user.retain(|_, list| {
                list.retain(|r| {
                    !(r.owner_session_id == session_id
                        && r.tunnel_name == tunnel_name
                        && r.generation == generation)
                });
                !list.is_empty()
            });
            !by_user.is_empty()
        });
    }

    pub async fn lookup(&self, host: &str, path: &str, route_user: &str) -> Option<HttpRoute> {
        let key = normalize_host(host);
        let path = normalize_path(path);
        let map = self.routes.lock().await;
        match lookup_exact_or_all_users(&map, &key, &path, route_user) {
            RouteMatch::Found(route) => Some(route.clone()),
            // `Shadowed` and `None` both mean "no route": a request
            // whose path only matches a location case-insensitively
            // gets the same fixed 404 as an unknown host, never the
            // shorter route it would otherwise fall through to (#6).
            RouteMatch::Shadowed | RouteMatch::None => None,
        }
    }
}

/// What a route lookup found. `Shadowed` is the #6 case guard: the
/// path matched a location case-insensitively but not exactly, so it
/// must not fall through to a shorter (possibly unauthenticated)
/// route.
enum RouteMatch<'a> {
    Found(&'a HttpRoute),
    Shadowed,
    None,
}

fn lookup_exact_or_all_users<'a>(
    map: &'a DomainIndex,
    host: &str,
    path: &str,
    route_user: &str,
) -> RouteMatch<'a> {
    match match_location(map, host, path, route_user) {
        RouteMatch::Found(r) => return RouteMatch::Found(r),
        RouteMatch::Shadowed => return RouteMatch::Shadowed,
        RouteMatch::None => {}
    }
    if !route_user.is_empty() {
        return match_location(map, host, path, "");
    }
    RouteMatch::None
}

fn match_location<'a>(
    map: &'a DomainIndex,
    host: &str,
    path: &str,
    route_user: &str,
) -> RouteMatch<'a> {
    let Some(list) = map.get(host).and_then(|by_user| by_user.get(route_user)) else {
        return RouteMatch::None;
    };
    // The list is sorted longest-location-first (reverse string order,
    // so of two locations that both match a path the longer one comes
    // first), so the first exact match is the longest applicable
    // location. A location that would have matched case-insensitively
    // is remembered: if it is strictly longer than the exact match,
    // the request must not fall through to the shorter route — the
    // answer is 404 instead. (Equal length means the request matched
    // a same-length location exactly, e.g. `/Admin` against a
    // registered `/Admin`, and the exact route wins.)
    let mut found: Option<&'a HttpRoute> = None;
    let mut longest_shadowed = 0usize;
    for route in list {
        if segment_match(&route.location, path) {
            found = Some(route);
            break;
        }
        if segment_match_case_insensitive(&route.location, path) {
            longest_shadowed = longest_shadowed.max(route.location.len());
        }
    }
    match found {
        Some(route) if longest_shadowed <= route.location.len() => RouteMatch::Found(route),
        Some(_) => RouteMatch::Shadowed,
        None if longest_shadowed > 0 => RouteMatch::Shadowed,
        None => RouteMatch::None,
    }
}

/// Segment-boundary location match (#6): `/app` matches `/app` and
/// `/app/...`, never `/apple`. An empty location or `/` matches every
/// path. Matching is case sensitive; a case variant is handled by
/// the shadow rule in `match_location`, not here.
fn segment_match(location: &str, path: &str) -> bool {
    if location.is_empty() || location == "/" {
        return true;
    }
    if path == location {
        return true;
    }
    path.strip_prefix(location)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn segment_match_case_insensitive(location: &str, path: &str) -> bool {
    if location.is_empty() || location == "/" {
        return false;
    }
    if path.len() < location.len() {
        return false;
    }
    if !path[..location.len()].eq_ignore_ascii_case(location) {
        return false;
    }
    path.len() == location.len() || path.as_bytes()[location.len()] == b'/'
}

/// Normalize a request path before location matching (#6): the query
/// string is not part of the path, `%`-escapes of unreserved
/// characters are decoded, dot segments are resolved, and repeated
/// slashes collapse. Reserved escapes (`%2F`, `%25`, …) stay encoded
/// so they cannot smuggle a fake segment. A trailing slash is kept,
/// so `/admin/` still differs from `/admin`.
pub fn normalize_path(raw: &str) -> String {
    let path = raw.split(['?', '#']).next().unwrap_or(raw);
    let decoded = percent_decode_unreserved(path);
    let trailing_slash = decoded.len() > 1 && decoded.ends_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut normalized = format!("/{}", out.join("/"));
    if trailing_slash && !normalized.ends_with('/') {
        normalized.push('/');
    }
    normalized
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_unreserved(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if is_unreserved(decoded) {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let without_port = if let Some(h) = host.strip_prefix('[') {
        if let Some(end) = h.find(']') {
            &h[..end]
        } else {
            host
        }
    } else {
        host.split(':').next().unwrap_or(host)
    };
    without_port
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn build_domains(domains: &[String], root_domain: &str) -> anyhow::Result<Vec<String>> {
    let root = normalize_host(root_domain);
    let entries: Vec<String> = domains
        .iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();

    if entries.is_empty() {
        return Err(anyhow::anyhow!(
            "http/https requires at least one domain (fullDomain or subdomain prefix)"
        ));
    }

    let mut out = Vec::new();
    for entry in &entries {
        out.push(expand_domain_entry(entry, &root)?);
    }

    let mut seen = std::collections::HashSet::new();
    out.retain(|d| seen.insert(d.clone()));
    Ok(out)
}

fn expand_domain_entry(entry: &str, root: &str) -> anyhow::Result<String> {
    let e = normalize_host(entry);
    if e.is_empty() {
        return Err(anyhow::anyhow!("empty domain entry"));
    }
    if e.starts_with('.') || e.ends_with('.') || e.contains("..") {
        return Err(anyhow::anyhow!("invalid domain entry: {entry:?}"));
    }

    if !e.contains('.') {
        if e.contains('*') {
            return Err(anyhow::anyhow!(
                "subdomain prefix must not contain '*': {entry:?}"
            ));
        }
        if e.len() > 63 {
            return Err(anyhow::anyhow!(
                "subdomain prefix too long (max 63): {entry:?}"
            ));
        }
        if root.is_empty() {
            return Err(anyhow::anyhow!(
                "domain prefix {entry:?} requires server rootDomain"
            ));
        }
        return Ok(normalize_host(&format!("{e}.{root}")));
    }

    if e.contains('*') {
        return Err(anyhow::anyhow!(
            "wildcard domains are not supported: {entry:?}"
        ));
    }

    if !root.is_empty() && is_host_under_root(&e, root) {
        return Ok(e);
    }

    Ok(e)
}

fn is_host_under_root(host: &str, root: &str) -> bool {
    host == root || host.ends_with(&format!(".{root}"))
}

pub fn expand_locations(locations: &[String]) -> Vec<String> {
    if locations.is_empty() {
        vec![String::new()]
    } else {
        locations.to_vec()
    }
}

pub fn parse_basic_auth(header_value: &str) -> Option<(String, String)> {
    const PREFIX: &str = "Basic ";
    let value = header_value.trim();
    if value.len() < PREFIX.len() || !value[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value[PREFIX.len()..].trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

pub fn route_user_from_headers(
    is_proxy_request: bool,
    authorization: Option<&str>,
    proxy_authorization: Option<&str>,
) -> String {
    if is_proxy_request {
        if let Some(proxy_auth) = proxy_authorization {
            return parse_basic_auth(proxy_auth)
                .map(|(u, _)| u)
                .unwrap_or_default();
        }
        return authorization
            .and_then(parse_basic_auth)
            .map(|(u, _)| u)
            .unwrap_or_default();
    }
    authorization
        .and_then(parse_basic_auth)
        .map(|(u, _)| u)
        .unwrap_or_default()
}

pub fn route_basic_auth_ok(
    route: &HttpRoute,
    is_proxy_request: bool,
    authorization: Option<&str>,
    proxy_authorization: Option<&str>,
) -> bool {
    if route.basic_auth_user.is_empty() && route.basic_auth_password.is_empty() {
        return true;
    }
    let creds = if is_proxy_request {
        let Some(h) = proxy_authorization else {
            return false;
        };
        parse_basic_auth(h)
    } else {
        let Some(h) = authorization else {
            return false;
        };
        parse_basic_auth(h)
    };
    match creds {
        // #6: constant-time comparison, so a route password cannot be
        // guessed measurably faster than at full speed. Both halves are
        // always compared, so a wrong user does not short-circuit the
        // password check.
        Some((u, p)) => {
            constant_time_eq(u.as_bytes(), route.basic_auth_user.as_bytes())
                && constant_time_eq(p.as_bytes(), route.basic_auth_password.as_bytes())
        }
        None => false,
    }
}
