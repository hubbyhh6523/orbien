use super::gw::{
    build_domains, expand_locations, normalize_host, route_user_from_headers, HttpGw, HttpRoute,
};
use crate::access::{prepare_ingress, AccessPolicy};
use crate::control::Control;
use crate::metrics::{LiveTraffic, ServerMetrics};
use anyhow::{anyhow, Result};
use httparse::Status;
use orbien_core::limit::{maybe_limit, BandwidthLimiter};
use orbien_core::msg::NewTunnel;
use orbien_core::net::http_forward::{forward_one, validate_single_request, ForwardLimits};
use orbien_core::net::http_head::{rewrite_request_head, Rewrite};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, RwLock};

pub struct HttpTunnel {
    pub name: String,
    pub domains: Vec<String>,
    session_id: String,
    generation: u64,
    gw: Arc<HttpGw>,
    closed: AtomicBool,
}

impl HttpTunnel {
    pub async fn register(
        np: &NewTunnel,
        control: Arc<Control>,
        gw: Arc<HttpGw>,
        sub_domain_host: &str,
        limiter: Option<Arc<BandwidthLimiter>>,
        // #5 slice 2: effective per-route concurrent-connection cap
        // (min of client `maxConnections`, per-token cap, gateway
        // operator cap); 0 = fall back to the gateway default.
        max_connections: usize,
    ) -> Result<Self> {
        let domains = build_domains(&np.domains, sub_domain_host)?;
        let name = np.tunnel_name.clone();
        // #11: enforce the session token's allowed_domains on the final
        // expanded names, before any route is created.
        control
            .access_policy()
            .await
            .authorize_domains(control.token_id(), &domains, sub_domain_host)?;
        let locations = expand_locations(&np.locations);
        let rewrite = np.host_header_rewrite.clone();
        let basic_auth_user = np.basic_auth_user.clone();
        let basic_auth_password = np.basic_auth_password.clone();
        let route_by_http_user = np.route_by_http_user.clone();

        // #11: register all routes atomically; a conflict adds nothing
        // and the previous tunnel of the same name stays in place.
        let session_id = control.session_id.clone();
        let mut routes = Vec::with_capacity(domains.len() * locations.len());
        for domain in &domains {
            for location in &locations {
                routes.push((
                    domain.clone(),
                    HttpRoute {
                        tunnel_name: name.clone(),
                        owner_session_id: session_id.clone(),
                        control: Arc::downgrade(&control),
                        generation: 0,
                        location: location.clone(),
                        host_header_rewrite: rewrite.clone(),
                        basic_auth_user: basic_auth_user.clone(),
                        basic_auth_password: basic_auth_password.clone(),
                        route_by_http_user: route_by_http_user.clone(),
                        limiter: limiter.clone(),
                        max_connections,
                    },
                ));
            }
        }
        let generation = gw.register_all(&session_id, routes).await?;

        tracing::info!(
            tunnel = %name,
            domains = ?domains,
            locations = ?locations,
            route_by_http_user = %route_by_http_user,
            basic_auth = !basic_auth_user.is_empty() || !basic_auth_password.is_empty(),
            "http tunnel registered"
        );

        Ok(Self {
            name,
            domains,
            session_id,
            generation,
            gw,
            closed: AtomicBool::new(false),
        })
    }

    pub async fn close(&self) {
        if self
            .closed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.gw
                .unregister_tunnel(&self.session_id, &self.name, self.generation)
                .await;
        }
    }
}

pub async fn run_http_gw_listener(
    bind_addr: String,
    port: u16,
    gw: Arc<HttpGw>,
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let addr = format!("{bind_addr}:{port}");
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "http gateway listener ready");

    // #13: an accept error backs off and retries; it no longer ends
    // the listener (and, via Service::run, the whole server).
    let mut backoff = crate::accept::AcceptBackoff::new();
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        backoff.reset();
                        orbien_core::net::enable_nodelay(&stream);
                        let gw = Arc::clone(&gw);
                        // Snapshot current policy; hot-reload swaps this on the next connection.
                        let access = Arc::clone(&*access.read().await);
                        tokio::spawn(async move {
                            if let Err(e) = handle_http_ingress(gw, stream, peer, access).await {
                                tracing::debug!(%peer, error = %e, "http ingress ended");
                            }
                        });
                    }
                    Err(e) => {
                        backoff.on_error(&e.into()).await;
                    }
                }
            }
        }
    }
    Ok(())
}

struct ParsedHttpHead {
    raw: Vec<u8>,
    host: String,
    path: String,
    is_proxy_request: bool,
    authorization: Option<String>,
    proxy_authorization: Option<String>,
}

async fn handle_http_ingress(
    gw: Arc<HttpGw>,
    stream: TcpStream,
    peer: std::net::SocketAddr,
    access: Arc<AccessPolicy>,
) -> Result<()> {
    let mut ingress = prepare_ingress(stream, peer, &access).await?;
    // #6: one visitor cannot exhaust the listener. The slot is held
    // for the whole exchange and released when this function returns.
    let Some(_src_slot) = gw.try_acquire_source(ingress.source.ip()) else {
        tracing::debug!(
            peer = %ingress.peer,
            source = %ingress.source,
            "http gateway per-source connection cap reached"
        );
        write_service_unavailable(&mut ingress.stream).await;
        return Ok(());
    };
    let head = match read_http_request_head(&mut ingress.stream, gw.head_timeout()).await {
        Ok(head) => head,
        Err(HeadError::Malformed) => {
            tracing::debug!(peer = %ingress.peer, "http gateway malformed request head");
            write_bad_request(&mut ingress.stream).await;
            return Ok(());
        }
        Err(HeadError::MissingHost) => {
            // #6: a missing Host gets the same fixed 404 as an unknown
            // host, byte for byte — the two are indistinguishable.
            write_not_found(&mut ingress.stream).await;
            return Ok(());
        }
        Err(HeadError::Closed) => return Ok(()),
    };

    let route_user = route_user_from_headers(
        head.is_proxy_request,
        head.authorization.as_deref(),
        head.proxy_authorization.as_deref(),
    );

    let Some(route) = gw.lookup(&head.host, &head.path, &route_user).await else {
        // #6: the Basic user name is not written to logs.
        tracing::debug!(
            peer = %ingress.peer,
            source = %ingress.source,
            host = %head.host,
            path = %head.path,
            "http no route"
        );
        write_not_found(&mut ingress.stream).await;
        return Ok(());
    };

    // #6: constant-time comparison with per-source failure limiting;
    // a locked-out source fails even with correct credentials, and
    // the answer is the same 401 either way. Routes without auth skip
    // the limiter entirely.
    let has_auth = !route.basic_auth_user.is_empty() || !route.basic_auth_password.is_empty();
    if has_auth
        && !gw.check_route_auth(
            &route,
            ingress.source.ip(),
            head.is_proxy_request,
            head.authorization.as_deref(),
            head.proxy_authorization.as_deref(),
        )
    {
        tracing::debug!(
            tunnel = %route.tunnel_name,
            peer = %ingress.peer,
            proxy_mode = head.is_proxy_request,
            "http basic auth failed"
        );
        if head.is_proxy_request {
            write_proxy_unauthorized(&mut ingress.stream).await;
        } else {
            write_unauthorized(&mut ingress.stream).await;
        }
        return Ok(());
    }

    let Some(control) = route.control.upgrade() else {
        write_not_found(&mut ingress.stream).await;
        return Err(anyhow!("http tunnel client gone: {}", route.tunnel_name));
    };

    // #4: an unhealthy backend fails fast with a generic 503 instead
    // of opening a data connection the backend cannot serve. Only a
    // *reported* unhealthy blocks: `unknown` (no probe result yet, or
    // no `healthCheck` configured) passes through unchanged.
    if control
        .health_state(&route.tunnel_name)
        .await
        .is_unhealthy()
    {
        tracing::debug!(
            tunnel = %route.tunnel_name,
            peer = %ingress.peer,
            "http tunnel unhealthy, returning 503"
        );
        write_service_unavailable(&mut ingress.stream).await;
        return Ok(());
    }

    // #6: the per-route slot is taken after the health gate, so an
    // unhealthy tunnel does not consume one.
    let Some(_route_slot) = gw.try_acquire_route(
        &route.owner_session_id,
        &route.tunnel_name,
        route.max_connections,
    ) else {
        tracing::debug!(
            tunnel = %route.tunnel_name,
            peer = %ingress.peer,
            "http gateway per-route connection cap reached"
        );
        write_service_unavailable(&mut ingress.stream).await;
        return Ok(());
    };

    let mut raw = head.raw;
    // #6: a head that fails the strict rewrite/validation here is a
    // 400, not a silent close. (The head was already validated once
    // while reading, so this normally only trips on a bad rewrite
    // configuration.)
    if let Err(e) = rewrite_request_head(
        &mut raw,
        &Rewrite {
            host: if route.host_header_rewrite.is_empty() {
                None
            } else {
                Some(route.host_header_rewrite.as_str())
            },
            ..Default::default()
        },
    ) {
        tracing::debug!(tunnel = %route.tunnel_name, error = %e, "http head rewrite failed");
        write_bad_request(&mut ingress.stream).await;
        return Ok(());
    }

    if let Err(e) = orbien_core::net::apply_x_forwarded_for(
        &mut raw,
        &ingress.source.ip().to_string(),
        "http",
    ) {
        tracing::debug!(tunnel = %route.tunnel_name, error = %e, "http X-Forwarded-For failed");
        write_bad_request(&mut ingress.stream).await;
        return Ok(());
    }
    if let Err(e) = validate_single_request(&raw) {
        tracing::debug!(tunnel = %route.tunnel_name, error = %e, "http request validation failed");
        write_bad_request(&mut ingress.stream).await;
        return Ok(());
    }

    let data = match control.get_data_conn(&route.tunnel_name).await {
        Ok(w) => w,
        Err(e) => {
            write_bad_gateway(&mut ingress.stream).await;
            return Err(e);
        }
    };

    let data = control
        .start_data_conn(
            data,
            &route.tunnel_name,
            ingress.source.ip().to_string(),
            ingress.source.port(),
            ingress
                .local
                .map(|a| a.ip().to_string())
                .unwrap_or_default(),
            ingress.local.map(|a| a.port()).unwrap_or(0),
            false,
        )
        .await?;

    let data = maybe_limit(data, route.limiter.clone());
    let _guard = control.metrics.track_connection(&route.tunnel_name, "http", Some(ingress.source));
    // #5 slice 2: count this connection against the session token;
    // the guard decrements when the exchange ends.
    let _token_guard = control.metrics.track_token_connection(control.token_id());

    // #5: live traffic accounting — the visitor and data streams are
    // wrapped in counting streams and the deltas flushed once a
    // second (see `LiveTraffic`), so bytes of a still-open exchange
    // are visible while it runs. The request head was already read
    // before this point, so its bytes are added explicitly below.
    let live = LiveTraffic::new(&control.metrics, &route.tunnel_name, "http");
    let data = live.wrap_egress(data);
    let head_len = raw.len() as u64;

    if let Err(e) = forward_one(
        live.wrap_ingress(ingress.stream),
        data,
        raw,
        ForwardLimits {
            idle_timeout: control.idle_timeout(),
            ..ForwardLimits::default()
        },
    )
    .await
    {
        if e.to_string().contains("idle timeout") {
            control.metrics.inc_limit_reject("idle_timeout");
        }
        return Err(e);
    }

    // The head bytes were read before the counting wrap; the body
    // bytes were already flushed by `live` (including on drop, so an
    // exchange that ends with an error still counts what it moved).
    control
        .metrics
        .add_traffic_in(&route.tunnel_name, "http", head_len);
    Ok(())
}

/// What went wrong while reading the request head (#6). The mapping
/// to a response is deliberate: a malformed head gets a 400, a
/// missing Host gets the same fixed 404 as an unknown host, and a
/// client that went away — or was cut off by the head timeout — gets
/// nothing, because there is nobody left to answer.
enum HeadError {
    Malformed,
    MissingHost,
    Closed,
}

async fn read_http_request_head<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Option<Duration>,
) -> Result<ParsedHttpHead, HeadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    // #6: one total deadline from the first read, not a per-read
    // timeout — a peer dripping one byte at a time must not hold the
    // connection open indefinitely (same shape as the #15 PROXY
    // protocol header deadline).
    let deadline = timeout.map(|t| Instant::now() + t);

    loop {
        let n = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, stream.read(&mut tmp)).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(HeadError::Closed),
                    Err(_) => return Err(HeadError::Closed),
                }
            }
            None => stream.read(&mut tmp).await.map_err(|_| HeadError::Closed)?,
        };
        if n == 0 {
            return Err(HeadError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            return Err(HeadError::Malformed);
        }

        // The parse block borrows `buf` through `req`; it ends here,
        // so the strict rewrite below can mutate the buffer.
        let parsed = {
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut headers);
            match req.parse(&buf) {
                Err(_) => return Err(HeadError::Malformed),
                Ok(Status::Complete(_)) => {
                    let method = req.method.unwrap_or("").to_string();
                    let target = req.path.unwrap_or("/").to_string();
                    let authorization = header_value(&req, "authorization");
                    let proxy_authorization = header_value(&req, "proxy-authorization");
                    let host_header = header_value(&req, "host");
                    (method, target, authorization, proxy_authorization, host_header)
                }
                Ok(Status::Partial) => continue,
            }
        };
        let (method, target, authorization, proxy_authorization, host_header) = parsed;
        // #6: strict validation — duplicate Host, conflicting
        // Content-Length / Transfer-Encoding, too many
        // headers, invalid values — is a 400, not a silent
        // close. The strict parser rebuilds the head
        // byte-for-byte when it is valid.
        rewrite_request_head(&mut buf, &Rewrite::default())
            .map_err(|_| HeadError::Malformed)?;
        let (is_proxy_request, path) = classify_request_target(&method, &target);
        // #6: for an absolute-form target the target authority
        // is the routing host (proxy semantics); the Host
        // header is only a fallback. CONNECT keeps its current
        // behavior (Host header only: an authority target has
        // no scheme for `host_from_absolute_target` to find).
        let host = host_from_absolute_target(&target)
            .or(host_header)
            .ok_or(HeadError::MissingHost)?;

        return Ok(ParsedHttpHead {
            raw: buf,
            host: normalize_host(&host),
            path,
            is_proxy_request,
            authorization,
            proxy_authorization,
        });
    }
}

fn header_value(req: &httparse::Request<'_, '_>, name: &str) -> Option<String> {
    req.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| String::from_utf8_lossy(h.value).into_owned())
}

fn classify_request_target(method: &str, target: &str) -> (bool, String) {
    if method.eq_ignore_ascii_case("CONNECT") {
        return (true, "/".into());
    }
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .or_else(|| target.strip_prefix("HTTP://"))
        .or_else(|| target.strip_prefix("HTTPS://"))
    {
        let path = match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/".into(),
        };
        return (true, path);
    }
    (false, target.to_string())
}

fn host_from_absolute_target(target: &str) -> Option<String> {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .or_else(|| target.strip_prefix("HTTP://"))
        .or_else(|| target.strip_prefix("HTTPS://"))?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    if hostport.is_empty() {
        None
    } else {
        Some(hostport.to_string())
    }
}

pub async fn write_not_found<W: AsyncRead + AsyncWrite + Unpin>(stream: &mut W) {
    let body = "Not Found\n";
    let resp = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    close_after_error_response(stream).await;
}

/// #6: a malformed request head is answered, not silently dropped.
async fn write_bad_request<W: AsyncRead + AsyncWrite + Unpin>(stream: &mut W) {
    let body = "Bad Request\n";
    let resp = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    close_after_error_response(stream).await;
}

async fn write_unauthorized<W: AsyncRead + AsyncWrite + Unpin>(stream: &mut W) {
    let body = "Unauthorized\n";
    let resp = format!(
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Restricted\"\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    close_after_error_response(stream).await;
}

async fn write_proxy_unauthorized<W: AsyncRead + AsyncWrite + Unpin>(stream: &mut W) {
    let body = "Proxy Authentication Required\n";
    let resp = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Restricted\"\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    close_after_error_response(stream).await;
}

async fn write_bad_gateway<W: AsyncRead + AsyncWrite + Unpin>(stream: &mut W) {
    let body = "Bad Gateway\n";
    let resp = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    close_after_error_response(stream).await;
}

/// #4: generic 503 for an unhealthy backend. The body carries no
/// detail — the reason is server-side only.
async fn write_service_unavailable<W: AsyncRead + AsyncWrite + Unpin>(stream: &mut W) {
    let body = "Service Unavailable\n";
    let resp = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    close_after_error_response(stream).await;
}

/// #6: graceful close after an error response.
///
/// The visitor may still have request bytes in flight: the head was
/// rejected before it was fully read (oversize head), or the
/// connection was capped before any read (per-source cap). Dropping
/// the socket with unread received data makes the kernel send RST,
/// which on Windows discards the error response already sitting in
/// the peer's receive buffer — the peer then sees a bare reset
/// instead of the 400/503. So: FIN the write half, then drain what
/// is left until the peer closes or a short deadline passes, and
/// only then let the socket drop.
/// ponytail: the drain is bounded (500 ms total); a peer that
/// trickles bytes forever is still cut off at the deadline and may
/// see a RST instead of the response.
async fn close_after_error_response<W: AsyncRead + AsyncWrite + Unpin>(stream: &mut W) {
    let _ = stream.shutdown().await;
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::sleep(Duration::from_millis(500));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            r = stream.read(&mut buf) => match r {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            },
        }
    }
}
