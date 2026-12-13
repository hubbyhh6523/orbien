//! #15 integration tests: deny/PROXY handling at the live listeners.
//!
//! The TCP tunnel tests distinguish "closed before `get_data_conn`" from
//! "waiting for a data conn": a denied visitor is closed immediately, an
//! allowed one stays open (the control's data pool is empty, so the
//! server waits up to 10s for the client to open a data conn).

use super::gw::HttpGw;
use super::http::{run_http_gw_listener, HttpTunnel};
use super::https::{run_https_gw_listener, HttpsGw};
use super::tcp::TcpTunnel;
use crate::access::{AccessPolicy, Cidr};
use crate::control::Control;
use orbien_core::msg::NewTunnel;
use orbien_core::transport::boxed_stream;
use orbien_core::udp::{forward_user_conn, UdpDropReason, UdpForwardHooks, UdpForwardLimits};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(windows)]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify, RwLock};

/// A Control far enough to run a tunnel: built by hand instead of
/// through register_control, which needs a live login. Returns the duplex
/// peer too: dropping it breaks the control's writer, so the caller must
/// hold it for the whole test.
fn make_control(session_id: &str) -> (Arc<Control>, DuplexStream) {
    let (peer, stream) = tokio::io::duplex(64 * 1024);
    let cfg = orbien_core::config::ServerConfig::default();
    let access = Arc::new(RwLock::new(Arc::new(
        crate::access::AccessPolicy::from_server_config(&cfg)
            .expect("default config builds an access policy"),
    )));
    let tcp_mux = Arc::new(crate::tunnel::TcpMux::new(
        "127.0.0.1".to_string(),
        Arc::clone(&access),
        &cfg.limits,
    ));
    let control = Arc::new(Control::new(
        session_id.into(),
        boxed_stream(stream),
        cfg,
        1,
        None,
        None,
        tcp_mux,
        access,
        "user".into(),
        "host".into(),
        "linux".into(),
        "x86_64".into(),
        "0.2.0".into(),
        "127.0.0.1:1".into(),
        crate::metrics::MemMetrics::new(),
        format!("token-id-{session_id}"),
        "00".repeat(32),
    ));
    (control, peer)
}

/// Drain the control-stream peer so `ReqDataConn` writes never block.
fn drain_peer(mut peer: DuplexStream) {
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            match peer.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
}

fn access_policy(deny: &[&str]) -> AccessPolicy {
    AccessPolicy {
        login_policy_tokens: Vec::new(),
        restrict_to_token_policies: false,
        proxy_protocol: false,
        trusted_proxy_cidrs: vec![],
        deny_src_cidrs: deny.iter().map(|s| Cidr::parse(s).unwrap()).collect(),
        pp_header_timeout: Duration::from_secs(5),
        token_policies: HashMap::new(),
    }
}

fn policy_lock(deny: &[&str]) -> Arc<RwLock<Arc<AccessPolicy>>> {
    Arc::new(RwLock::new(Arc::new(access_policy(deny))))
}

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The server must close the connection (EOF) within 2s.
async fn read_closed_soon(mut stream: TcpStream) {
    let mut buf = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
    match r {
        Ok(Ok(0)) => {}
        Ok(Ok(_)) => panic!("expected EOF, got data"),
        Ok(Err(e)) => panic!("expected EOF, got error: {e}"),
        Err(_) => panic!("connection was not closed within 2s"),
    }
}

/// The server must keep the connection open for at least 300ms.
async fn read_stays_open(mut stream: TcpStream) {
    let mut buf = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
    assert!(r.is_err(), "connection closed unexpectedly: {r:?}");
}

/// Connect with retries: the gateway listener binds inside its spawned
/// task, so the first attempt can race the bind.
async fn connect_with_retry(port: u16) -> TcpStream {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match TcpStream::connect(("127.0.0.1", port)).await {
            Ok(s) => return s,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("could not connect to gateway on {port}: {e}"),
        }
    }
}

async fn start_tcp_tunnel(
    port: u16,
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    session_id: &str,
) -> (TcpTunnel, Arc<Control>) {
    let (control, peer) = make_control(session_id);
    drain_peer(peer);
    let tunnel = TcpTunnel::start(
        "web".into(),
        "127.0.0.1".into(),
        port,
        Arc::clone(&control),
        None,
        access,
        0,
        None,
    )
    .await
    .expect("tcp tunnel binds");
    // The tunnel keeps only a Weak<Control>, so the caller must hold the
    // Arc for the whole test or the control is dropped and every visitor
    // is closed at accept.
    (tunnel, control)
}

#[tokio::test]
async fn tcp_tunnel_denied_visitor_closed_without_data_conn() {
    let port = free_port().await;
    let access = policy_lock(&["127.0.0.1/32"]);
    let (tunnel, _control) =
        start_tcp_tunnel(port, Arc::clone(&access), "sess-tcp-deny").await;
    let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // Before #15 this waited up to 10s for a data conn; now the deny
    // check closes it before `get_data_conn` is ever called.
    read_closed_soon(client).await;
    tunnel.close().await;
}

#[tokio::test]
async fn tcp_tunnel_allowed_visitor_waits_for_data_conn() {
    let port = free_port().await;
    let access = policy_lock(&[]);
    let (tunnel, _control) =
        start_tcp_tunnel(port, Arc::clone(&access), "sess-tcp-allow").await;
    let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    read_stays_open(client).await;
    tunnel.close().await;
}

#[tokio::test]
async fn tcp_tunnel_live_policy_swap_applies_to_new_connections() {
    let port = free_port().await;
    let access = policy_lock(&[]);
    let (tunnel, _control) =
        start_tcp_tunnel(port, Arc::clone(&access), "sess-tcp-swap").await;
    // Allowed while the policy is empty.
    let first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    read_stays_open(first).await;
    // Swap in a deny rule; the next connection must be refused. A
    // registration-time snapshot would keep allowing it.
    {
        let mut guard = access.write().await;
        *guard = Arc::new(access_policy(&["127.0.0.1/32"]));
    }
    let second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    read_closed_soon(second).await;
    tunnel.close().await;
}

#[tokio::test]
async fn http_gateway_denied_visitor_closed() {
    let port = free_port().await;
    let access = policy_lock(&["127.0.0.1/32"]);
    let shutdown = Arc::new(Notify::new());
    let task = tokio::spawn(run_http_gw_listener(
        "127.0.0.1".to_string(),
        port,
        Arc::new(HttpGw::new(port)),
        access,
        Arc::clone(&shutdown),
    ));
    let client = connect_with_retry(port).await;
    read_closed_soon(client).await;
    shutdown.notify_waiters();
    let _ = task.await;
}

#[tokio::test]
async fn http_gateway_allowed_visitor_waits_for_head() {
    let port = free_port().await;
    let access = policy_lock(&[]);
    let shutdown = Arc::new(Notify::new());
    let task = tokio::spawn(run_http_gw_listener(
        "127.0.0.1".to_string(),
        port,
        Arc::new(HttpGw::new(port)),
        access,
        Arc::clone(&shutdown),
    ));
    let client = connect_with_retry(port).await;
    read_stays_open(client).await;
    shutdown.notify_waiters();
    let _ = task.await;
}

#[tokio::test]
async fn https_gateway_denied_visitor_closed() {
    let port = free_port().await;
    let access = policy_lock(&["127.0.0.1/32"]);
    let shutdown = Arc::new(Notify::new());
    let task = tokio::spawn(run_https_gw_listener(
        "127.0.0.1".to_string(),
        port,
        Arc::new(HttpsGw::new(port)),
        access,
        Arc::clone(&shutdown),
        crate::metrics::MemMetrics::new(),
    ));
    let client = connect_with_retry(port).await;
    read_closed_soon(client).await;
    shutdown.notify_waiters();
    let _ = task.await;
}

#[tokio::test]
async fn https_gateway_allowed_visitor_waits_for_client_hello() {
    let port = free_port().await;
    let access = policy_lock(&[]);
    let shutdown = Arc::new(Notify::new());
    let task = tokio::spawn(run_https_gw_listener(
        "127.0.0.1".to_string(),
        port,
        Arc::new(HttpsGw::new(port)),
        access,
        Arc::clone(&shutdown),
        crate::metrics::MemMetrics::new(),
    ));
    let client = connect_with_retry(port).await;
    read_stays_open(client).await;
    shutdown.notify_waiters();
    let _ = task.await;
}

/// Minimal ClientHello record for tests; `None` builds a hello with
/// no SNI extension.
fn client_hello_record(sni: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(0); // session id length
    body.extend_from_slice(&4u16.to_be_bytes()); // cipher suites length
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    body.push(1); // compression methods length
    body.push(0); // null compression
    let mut exts = Vec::new();
    if let Some(name) = sni {
        let mut list = Vec::new();
        list.push(0u8);
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name.as_bytes());
        let mut sni_body = Vec::new();
        sni_body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        sni_body.extend_from_slice(&list);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_body);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut msg = Vec::new();
    msg.push(0x01); // ClientHello
    let len = body.len() as u32;
    msg.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    msg.extend_from_slice(&body);
    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    record.extend_from_slice(&msg);
    record
}

/// Connect, send `bytes`, and return everything the server sends back
/// before closing (must be empty: the gateway never answers).
async fn connect_send_and_read(port: u16, bytes: &[u8]) -> Vec<u8> {
    let mut stream = connect_with_retry(port).await;
    stream.write_all(bytes).await.unwrap();
    read_all_with_timeout(&mut stream, Duration::from_secs(2)).await
}

// ── #9: HTTPS SNI gateway hardening, live listener ─────────────────────

#[tokio::test]
async fn https_gateway_slow_client_cut_off_by_hello_timeout() {
    let port = free_port().await;
    let access = policy_lock(&[]);
    let shutdown = Arc::new(Notify::new());
    let mut gw = HttpsGw::new(port);
    gw.set_hello_timeout(Some(Duration::from_millis(100)));
    let task = tokio::spawn(run_https_gw_listener(
        "127.0.0.1".to_string(),
        port,
        Arc::new(gw),
        access,
        Arc::clone(&shutdown),
        crate::metrics::MemMetrics::new(),
    ));
    // Sends nothing: cut off at the deadline.
    let client = connect_with_retry(port).await;
    read_closed_soon(client).await;
    // Sends a partial hello, then stalls: same deadline, not per read.
    let mut partial = connect_with_retry(port).await;
    let hello = client_hello_record(Some("example.com"));
    partial.write_all(&hello[..10]).await.unwrap();
    read_closed_soon(partial).await;
    shutdown.notify_waiters();
    let _ = task.await;
}

#[tokio::test]
async fn https_gateway_uniform_failures_close_silently() {
    let port = free_port().await;
    let access = policy_lock(&[]);
    let shutdown = Arc::new(Notify::new());
    let metrics = crate::metrics::MemMetrics::new();
    let task = tokio::spawn(run_https_gw_listener(
        "127.0.0.1".to_string(),
        port,
        Arc::new(HttpsGw::new(port)),
        access,
        Arc::clone(&shutdown),
        Arc::clone(&metrics),
    ));
    // Unknown name, missing SNI, and a malformed hello all end the
    // same way: the connection closes and nothing is sent.
    assert!(
        connect_send_and_read(port, &client_hello_record(Some("unknown.example.com")))
            .await
            .is_empty()
    );
    assert!(connect_send_and_read(port, &client_hello_record(None))
        .await
        .is_empty());
    assert!(
        connect_send_and_read(port, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .is_empty()
    );
    // Each case is counted under its fixed reason; no host name is a label.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let rejections = metrics.server_snapshot().limit_rejections;
        if rejections.get("https_no_match").copied().unwrap_or(0) == 1
            && rejections.get("https_no_sni").copied().unwrap_or(0) == 1
            && rejections.get("https_invalid_hello").copied().unwrap_or(0) == 1
        {
            break;
        }
        if std::time::Instant::now() > deadline {
            panic!("https failure counters did not reach 1 each: {rejections:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    shutdown.notify_waiters();
    let _ = task.await;
}

#[tokio::test]
async fn https_gateway_per_source_cap() {
    let port = free_port().await;
    let access = policy_lock(&[]);
    let shutdown = Arc::new(Notify::new());
    let mut gw = HttpsGw::new(port);
    gw.set_conn_limits(1, 256);
    let task = tokio::spawn(run_https_gw_listener(
        "127.0.0.1".to_string(),
        port,
        Arc::new(gw),
        access,
        Arc::clone(&shutdown),
        crate::metrics::MemMetrics::new(),
    ));
    // First connection holds the single per-source slot; it sends
    // nothing, and this gateway has no hello timeout configured.
    let first = connect_with_retry(port).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Second connection from the same source is closed at once.
    let second = connect_with_retry(port).await;
    read_closed_soon(second).await;
    // Releasing the first connection frees the slot again.
    drop(first);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let third = connect_with_retry(port).await;
    read_stays_open(third).await;
    shutdown.notify_waiters();
    let _ = task.await;
}

// ── #6: HTTP gateway hardening, live listener ───────────────────────────

/// Read until EOF or the deadline; the gateway closes the connection
/// after every 400/404/503 answer, so EOF ends the read.
async fn read_all_with_timeout(stream: &mut TcpStream, dur: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(dur, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

async fn send_request(port: u16, req: &[u8]) -> Vec<u8> {
    let mut client = connect_with_retry(port).await;
    client.write_all(req).await.unwrap();
    read_all_with_timeout(&mut client, Duration::from_secs(2)).await
}

async fn start_http_listener(gw: Arc<HttpGw>) -> (u16, Arc<Notify>, tokio::task::JoinHandle<anyhow::Result<()>>) {
    let port = free_port().await;
    let shutdown = Arc::new(Notify::new());
    let task = tokio::spawn(run_http_gw_listener(
        "127.0.0.1".to_string(),
        port,
        gw,
        policy_lock(&[]),
        Arc::clone(&shutdown),
    ));
    (port, shutdown, task)
}

async fn register_http_route(
    gw: &Arc<HttpGw>,
    control: &Arc<Control>,
    name: &str,
    domains: &[&str],
    user: &str,
    pass: &str,
) {
    let np = NewTunnel {
        tunnel_name: name.into(),
        protocol: "http".into(),
        domains: domains.iter().map(|d| d.to_string()).collect(),
        basic_auth_user: user.into(),
        basic_auth_password: pass.into(),
        ..Default::default()
    };
    HttpTunnel::register(&np, Arc::clone(control), Arc::clone(gw), "example.com", None, 0)
        .await
        .expect("register http route");
}

/// A client that sends a partial head and then stalls is cut off at
/// the head timeout, and the listener keeps serving other connections.
#[tokio::test]
async fn http_gateway_slow_head_cut_off_at_timeout() {
    let mut gw = HttpGw::new(0);
    gw.set_head_timeout(Some(Duration::from_millis(300)));
    let gw = Arc::new(gw);
    let (port, shutdown, task) = start_http_listener(Arc::clone(&gw)).await;
    let mut slow = connect_with_retry(port).await;
    slow.write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\n")
        .await
        .unwrap();
    read_closed_soon(slow).await;
    // The listener is still alive: an unknown host gets its 404.
    let resp = send_request(
        port,
        b"GET / HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with(b"HTTP/1.1 404"),
        "listener must still serve: {}",
        String::from_utf8_lossy(&resp)
    );
    shutdown.notify_waiters();
    let _ = task.await;
}

/// Duplicate Host headers get a 400 and never reach a backend.
#[tokio::test]
async fn http_gateway_duplicate_host_gets_400() {
    let (port, shutdown, task) = start_http_listener(Arc::new(HttpGw::new(0))).await;
    let resp = send_request(
        port,
        b"GET / HTTP/1.1\r\nHost: a.example.com\r\nHost: b.example.com\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with(b"HTTP/1.1 400"),
        "duplicate Host must be a 400: {}",
        String::from_utf8_lossy(&resp)
    );
    shutdown.notify_waiters();
    let _ = task.await;
}

/// Conflicting Content-Length / Transfer-Encoding gets a 400.
#[tokio::test]
async fn http_gateway_conflicting_framing_gets_400() {
    let (port, shutdown, task) = start_http_listener(Arc::new(HttpGw::new(0))).await;
    let resp = send_request(
        port,
        b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with(b"HTTP/1.1 400"),
        "CL+TE conflict must be a 400: {}",
        String::from_utf8_lossy(&resp)
    );
    shutdown.notify_waiters();
    let _ = task.await;
}

/// A missing Host and an unknown host get the same fixed 404, byte
/// for byte — the two are indistinguishable.
#[tokio::test]
async fn http_gateway_missing_host_same_404_as_unknown_host() {
    let (port, shutdown, task) = start_http_listener(Arc::new(HttpGw::new(0))).await;
    let no_host = send_request(port, b"GET / HTTP/1.1\r\n\r\n").await;
    let unknown = send_request(
        port,
        b"GET / HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n",
    )
    .await;
    assert!(
        no_host.starts_with(b"HTTP/1.1 404"),
        "missing Host must be a 404: {}",
        String::from_utf8_lossy(&no_host)
    );
    assert_eq!(
        no_host, unknown,
        "missing-Host and unknown-host 404s must be byte-identical"
    );
    shutdown.notify_waiters();
    let _ = task.await;
}

/// More headers than the parser allows gets a 400, not a silent close.
#[tokio::test]
async fn http_gateway_too_many_headers_gets_400() {
    let (port, shutdown, task) = start_http_listener(Arc::new(HttpGw::new(0))).await;
    let mut req = b"GET / HTTP/1.1\r\nHost: a.example.com\r\n".to_vec();
    for i in 0..70 {
        req.extend_from_slice(format!("X-Pad-{i}: v\r\n").as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    let resp = send_request(port, &req).await;
    assert!(
        resp.starts_with(b"HTTP/1.1 400"),
        "too many headers must be a 400: {}",
        String::from_utf8_lossy(&resp)
    );
    shutdown.notify_waiters();
    let _ = task.await;
}

/// A head larger than 64 KiB gets a 400.
#[tokio::test]
async fn http_gateway_oversize_head_gets_400() {
    let (port, shutdown, task) = start_http_listener(Arc::new(HttpGw::new(0))).await;
    let mut req = b"GET / HTTP/1.1\r\nHost: a.example.com\r\nX-Pad: ".to_vec();
    req.extend(std::iter::repeat_n(b'A', 70_000));
    req.extend_from_slice(b"\r\n\r\n");
    let resp = send_request(port, &req).await;
    assert!(
        resp.starts_with(b"HTTP/1.1 400"),
        "oversize head must be a 400: {}",
        String::from_utf8_lossy(&resp)
    );
    shutdown.notify_waiters();
    let _ = task.await;
}

/// Route auth: five wrong passwords lock the source out, and the
/// right password still fails while locked.
#[tokio::test]
async fn http_gateway_route_auth_lockout() {
    let gw = Arc::new(HttpGw::new(0));
    let (control, peer) = make_control("sess-auth");
    drain_peer(peer);
    register_http_route(
        &gw,
        &control,
        "web",
        &["app.example.com"],
        "alice",
        "secret",
    )
    .await;
    let (port, shutdown, task) = start_http_listener(Arc::clone(&gw)).await;
    // "alice:wrong" and "alice:secret" in Basic form.
    let wrong = b"GET / HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Basic YWxpY2U6d3Jvbmc=\r\n\r\n";
    let right = b"GET / HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n";
    for _ in 0..5 {
        let resp = send_request(port, wrong).await;
        assert!(
            resp.starts_with(b"HTTP/1.1 401"),
            "wrong password must be a 401: {}",
            String::from_utf8_lossy(&resp)
        );
    }
    let resp = send_request(port, right).await;
    assert!(
        resp.starts_with(b"HTTP/1.1 401"),
        "locked-out source fails even with correct credentials: {}",
        String::from_utf8_lossy(&resp)
    );
    shutdown.notify_waiters();
    let _ = task.await;
}

/// Per-source cap: with a cap of 1, a second connection from the
/// same source gets a 503 while the first is still mid-head.
#[tokio::test]
async fn http_gateway_per_source_cap() {
    let mut gw = HttpGw::new(0);
    gw.set_conn_caps(1, 0);
    let gw = Arc::new(gw);
    let (port, shutdown, task) = start_http_listener(Arc::clone(&gw)).await;
    let first = connect_with_retry(port).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resp = send_request(port, b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n").await;
    assert!(
        resp.starts_with(b"HTTP/1.1 503"),
        "second connection over the per-source cap must be a 503: {}",
        String::from_utf8_lossy(&resp)
    );
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let third = connect_with_retry(port).await;
    read_stays_open(third).await;
    shutdown.notify_waiters();
    let _ = task.await;
}

/// Per-route cap: with a cap of 1, a second connection to the same
/// tunnel gets a 503 while the first waits for a data connection.
#[tokio::test]
async fn http_gateway_per_route_cap() {
    let mut gw = HttpGw::new(0);
    gw.set_conn_caps(0, 1);
    let gw = Arc::new(gw);
    let (control, peer) = make_control("sess-cap");
    drain_peer(peer);
    register_http_route(&gw, &control, "web", &["app.example.com"], "", "").await;
    let (port, shutdown, task) = start_http_listener(Arc::clone(&gw)).await;
    let mut first = connect_with_retry(port).await;
    first
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n")
        .await
        .unwrap();
    // Let the first connection reach the data-conn wait (holding the
    // route slot) before the second one arrives.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let resp = send_request(
        port,
        b"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with(b"HTTP/1.1 503"),
        "second connection over the per-route cap must be a 503: {}",
        String::from_utf8_lossy(&resp)
    );
    drop(first);
    shutdown.notify_waiters();
    let _ = task.await;
}

#[tokio::test]
async fn udp_forward_denied_datagram_dropped() {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(
        Arc::new(|ip| ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
        Arc::clone(&counters),
    );
    let (_read_tx, mut send_rx, task) =
        start_forward(Arc::clone(&sock), UdpForwardLimits::default(), hooks).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"hello", addr).await.unwrap();
    let got = tokio::time::timeout(Duration::from_millis(300), send_rx.recv()).await;
    assert!(got.is_err(), "denied datagram must not be forwarded");
    assert_eq!(counters.drops(UdpDropReason::Denied), 1);
    task.abort();
}

#[tokio::test]
async fn udp_forward_allowed_datagram_reaches_send_tx() {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (_read_tx, mut send_rx, task) =
        start_forward(Arc::clone(&sock), UdpForwardLimits::default(), hooks).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"hello", addr).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), send_rx.recv()).await;
    let pkt = got
        .expect("allowed datagram must be forwarded")
        .expect("channel open");
    assert_eq!(pkt.content.as_slice(), b"hello");
    task.abort();
}

/// Counters behind the `UdpForwardHooks` of the #14 tests. The drop
/// counts are meaningful even where this VM blocks UDP sendto (the
/// hooks fire before any send), while the socket-level assertions
/// need CI.
#[derive(Default)]
struct HookCounters {
    drops: Mutex<HashMap<UdpDropReason, u64>>,
    delivered_packets: AtomicU64,
}

impl HookCounters {
    fn drops(&self, reason: UdpDropReason) -> u64 {
        *self.drops.lock().unwrap().get(&reason).unwrap_or(&0)
    }
}

fn test_hooks(
    is_denied: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    counters: Arc<HookCounters>,
) -> Arc<UdpForwardHooks> {
    let c1 = Arc::clone(&counters);
    let c2 = Arc::clone(&counters);
    Arc::new(UdpForwardHooks {
        is_denied,
        on_drop: Arc::new(move |reason| {
            *c1.drops.lock().unwrap().entry(reason).or_insert(0) += 1;
        }),
        on_delivered: Arc::new(move |_| {
            c2.delivered_packets.fetch_add(1, Ordering::SeqCst);
        }),
        // #3, slice 3: no registry in these tests.
        on_visitor_seen: Arc::new(|_| {}),
        on_visitor_gone: Arc::new(|_| {}),
    })
}

async fn start_forward(
    sock: Arc<UdpSocket>,
    limits: UdpForwardLimits,
    hooks: Arc<UdpForwardHooks>,
) -> (
    mpsc::Sender<orbien_core::msg::UdpPacket>,
    mpsc::Receiver<orbien_core::msg::UdpPacket>,
    tokio::task::JoinHandle<()>,
) {
    let (read_tx, read_rx) = mpsc::channel(16);
    let (send_tx, send_rx) = mpsc::channel(16);
    let task = tokio::spawn(forward_user_conn(
        sock, read_rx, send_tx, 1500, limits, hooks, "test",
    ));
    (read_tx, send_rx, task)
}

#[tokio::test]
async fn udp_forward_reply_to_unknown_visitor_dropped() {
    // #14: a client must not make the server send to an address that
    // never sent a datagram to the tunnel.
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (read_tx, _send_rx, task) =
        start_forward(Arc::clone(&sock), UdpForwardLimits::default(), hooks).await;
    let victim = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let victim_addr = victim.local_addr().unwrap();
    let pkt = orbien_core::msg::UdpPacket::new(b"spoofed".to_vec(), Some(victim_addr));
    read_tx.send(pkt).await.unwrap();
    // The victim must receive nothing (and the drop is counted even
    // where the VM blocks UDP sendto).
    let got =
        tokio::time::timeout(Duration::from_millis(300), victim.recv_from(&mut [0u8; 64])).await;
    assert!(got.is_err(), "reply to an unknown visitor must be dropped");
    assert_eq!(counters.drops(UdpDropReason::NoVisitor), 1);
    task.abort();
}

#[tokio::test]
async fn udp_forward_known_visitor_reply_delivered() {
    // #14: the normal path — a visitor's datagram goes to the client,
    // and the client's reply comes back to that visitor.
    // CI-only: this VM blocks UDP sendto, so the reply never lands.
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (read_tx, mut send_rx, task) =
        start_forward(Arc::clone(&sock), UdpForwardLimits::default(), hooks).await;
    let visitor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    visitor.send_to(b"hello", addr).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), send_rx.recv()).await;
    let pkt = got
        .expect("visitor datagram must be forwarded")
        .expect("channel open");
    assert_eq!(pkt.content.as_slice(), b"hello");
    let reply = orbien_core::msg::UdpPacket::new(
        b"world".to_vec(),
        pkt.remote_addr.as_ref().and_then(|a| a.to_std()),
    );
    read_tx.send(reply).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), visitor.recv_from(&mut buf))
        .await
        .expect("reply must arrive")
        .unwrap();
    assert_eq!(&buf[..n], b"world");
    assert_eq!(counters.delivered_packets.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn udp_forward_session_cap_enforced() {
    // #14: with the default cap the visitor beyond the cap is dropped
    // and counted. CI-only: the VM blocks UDP sendto.
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (_read_tx, mut send_rx, task) = start_forward(
        Arc::clone(&sock),
        UdpForwardLimits {
            max_sessions: 2,
            per_source_pps: 0,
            per_tunnel_pps: 0,
        },
        hooks,
    )
    .await;
    let mut visitors = Vec::new();
    for _ in 0..3 {
        let v = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        v.send_to(b"hi", addr).await.unwrap();
        visitors.push(v);
    }
    let mut forwarded = 0;
    for _ in 0..3 {
        match tokio::time::timeout(Duration::from_millis(300), send_rx.recv()).await {
            Ok(Some(_)) => forwarded += 1,
            _ => break,
        }
    }
    assert_eq!(forwarded, 2, "only the first two visitors fit the cap");
    assert_eq!(counters.drops(UdpDropReason::SessionCap), 1);
    task.abort();
}

#[tokio::test]
async fn udp_forward_send_error_does_not_kill_writer() {
    // #14: a failed `send_to` drops that datagram only; later replies
    // of other visitors are still delivered. The failure is triggered
    // with a reply larger than the max UDP payload (EMSGSIZE) to a
    // visitor the table knows: a reply to an unknown address would be
    // dropped as NoVisitor before any send is attempted, and a port-0
    // address can never be a tracked visitor. CI-only: the VM blocks
    // UDP sendto.
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (read_tx, mut send_rx, task) =
        start_forward(Arc::clone(&sock), UdpForwardLimits::default(), hooks).await;
    let visitor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let visitor_addr = visitor.local_addr().unwrap();
    visitor.send_to(b"hello", addr).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), send_rx.recv()).await;
    got.expect("visitor datagram must be forwarded")
        .expect("channel open");
    // Reply 1: 70000 bytes exceeds the max UDP payload, so `send_to`
    // fails.
    read_tx
        .send(orbien_core::msg::UdpPacket::new(
            vec![0u8; 70_000],
            Some(visitor_addr),
        ))
        .await
        .unwrap();
    // Reply 2: the real visitor must still get its reply.
    read_tx
        .send(orbien_core::msg::UdpPacket::new(
            b"good".to_vec(),
            Some(visitor_addr),
        ))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), visitor.recv_from(&mut buf))
        .await
        .expect("second reply must arrive after a failed send")
        .unwrap();
    assert_eq!(&buf[..n], b"good");
    assert_eq!(counters.drops(UdpDropReason::SendError), 1);
    task.abort();
}

#[tokio::test]
async fn udp_forward_truncated_datagram_dropped_and_counted() {
    // #14: a datagram larger than the receive buffer is dropped and
    // counted, not forwarded truncated. CI-only: the VM blocks UDP.
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (_read_tx, mut send_rx, task) =
        start_forward(Arc::clone(&sock), UdpForwardLimits::default(), hooks).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&vec![0u8; 2000], addr).await.unwrap();
    let got = tokio::time::timeout(Duration::from_millis(300), send_rx.recv()).await;
    assert!(got.is_err(), "oversized datagram must not be forwarded");
    assert_eq!(counters.drops(UdpDropReason::Truncated), 1);
    task.abort();
}

#[tokio::test]
async fn udp_forward_rate_limited() {
    // #14: per-source packet rate limits drop excess packets and count
    // them. CI-only: the VM blocks UDP sendto.
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (_read_tx, mut send_rx, task) = start_forward(
        Arc::clone(&sock),
        UdpForwardLimits {
            max_sessions: 10,
            per_source_pps: 2,
            per_tunnel_pps: 0,
        },
        hooks,
    )
    .await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..3 {
        client.send_to(b"hi", addr).await.unwrap();
    }
    let mut forwarded = 0;
    for _ in 0..3 {
        match tokio::time::timeout(Duration::from_millis(300), send_rx.recv()).await {
            Ok(Some(_)) => forwarded += 1,
            _ => break,
        }
    }
    assert_eq!(forwarded, 2, "third packet exceeds the 2 pps limit");
    assert_eq!(counters.drops(UdpDropReason::RateLimited), 1);
    task.abort();
}

#[tokio::test]
#[cfg(windows)]
async fn udp_forward_recv_reset_continues() {
    // #14: on Windows a UDP socket reports connection-reset on receive
    // after a send to an unreachable port; the receive loop must keep
    // serving visitors afterwards.
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let counters = Arc::new(HookCounters::default());
    let hooks = test_hooks(Arc::new(|_| false), Arc::clone(&counters));
    let (_read_tx, mut send_rx, task) = start_forward(
        Arc::clone(&sock),
        UdpForwardLimits {
            max_sessions: 10,
            per_source_pps: 0,
            per_tunnel_pps: 0,
        },
        hooks,
    )
    .await;
    // Trigger ICMP port-unreachable from the tunnel socket.
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let _ = sock.send_to(b"x", closed).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut ok = false;
    for _ in 0..20 {
        client.send_to(b"hello", addr).await.unwrap();
        if tokio::time::timeout(Duration::from_millis(100), send_rx.recv())
            .await
            .is_ok()
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "receive loop must survive a connection-reset error");
    task.abort();
}
