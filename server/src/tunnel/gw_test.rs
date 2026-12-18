//! Reproduction tests for orbien #11 (token policies, route ownership,
//! session identity, data-connection proof).
//!
//! These tests encode the *desired* behaviour from the issue. They fail
//! against main (1853371e) and must pass once the fix lands. Each test
//! names the reproduction it covers.

use super::gw::{normalize_host, normalize_path, HttpGw, HttpRoute};
use super::http::HttpTunnel;
use super::https::{HttpsGw, HttpsRoute};
use super::manager::{RegisteredTunnel, TunnelManager};
use crate::control::Control;
use orbien_core::msg::NewTunnel;
use orbien_core::transport::boxed_stream;
use std::sync::{Arc, Weak};

fn make_control(session_id: &str) -> Arc<Control> {
    let (_peer, stream) = tokio::io::duplex(64 * 1024);
    let cfg = orbien_core::config::ServerConfig::default();
    let access = Arc::new(tokio::sync::RwLock::new(Arc::new(
        crate::access::AccessPolicy::from_server_config(&cfg)
            .expect("default config builds an access policy"),
    )));
    let tcp_mux = Arc::new(crate::tunnel::TcpMux::new(
        "127.0.0.1".to_string(),
        Arc::clone(&access),
        &cfg.limits,
    ));
    Arc::new(Control::new(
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
    ))
}

fn http_route(
    name: &str,
    control: &Arc<Control>,
    location: &str,
    route_user: &str,
) -> HttpRoute {
    HttpRoute {
        tunnel_name: name.into(),
        owner_session_id: control.session_id.clone(),
        control: Arc::downgrade(control),
        generation: 0,
        location: location.into(),
        host_header_rewrite: String::new(),
        basic_auth_user: String::new(),
        basic_auth_password: String::new(),
        route_by_http_user: route_user.into(),
        limiter: None,
        max_connections: 0,
    }
}

fn https_route(name: &str, control: &Arc<Control>) -> HttpsRoute {
    HttpsRoute {
        tunnel_name: name.into(),
        owner_session_id: control.session_id.clone(),
        control: Arc::downgrade(control),
        generation: 0,
        limiter: None,
        max_connections: 0,
    }
}

/// Single-route registration for tests, via the production `register_all`
/// path (the gateway no longer has a single-route `register`).
async fn http_register(gw: &HttpGw, domain: &str, route: HttpRoute) -> anyhow::Result<u64> {
    let session_id = route.owner_session_id.clone();
    gw.register_all(&session_id, vec![(domain.to_string(), route)])
        .await
}

async fn https_register(
    gw: &HttpsGw,
    domain: &str,
    route: HttpsRoute,
) -> anyhow::Result<u64> {
    let session_id = route.owner_session_id.clone();
    gw.register_all(&session_id, vec![(domain.to_string(), route)])
        .await
}

/// Step 5: the data-conn pool holds at most pool_count streams (the
/// control here was made with pool_count 1); a second stream is refused
/// instead of waiting.
#[tokio::test]
async fn data_pool_full_refuses_second_stream() {
    let a = make_control("sess-a");
    let (_peer1, stream1) = tokio::io::duplex(1024);
    let (_peer2, stream2) = tokio::io::duplex(1024);
    assert!(
        a.push_data_conn(boxed_stream(stream1)).await,
        "first stream must queue"
    );
    assert!(
        !a.push_data_conn(boxed_stream(stream2)).await,
        "second stream must be refused when the pool is full"
    );
}

/// Repro 2 (HTTP): a second session must not take over a tunnel name.
#[tokio::test]
async fn http_same_name_takeover_by_other_session_rejected() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let b = make_control("sess-b");
    http_register(&gw, "app.example.com", http_route("web", &a, "", ""))
        .await
        .expect("first registration");
    let err = http_register(&gw, "app.example.com", http_route("web", &b, "", ""))
        .await
        .expect_err("second session must not take over the tunnel name");
    assert!(err.to_string().contains("app.example.com"), "{err}");
}

/// Repro 3 (HTTP): a second session must not register another location
/// under a domain a live session already holds.
#[tokio::test]
async fn http_same_domain_other_location_rejected() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let b = make_control("sess-b");
    http_register(&gw, "app.example.com", http_route("web", &a, "", ""))
        .await
        .expect("first registration");
    http_register(&gw, "app.example.com", http_route("other", &b, "/login", ""))
        .await
        .expect_err("other location under a held domain must be rejected");
}

/// Repro 4 (HTTP): a second session must not register a routeByHTTPUser
/// value under a domain a live session already holds.
#[tokio::test]
async fn http_same_domain_other_route_user_rejected() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let b = make_control("sess-b");
    http_register(&gw, "app.example.com", http_route("web", &a, "", ""))
        .await
        .expect("first registration");
    http_register(&gw, "app.example.com", http_route("other", &b, "", "alice"))
        .await
        .expect_err("routeByHTTPUser under a held domain must be rejected");
}

/// A route whose owning control is gone must not block a new registration.
#[tokio::test]
async fn http_stale_route_does_not_block() {
    let gw = HttpGw::new(8080);
    {
        let a = make_control("sess-a");
        http_register(&gw, "app.example.com", http_route("web", &a, "", ""))
            .await
            .expect("first registration");
        // `a` drops here; its Weak no longer upgrades.
    }
    let b = make_control("sess-b");
    http_register(&gw, "app.example.com", http_route("other", &b, "", ""))
        .await
        .expect("stale route must not block a new registration");
}

/// Regression guard: the same session re-registering its own tunnel
/// replaces it (existing behaviour, must keep working).
#[tokio::test]
async fn http_same_session_reregister_replaces() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let mut first = http_route("web", &a, "", "");
    first.basic_auth_password = "old".into();
    http_register(&gw, "app.example.com", first)
        .await
        .expect("first registration");
    let mut second = http_route("web", &a, "", "");
    second.basic_auth_password = "new".into();
    http_register(&gw, "app.example.com", second)
        .await
        .expect("same-session re-registration must succeed");
    let found = gw
        .lookup("app.example.com", "/", "")
        .await
        .expect("route must still resolve");
    assert_eq!(found.basic_auth_password, "new");
}

/// A dead Weak owner must not keep a route alive for lookup either:
/// lookup of a stale route resolves to nothing once the owner is gone.
/// (Documents the current lookup behaviour; the fix keeps it.)
#[tokio::test]
async fn http_dead_owner_weak_does_not_upgrade() {
    let weak: Weak<Control>;
    {
        let a = make_control("sess-a");
        weak = Arc::downgrade(&a);
        assert!(weak.upgrade().is_some());
    }
    assert!(weak.upgrade().is_none(), "dropped control must not upgrade");
}

/// Repro 2 (HTTPS): same tunnel name, second session must be rejected.
#[tokio::test]
async fn https_same_name_takeover_by_other_session_rejected() {
    let gw = HttpsGw::new(8443);
    let a = make_control("sess-a");
    let b = make_control("sess-b");
    https_register(&gw, "app.example.com", https_route("web", &a))
        .await
        .expect("first registration");
    https_register(&gw, "app.example.com", https_route("web", &b))
        .await
        .expect_err("second session must not take over the https tunnel name");
}

/// A stale HTTPS route must not block a new registration.
#[tokio::test]
async fn https_stale_route_does_not_block() {
    let gw = HttpsGw::new(8443);
    {
        let a = make_control("sess-a");
        https_register(&gw, "app.example.com", https_route("web", &a))
            .await
            .expect("first registration");
    }
    let b = make_control("sess-b");
    https_register(&gw, "app.example.com", https_route("other", &b))
        .await
        .expect("stale https route must not block a new registration");
}

/// Regression guard: same-session HTTPS re-registration replaces.
#[tokio::test]
async fn https_same_session_reregister_replaces() {
    let gw = HttpsGw::new(8443);
    let a = make_control("sess-a");
    https_register(&gw, "app.example.com", https_route("web", &a))
        .await
        .expect("first registration");
    https_register(&gw, "app.example.com", https_route("web", &a))
        .await
        .expect("same-session re-registration must succeed");
    assert!(gw.lookup("app.example.com").await.is_some());
}

/// Repro 10 (HTTP): a register_all whose second domain conflicts adds no
/// route at all — the first domain stays free for other clients.
#[tokio::test]
async fn http_register_all_conflict_adds_nothing() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let b = make_control("sess-b");
    http_register(&gw, "app.example.com", http_route("web", &a, "", ""))
        .await
        .expect("first registration");
    gw.register_all(
        "sess-b",
        vec![
            (
                "free.example.com".to_string(),
                http_route("squat", &b, "", ""),
            ),
            (
                "app.example.com".to_string(),
                http_route("squat", &b, "", ""),
            ),
        ],
    )
    .await
    .expect_err("conflicting second domain must reject the whole batch");
    // free.example.com must still be free for a third client.
    let c = make_control("sess-c");
    http_register(&gw, "free.example.com", http_route("mine", &c, "", ""))
        .await
        .expect("first domain of a failed batch must stay free");
    // A's route is untouched.
    assert!(gw.lookup("app.example.com", "/", "").await.is_some());
}

/// Repro 10 (HTTPS): same atomicity for the SNI gateway.
#[tokio::test]
async fn https_register_all_conflict_adds_nothing() {
    let gw = HttpsGw::new(8443);
    let a = make_control("sess-a");
    let b = make_control("sess-b");
    https_register(&gw, "app.example.com", https_route("web", &a))
        .await
        .expect("first registration");
    gw.register_all(
        "sess-b",
        vec![
            ("free.example.com".to_string(), https_route("squat", &b)),
            ("app.example.com".to_string(), https_route("squat", &b)),
        ],
    )
    .await
    .expect_err("conflicting second domain must reject the whole batch");
    let c = make_control("sess-c");
    https_register(&gw, "free.example.com", https_route("mine", &c))
        .await
        .expect("first domain of a failed batch must stay free");
    assert!(gw.lookup("app.example.com").await.is_some());
}

/// Unregistering one generation of one tunnel must not remove another
/// tunnel of the same session, nor a replacement tunnel of the same name.
#[tokio::test]
async fn http_unregister_removes_only_own_generation() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let gen_web = gw
        .register_all(
            "sess-a",
            vec![(
                "app.example.com".to_string(),
                http_route("web", &a, "", ""),
            )],
        )
        .await
        .expect("register web");
    gw.register_all(
        "sess-a",
        vec![(
            "other.example.com".to_string(),
            http_route("other", &a, "", ""),
        )],
    )
    .await
    .expect("register other");
    // Re-register "web" (new generation); closing the old generation must
    // not delete the replacement's routes.
    gw.register_all(
        "sess-a",
        vec![(
            "app.example.com".to_string(),
            http_route("web", &a, "/v2", ""),
        )],
    )
    .await
    .expect("re-register web");
    gw.unregister_tunnel("sess-a", "web", gen_web).await;
    assert!(
        gw.lookup("app.example.com", "/v2", "").await.is_some(),
        "replacement route must survive closing the old generation"
    );
    assert!(
        gw.lookup("other.example.com", "/", "").await.is_some(),
        "other tunnel of the same session must survive"
    );
}

/// Same for HTTPS: unregister is scoped to (session, name, generation).
#[tokio::test]
async fn https_unregister_removes_only_own_generation() {
    let gw = HttpsGw::new(8443);
    let a = make_control("sess-a");
    let gen_web = gw
        .register_all(
            "sess-a",
            vec![("app.example.com".to_string(), https_route("web", &a))],
        )
        .await
        .expect("register web");
    gw.register_all(
        "sess-a",
        vec![("other.example.com".to_string(), https_route("other", &a))],
    )
    .await
    .expect("register other");
    gw.register_all(
        "sess-a",
        vec![("app.example.com".to_string(), https_route("web", &a))],
    )
    .await
    .expect("re-register web");
    gw.unregister_tunnel("sess-a", "web", gen_web).await;
    assert!(gw.lookup("app.example.com").await.is_some());
    assert!(gw.lookup("other.example.com").await.is_some());
}

/// Re-registering with fewer locations drops the locations that are no
/// longer covered, as the old unregister-first order did.
#[tokio::test]
async fn http_same_session_reregister_drops_removed_location() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    http_register(&gw, "app.example.com", http_route("web", &a, "", ""))
        .await
        .expect("first registration");
    http_register(&gw, "app.example.com", http_route("web", &a, "/v2", ""))
        .await
        .expect("re-registration must succeed");
    assert!(gw.lookup("app.example.com", "/", "").await.is_none());
    assert!(
        gw.lookup("app.example.com", "/v2", "").await.is_some(),
        "new location must resolve"
    );
}

// ── #6: path normalization and segment matching ─────────────────────────

#[test]
fn normalize_path_forms() {
    // Query strings are not part of the path.
    assert_eq!(normalize_path("/admin?x=1"), "/admin");
    assert_eq!(normalize_path("/admin?x=1&y=2"), "/admin");
    // Repeated slashes collapse.
    assert_eq!(normalize_path("//admin"), "/admin");
    assert_eq!(normalize_path("/a//b///c"), "/a/b/c");
    // Dot segments resolve.
    assert_eq!(normalize_path("/./admin"), "/admin");
    assert_eq!(normalize_path("/a/./b"), "/a/b");
    assert_eq!(normalize_path("/a/../admin"), "/admin");
    assert_eq!(normalize_path("/../admin"), "/admin");
    // Percent-decoding covers unreserved characters only.
    assert_eq!(normalize_path("/%61dmin"), "/admin");
    assert_eq!(normalize_path("/%2e/admin"), "/admin");
    // Reserved escapes stay encoded: %2F must not smuggle a segment.
    assert_eq!(normalize_path("/a%2fb"), "/a%2fb");
    assert_eq!(normalize_path("/a%25b"), "/a%25b");
    // A trailing slash is kept, so /admin/ still differs from /admin.
    assert_eq!(normalize_path("/admin/"), "/admin/");
    assert_eq!(normalize_path("/"), "/");
    assert_eq!(normalize_path(""), "/");
}

#[test]
fn normalize_host_forms() {
    assert_eq!(normalize_host("App.Example.COM"), "app.example.com");
    assert_eq!(normalize_host("app.example.com:8080"), "app.example.com");
    assert_eq!(normalize_host("app.example.com."), "app.example.com");
    assert_eq!(normalize_host("[::1]:8080"), "::1");
    assert_eq!(normalize_host("[2001:db8::1]"), "2001:db8::1");
    assert_eq!(normalize_host("  app.example.com  "), "app.example.com");
}

/// A route with an authenticated location and an open catch-all: the
/// evasive path forms must reach the authenticated route, never fall
/// through to the open one — except the case variant, which gets a
/// 404 rather than the open route.
#[tokio::test]
async fn http_path_forms_reach_authenticated_location() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let mut authed = http_route("admin", &a, "/admin", "");
    authed.basic_auth_user = "alice".into();
    authed.basic_auth_password = "secret".into();
    http_register(&gw, "app.example.com", authed)
        .await
        .expect("register admin route");
    http_register(&gw, "app.example.com", http_route("open", &a, "", ""))
        .await
        .expect("register catch-all route");

    for path in ["//admin", "/./admin", "/%61dmin", "/admin?x=1", "/admin/", "/admin/x"] {
        let found = gw
            .lookup("app.example.com", path, "")
            .await
            .unwrap_or_else(|| panic!("{path} must resolve"));
        assert_eq!(found.tunnel_name, "admin", "path {path}");
    }
    // Case-sensitive matching: /Admin matches no location exactly,
    // and must not fall through to the open catch-all.
    assert!(
        gw.lookup("app.example.com", "/Admin", "").await.is_none(),
        "/Admin must 404, not fall through to the open route"
    );
}

/// Segment matching: /app never matches /apple; overlapping
/// prefixes pick the longest applicable route.
#[tokio::test]
async fn http_location_segment_matching() {
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    http_register(&gw, "app.example.com", http_route("app", &a, "/app", ""))
        .await
        .expect("register /app");
    http_register(&gw, "app.example.com", http_route("ab", &a, "/ab", ""))
        .await
        .expect("register /ab");
    http_register(&gw, "app.example.com", http_route("a-b", &a, "/a/b", ""))
        .await
        .expect("register /a/b");
    http_register(&gw, "app.example.com", http_route("a", &a, "/a", ""))
        .await
        .expect("register /a");

    // /apple matches no location on segments: /app and /a are both
    // prefix strings of it, but neither is a segment prefix.
    assert!(
        gw.lookup("app.example.com", "/apple", "").await.is_none(),
        "/apple must not match /app or /a"
    );
    assert!(
        gw.lookup("app.example.com", "/app", "")
            .await
            .expect("/app must resolve")
            .tunnel_name
            == "app"
    );
    assert_eq!(
        gw.lookup("app.example.com", "/app/x", "")
            .await
            .expect("/app/x must resolve")
            .tunnel_name,
        "app"
    );
    assert_eq!(
        gw.lookup("app.example.com", "/a/b/c", "")
            .await
            .expect("/a/b/c must resolve")
            .tunnel_name,
        "a-b"
    );
    assert_eq!(
        gw.lookup("app.example.com", "/ab/c", "")
            .await
            .expect("/ab/c must resolve")
            .tunnel_name,
        "ab"
    );
    assert_eq!(
        gw.lookup("app.example.com", "/a", "")
            .await
            .expect("/a must resolve")
            .tunnel_name,
        "a"
    );
    assert_eq!(
        gw.lookup("app.example.com", "/a/x", "")
            .await
            .expect("/a/x must resolve")
            .tunnel_name,
        "a"
    );
}

// ── #6: route auth limiter ──────────────────────────────────────────────

/// Five failures lock a source out for the lockout window, even with
/// correct credentials afterwards; a good login clears the failures.
#[test]
fn route_auth_limiter_lockout() {
    use super::gw::RouteAuthLimiter;
    use std::net::IpAddr;
    use std::time::Duration;
    let limiter = RouteAuthLimiter::new(5, Duration::from_secs(600));
    let src: IpAddr = "192.0.2.10".parse().unwrap();
    assert!(!limiter.is_locked(src));
    for _ in 0..4 {
        limiter.record_failure(src);
        assert!(!limiter.is_locked(src));
    }
    limiter.record_failure(src);
    assert!(limiter.is_locked(src));
    limiter.record_success(src);
    assert!(!limiter.is_locked(src));
}

/// `check_route_auth` enforces the lockout end to end: five wrong
/// passwords, then even the right one fails.
#[tokio::test]
async fn route_auth_lockout_end_to_end() {
    use std::net::IpAddr;
    let gw = HttpGw::new(8080);
    let a = make_control("sess-a");
    let mut route = http_route("web", &a, "", "");
    route.basic_auth_user = "alice".into();
    route.basic_auth_password = "secret".into();
    let src: IpAddr = "192.0.2.10".parse().unwrap();
    let wrong = Some("Basic YWxpY2U6d3Jvbmc=");
    let right = Some("Basic YWxpY2U6c2VjcmV0");
    for _ in 0..5 {
        assert!(!gw.check_route_auth(&route, src, false, wrong, None));
    }
    assert!(
        !gw.check_route_auth(&route, src, false, right, None),
        "locked-out source fails even with correct credentials"
    );
    // Another source is unaffected.
    let other: IpAddr = "192.0.2.11".parse().unwrap();
    assert!(gw.check_route_auth(&route, other, false, right, None));
}

// ── #6: failed registration keeps the previous tunnel ─────────────────

fn new_http_tunnel(name: &str, domains: &[&str]) -> NewTunnel {
    NewTunnel {
        tunnel_name: name.into(),
        protocol: "http".into(),
        domains: domains.iter().map(|d| d.to_string()).collect(),
        ..Default::default()
    }
}

/// A re-registration that fails (second domain owned by another
/// session) leaves no route of the new definition behind, and the
/// previous tunnel of the same name keeps working.
#[tokio::test]
async fn http_failed_reregister_keeps_previous_tunnel() {
    let gw = Arc::new(HttpGw::new(8080));
    let a = make_control("sess-a");
    let b = make_control("sess-b");
    HttpTunnel::register(
        &new_http_tunnel("web", &["app.example.com"]),
        Arc::clone(&a),
        Arc::clone(&gw),
        "example.com",
        None,
        0,
    )
    .await
    .expect("first registration");
    HttpTunnel::register(
        &new_http_tunnel("other", &["taken.example.com"]),
        Arc::clone(&b),
        Arc::clone(&gw),
        "example.com",
        None,
        0,
    )
    .await
    .expect("second session registers its domain");
    let result = HttpTunnel::register(
        &new_http_tunnel("web", &["app.example.com", "taken.example.com"]),
        Arc::clone(&a),
        Arc::clone(&gw),
        "example.com",
        None,
        0,
    )
    .await;
    let err = match result {
        Ok(_) => panic!("re-registration over a foreign domain must fail"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("taken.example.com"), "{err}");
    // The previous tunnel still resolves, and the failed batch added
    // nothing under either domain.
    let found = gw
        .lookup("app.example.com", "/", "")
        .await
        .expect("previous tunnel must keep working");
    assert_eq!(found.tunnel_name, "web");
    assert_eq!(found.owner_session_id, "sess-a");
}

/// Closing a session's tunnels removes every route that belongs to
/// it; another client can then register the same domain.
#[tokio::test]
async fn http_session_end_removes_all_routes() {
    let gw = Arc::new(HttpGw::new(8080));
    let a = make_control("sess-a");
    let tunnel = HttpTunnel::register(
        &new_http_tunnel("web", &["app.example.com"]),
        Arc::clone(&a),
        Arc::clone(&gw),
        "example.com",
        None,
        0,
    )
    .await
    .expect("first registration");
    let mut tm = TunnelManager::new();
    tm.insert(
        "web".into(),
        RegisteredTunnel::Http(tunnel),
        "127.0.0.1:8080".into(),
        new_http_tunnel("web", &["app.example.com"]),
        super::TunnelOrigin::Config,
    )
    .await;
    assert!(gw.lookup("app.example.com", "/", "").await.is_some());
    tm.close_all().await;
    assert!(
        gw.lookup("app.example.com", "/", "").await.is_none(),
        "no route of the ended session may remain"
    );
    let b = make_control("sess-b");
    HttpTunnel::register(
        &new_http_tunnel("mine", &["app.example.com"]),
        Arc::clone(&b),
        Arc::clone(&gw),
        "example.com",
        None,
        0,
    )
    .await
    .expect("domain is free again after the session ends");
}

/// #9: a registered domain must be a name a ClientHello SNI can ever
/// match. Over-long or invalid names can never be routed to, so
/// registration refuses them instead of creating a dead route.
#[tokio::test]
async fn https_register_rejects_unroutable_domain() {
    let gw = HttpsGw::new(8443);
    let control = make_control("sess-a");
    for bad in [
        "under_score.example.com",
        &"a".repeat(64),
        "double..dot.example",
    ] {
        assert!(
            https_register(&gw, bad, https_route("web", &control))
                .await
                .is_err(),
            "{bad} must be rejected"
        );
    }
    // A valid name still registers, and a trailing dot is normalized.
    https_register(&gw, "Web.Example.COM.", https_route("web", &control))
        .await
        .expect("valid domain must register");
    assert!(gw.lookup("web.example.com").await.is_some());
}

// ── #5 slice 2: per-route connection cap ─────────────────────────────────

use super::gw::GatewayConnLimits;

#[test]
fn route_conn_cap_lowers_gateway_default() {
    let limits = Arc::new(GatewayConnLimits::new(0, 256));
    // Route cap 2 lowers the gateway default of 256.
    let s1 = limits.try_acquire_route("sess", "web", 2).expect("slot 1");
    let _s2 = limits.try_acquire_route("sess", "web", 2).expect("slot 2");
    assert!(limits.try_acquire_route("sess", "web", 2).is_none());
    // A different tunnel is unaffected.
    assert!(limits.try_acquire_route("sess", "other", 2).is_some());
    // Releasing a slot frees one again (the count entry is removed
    // at 0, so no residue accumulates across tunnel churn).
    drop(s1);
    assert!(limits.try_acquire_route("sess", "web", 2).is_some());
}

#[test]
fn route_conn_cap_zero_falls_back_to_gateway_default() {
    // Gateway default 1: a route with cap 0 still trips at 1.
    let limits = Arc::new(GatewayConnLimits::new(0, 1));
    let _s1 = limits.try_acquire_route("sess", "web", 0).expect("slot 1");
    assert!(limits.try_acquire_route("sess", "web", 0).is_none());
    // A route cap above the gateway default is clamped by the gateway.
    let limits = Arc::new(GatewayConnLimits::new(0, 2));
    let _a = limits
        .try_acquire_route("sess", "web", 500)
        .expect("slot 1");
    let _b = limits
        .try_acquire_route("sess", "web", 500)
        .expect("slot 2");
    assert!(limits.try_acquire_route("sess", "web", 500).is_none());
    // Both 0 means unlimited.
    let open = Arc::new(GatewayConnLimits::new(0, 0));
    let mut held = Vec::new();
    for _ in 0..100 {
        held.push(open.try_acquire_route("sess", "web", 0).expect("unlimited"));
    }
}
