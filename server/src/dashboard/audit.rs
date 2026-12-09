//! Audit log (#3, slice 3): structured `tracing` events for dashboard
//! actions, as log lines only — no file sink, no API endpoint (that is
//! still an open question in #3).
//!
//! Each event carries the actor (who), the target (what) and the
//! outcome; secrets never appear — the actor is a username or a 16-char
//! API key id, never a key, a token or a password. Events are emitted
//! under the `orbien_audit` target so operators can filter them out of
//! the normal log stream (`RUST_LOG=orbien_audit=info`).

use super::auth::{AuthInfo, AuthKind};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use std::net::IpAddr;

/// Who performed an audited action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditActor {
    pub kind: &'static str,
    pub id: String,
}

impl AuditActor {
    /// From the request extensions, as populated by the auth middleware:
    /// session username, Basic username, or API key id. Requests that
    /// never went through authentication (public endpoints, or
    /// `disable_auth`) have no identity and audit as `anonymous`.
    pub fn from_request(req: &Request<Body>) -> Self {
        match req.extensions().get::<AuthInfo>() {
            Some(info) => Self {
                kind: match info.kind {
                    AuthKind::Session => "session",
                    AuthKind::Basic => "basic",
                    AuthKind::ApiKey => "api-key",
                },
                id: info.id.clone(),
            },
            None => Self {
                kind: "anonymous",
                id: "anonymous".into(),
            },
        }
    }

    /// The user attempting a login (password or passkey): the identity
    /// comes from the request body, not from the middleware, because
    /// login endpoints are public by design.
    pub fn login(kind: &'static str, username: impl Into<String>) -> Self {
        Self {
            kind,
            id: username.into(),
        }
    }
}

/// The direct peer address of a request, when the service was built
/// with `ConnectInfo` (production wiring and the oneshot tests both do).
pub fn peer_of(req: &Request<Body>) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip())
}

/// Emit one audit event. `outcome` is `"success"` or `"failure"`;
/// `target` is the resource acted on (session id, tunnel name,
/// `"config"`, or the username for a login attempt). `detail` is an
/// optional free-form note — the changed keys for a reload, empty for
/// other events. It must never contain a secret or file content.
pub fn event(
    event: &'static str,
    actor: &AuditActor,
    target: &str,
    outcome: &'static str,
    peer: Option<IpAddr>,
) {
    event_detail(event, actor, target, outcome, peer, "");
}

/// Like [`event`], with a `detail` note attached (e.g. the changed keys
/// of a config reload, joined with commas).
pub fn event_detail(
    event: &'static str,
    actor: &AuditActor,
    target: &str,
    outcome: &'static str,
    peer: Option<IpAddr>,
    detail: &str,
) {
    tracing::info!(
        target: "orbien_audit",
        audit_event = event,
        actor_kind = actor.kind,
        actor = %actor.id,
        audit_target = target,
        outcome = outcome,
        peer = peer.map(|p| p.to_string()).unwrap_or_default(),
        detail = detail,
        "audit {event} actor={} target={target} outcome={outcome}",
        actor.id,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::auth::Role;

    fn req_with_auth() -> Request<Body> {
        let mut req = Request::new(Body::empty());
        req.extensions_mut().insert(AuthInfo {
            kind: AuthKind::ApiKey,
            identity: "ab12cd34ef56ab78".into(),
            id: "ab12cd34ef56ab78".into(),
            scope: None,
            role: Role::Admin,
        });
        req
    }

    #[test]
    fn actor_from_auth_info() {
        let actor = AuditActor::from_request(&req_with_auth());
        assert_eq!(actor.kind, "api-key");
        assert_eq!(actor.id, "ab12cd34ef56ab78");
    }

    #[test]
    fn actor_without_auth_info_is_anonymous() {
        let req = Request::new(Body::empty());
        let actor = AuditActor::from_request(&req);
        assert_eq!(actor.kind, "anonymous");
        assert_eq!(actor.id, "anonymous");
    }

    #[test]
    fn peer_from_connect_info() {
        let mut req = Request::new(Body::empty());
        let addr: std::net::SocketAddr = "10.0.0.9:4444".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        assert_eq!(
            peer_of(&req),
            Some(IpAddr::from([10, 0, 0, 9])),
        );
        assert_eq!(peer_of(&Request::new(Body::empty())), None);
    }
}
