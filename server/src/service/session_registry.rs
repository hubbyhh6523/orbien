use super::{pre_login::PreLoginSlot, OfflineClientRecord, ReconnectReason, Service};
use super::{MAX_TRACKED_CLIENTS, OFFLINE_TTL};
use crate::control::{validate, Control, P2pHandler};
use crate::metrics::ServerMetrics;
use crate::sanitize::sanitize_for_logging;
use anyhow::{anyhow, Result};
use orbien_core::auth;
use orbien_core::msg::{self, Login, LoginResp, Message, NewDataConn};
use orbien_core::transport::DynStream;
use orbien_core::VERSION;
use rand::RngExt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Owns client membership only. Session I/O and shutdown stay outside these locks.
#[derive(Default)]
pub(super) struct SessionRegistry {
    online: Mutex<HashMap<String, Arc<Control>>>,
    offline: Mutex<HashMap<String, Arc<OfflineClientRecord>>>,
}

impl SessionRegistry {
    pub(super) async fn install(&self, control: Arc<Control>) -> Option<Arc<Control>> {
        let id = control.session_id.clone();
        self.offline.lock().await.remove(&id);
        self.online.lock().await.insert(id, control)
    }

    /// Return whether the caller should record an offline summary. A kick may
    /// already have removed the entry; never remove a replacement instance.
    pub(super) async fn retire(&self, control: &Arc<Control>) -> bool {
        let mut online = self.online.lock().await;
        let id = &control.session_id;
        if online
            .get(id)
            .is_some_and(|current| !Arc::ptr_eq(current, control))
        {
            return false;
        }
        online.remove(id);
        true
    }

    pub(super) async fn get(&self, id: &str) -> Option<Arc<Control>> {
        self.online.lock().await.get(id).cloned()
    }

    pub(super) async fn take(&self, id: &str) -> Option<Arc<Control>> {
        self.online.lock().await.remove(id)
    }

    pub(super) async fn known(&self, id: &str) -> bool {
        if self.online.lock().await.contains_key(id) {
            return true;
        }
        self.offline.lock().await.contains_key(id)
    }

    pub(super) async fn online_snapshot(&self) -> Vec<Arc<Control>> {
        self.online.lock().await.values().cloned().collect()
    }

    pub(super) async fn snapshot(&self) -> (Vec<Arc<Control>>, Vec<Arc<OfflineClientRecord>>) {
        let online = self.online.lock().await;
        let offline = self.offline.lock().await;
        let disconnected = offline
            .iter()
            .filter(|(id, _)| !online.contains_key(*id))
            .map(|(_, record)| Arc::clone(record))
            .collect();
        (online.values().cloned().collect(), disconnected)
    }

    /// Offline client records are capped and expire (#11): at most
    /// `MAX_TRACKED_CLIENTS` records, each kept for `OFFLINE_TTL`.
    /// Expired and oldest records are dropped on insert; there is no
    /// background cleanup task.
    pub(super) async fn record_offline(&self, record: OfflineClientRecord) {
        let mut offline = self.offline.lock().await;
        let now = SystemTime::now();
        offline.retain(|_, r| {
            now.duration_since(r.disconnected_at)
                .unwrap_or(Duration::ZERO)
                < OFFLINE_TTL
        });
        if offline.len() >= MAX_TRACKED_CLIENTS {
            if let Some(oldest) = offline
                .iter()
                .min_by_key(|(_, r)| r.disconnected_at)
                .map(|(k, _)| k.clone())
            {
                offline.remove(&oldest);
            }
        }
        offline.insert(record.session_id.clone(), Arc::new(record));
    }
}

/// Why a Login failed challenge authentication, for the server log.
/// Only two cases are distinguishable without leaking anything: no
/// response at all (pre-challenge client) vs a response that matches
/// no configured token (wrong token, or a tampered bound field).
/// Typed marker: this rejection already emitted its aggregated WARN
/// at the site, so the generic connection-error log must not warn
/// again per stream (that would defeat the aggregation).
#[derive(Debug)]
pub(crate) struct AlreadyLoggedRejection(pub(crate) String);

impl std::fmt::Display for AlreadyLoggedRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AlreadyLoggedRejection {}

fn auth_failure_reason(challenge_response: &str) -> &'static str {
    if challenge_response.trim().is_empty() {
        "missing challenge response (pre-challenge client?)"
    } else {
        "challenge response matches no configured token (wrong token or tampered login)"
    }
}

/// 32 random bytes, hex-encoded: the per-session secret (#11) that resume
/// and data-connection proofs are HMACed with.
fn new_session_secret() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Service {
    pub(crate) async fn register_control(
        self: Arc<Self>,
        stream: DynStream,
        login: Login,
        peer: SocketAddr,
        pre_login: PreLoginSlot,
        challenge_nonce: &str,
    ) -> Result<()> {
        // #12: the Login must answer the challenge this connection was
        // issued. The response binds the nonce, session id, user,
        // hostname, pool count, version and capabilities to the token,
        // so a captured Login cannot be replayed on another connection
        // and tampering with any field invalidates it. No fallback: a
        // Login without a valid response is rejected (hard cut for old
        // clients, which send Login immediately without waiting for the
        // Challenge). The timestamp-only digest is gone.
        let access = self.access_policy().await;
        let policy_tokens: Vec<&str> = access
            .login_policy_tokens
            .iter()
            .map(String::as_str)
            .collect();
        let Some((token_id, matched_token)) = auth::match_login_response(
            &self.cfg.auth.token,
            &policy_tokens,
            &login.challenge_response,
            challenge_nonce,
            &login.session_id,
            &login.user,
            &login.hostname,
            login.pool_count,
            &login.version,
            &login.capabilities,
        ) else {
            // Small-issues batch: say *why* in the log (never the token
            // or the response). An empty response is a pre-challenge
            // client; a present-but-unmatched one is a wrong token or
            // a tampered Login field — indistinguishable by design, and
            // the client still gets the same generic error either way.
            let reason = auth_failure_reason(&login.challenge_response);
            self.metrics.inc_limit_reject("auth_failed");
            tracing::warn!(
                %peer,
                reason,
                user = %sanitize_for_logging(&login.user),
                hostname = %sanitize_for_logging(&login.hostname),
                version = %sanitize_for_logging(&login.version),
                "login authentication failed; rejecting connection"
            );
            let mut stream = stream;
            let _ = msg::write_msg(
                &mut stream,
                &Message::LoginResp(LoginResp {
                    version: VERSION.into(),
                    session_id: String::new(),
                    error: "challenge authentication failed".into(),
                    resume_token: String::new(),
                    server_proof: String::new(),
                    // #4: a rejected login advertises no capabilities.
                    capabilities: Vec::new(),
                }),
            )
            .await;
            return Err(anyhow!("challenge authentication failed: {reason}"));
        };

        // #11: reject Login strings outside the allowed length or
        // character set before anything is logged or stored from them.
        if let Err(e) = validate::validate_login(&login) {
            let mut stream = stream;
            let _ = msg::write_msg(
                &mut stream,
                &Message::LoginResp(LoginResp {
                    version: VERSION.into(),
                    session_id: String::new(),
                    error: e.clone(),
                    resume_token: String::new(),
                    server_proof: String::new(),
                    // #4: a rejected login advertises no capabilities.
                    capabilities: Vec::new(),
                }),
            )
            .await;
            return Err(anyhow!("{e}"));
        }

        // #11: session identity. A login that claims a live session id
        // must prove possession of that session's secret; without valid
        // proof the old session is left alone and the caller gets a new
        // id (even from the same address). An unknown id — e.g. after a
        // server restart, when the secret is gone — also gets a new id.
        // A fresh secret is issued on every login.
        let requested = login.session_id.clone();
        let session_id = if requested.is_empty() {
            short_session_id()
        } else {
            match self.control_by_session(&requested).await {
                Some(old)
                    if !login.resume_proof.is_empty()
                        && auth::verify_session_proof(
                            old.session_secret(),
                            "resume",
                            &requested,
                            &login.resume_proof,
                            login.timestamp,
                        ) =>
                {
                    requested
                }
                Some(_) => {
                    tracing::warn!(
                        token_id = %token_id.get(..16).unwrap_or(&token_id),
                        session_id = %requested,
                        %peer,
                        "login claimed a live session id without valid resume proof; issuing a new id"
                    );
                    short_session_id()
                }
                None => short_session_id(),
            }
        };
        let session_secret = new_session_secret();

        // #12: prove the server knows the token before the client acts
        // on anything: HMAC over the client's nonce and the session id
        // just assigned. The client verifies it right after LoginResp.
        let server_proof =
            auth::compute_server_proof(matched_token, &login.client_nonce, &session_id);

        let mut stream = stream;
        msg::write_msg(
            &mut stream,
            &Message::LoginResp(LoginResp {
                version: VERSION.into(),
                session_id: session_id.clone(),
                error: String::new(),
                resume_token: session_secret.clone(),
                server_proof,
                // #4: advertise the capabilities this server speaks.
                // An old client ignores the unknown field (serde
                // default on its side is an empty list).
                capabilities: vec![
                    crate::tunnel::health::CAPABILITY_HEALTH_REPORT_V1.to_string(),
                    // #7: this server brokers only between p2p-v2
                    // clients and marks the responder copy, so a
                    // client can refuse pairings for tunnels it did
                    // not opt in. A client that does not see this
                    // ignores P2P messages entirely.
                    orbien_core::msg::CAPABILITY_P2P_V2.to_string(),
                    // #7 slice 4: this server accepts visitor
                    // status reports for the dashboard.
                    orbien_core::msg::CAPABILITY_P2P_STATUS_V1.to_string(),
                    // #64: this server accepts explicit ReqDataConn
                    // refusals and releases the claim at once; a
                    // client that does not see this keeps the old
                    // silent-drop behavior (claim TTL backstop).
                    orbien_core::msg::CAPABILITY_DATA_CONN_REJECT_V1.to_string(),
                    // #72: this server binds a UDP sidecar on a TCP
                    // tunnel's port when the registration asks
                    // (`socks5Udp`) and the client advertised the
                    // same capability. A client that does not see
                    // this refuses UDP ASSOCIATE outright.
                    orbien_core::msg::CAPABILITY_SOCKS5_UDP_V1.to_string(),
                ],
            }),
        )
        .await?;

        tracing::info!(
            %session_id,
            %peer,
            pool = login.pool_count,
            token_id = %token_id.get(..16).unwrap_or(&token_id),
            "client logged in"
        );

        let max_pool = self.cfg.transport.max_conn_pool.max(0) as usize;
        let pool_count = (login.pool_count.max(0) as usize).min(max_pool);

        let client_ip = peer.to_string();

        let mut control = Control::new(
            session_id.clone(),
            stream,
            self.cfg.clone(),
            pool_count,
            self.http_gw.clone(),
            self.https_gw.clone(),
            Arc::clone(&self.tcp_mux),
            self.runtime.shared_access(),
            login.user.clone(),
            login.hostname.clone(),
            login.os.clone(),
            login.arch.clone(),
            login.version.clone(),
            client_ip,
            Arc::clone(&self.metrics),
            token_id,
            session_secret,
        );

        // Wire up the P2P broker dispatch hook so the control loop can forward
        // P2pReq / P2pAddr messages to the Service without a circular Arc.
        // #4: record the capabilities the client advertised, so the
        // session only accepts health reports it negotiated.
        control.set_capabilities(login.capabilities.clone());
        // #4, slice 2: the client's own reconnect attempt count, for
        // the reconnect history recorded when this session ends.
        control.set_reconnect_attempt(login.reconnect_attempt);
        let svc_weak = Arc::downgrade(&self);
        let p2p_hook: P2pHandler = Arc::new(move |msg, sid, peer_addr| {
            let svc_weak = svc_weak.clone();
            Box::pin(async move {
                let svc = svc_weak
                    .upgrade()
                    .ok_or_else(|| anyhow!("service dropped"))?;
                match msg {
                    Message::P2pReq(req) => {
                        // Look up initiator control by session_id so we can
                        // pass it to the broker.
                        let initiator = svc
                            .control_by_session(&sid)
                            .await
                            .ok_or_else(|| anyhow!("P2pReq: initiator session not found: {sid}"))?;
                        svc.handle_p2p_req(req, initiator, peer_addr).await
                    }
                    Message::P2pAddr(addr) => svc.handle_p2p_addr(addr, &sid).await,
                    _ => Err(anyhow!("unexpected message type in p2p_hook")),
                }
            })
        });
        control.set_p2p_handler(p2p_hook);

        let control = Arc::new(control);

        let old = self.sessions.install(Arc::clone(&control)).await;
        if let Some(old) = old {
            // #4, slice 2: this login replaces a live session — note
            // the reason on the old control before shutting it down,
            // so its reconnect event says `replaced` instead of the
            // default `closed_by_client`.
            old.note_disconnect_reason(ReconnectReason::Replaced);
            old.shutdown().await;
        }

        self.metrics.new_client(&session_id);

        // #13: logged in — release the pre-login slot. The session no
        // longer counts against the unauthenticated caps, and the
        // pre-login deadline watchdog (yamux select / QUIC task) sees the
        // empty slot and stands down.
        pre_login.lock().await.take();

        let metrics = Arc::clone(&self.metrics);
        let rid = session_id.clone();
        let result = Arc::clone(&control).run().await;
        // #4, slice 2: one reconnect event per ended session, recorded
        // here — not in `kick_client`, not at login — so every end path
        // (EOF, heartbeat timeout, kick, replace) lands exactly once.
        // The replaced session is recorded here too: its offline record
        // is skipped below (the new control holds the id), but the event
        // still belongs in the history.
        self.record_reconnect(
            &rid,
            control.disconnect_reason(),
            control.connected_at.elapsed().as_secs(),
            control.reconnect_attempt(),
        )
        .await;
        // #4: capture the tunnel list BEFORE shutdown drains the
        // manager. `tunnel_count` after `shutdown()` is always 0, so
        // the offline record used to claim every disconnected client
        // had no tunnels. `final_tunnel_summaries()` returns the list
        // `shutdown()` stashed on its first call (kick / heartbeat
        // timeout already drained it) or the live list otherwise.
        // #10: pushed tunnels die with the session; they are not
        // retained as offline summaries (a later GET must not
        // suggest the tunnel still exists).
        let tunnel_summaries: Vec<_> = control
            .final_tunnel_summaries()
            .await
            .into_iter()
            .filter(|t| t.origin != "pushed")
            .collect();
        let tunnel_count = tunnel_summaries.len();
        control.shutdown().await;
        metrics.close_client();

        if self.sessions.retire(&control).await {
            self.record_offline(OfflineClientRecord {
                session_id: rid,
                user: control.user.clone(),
                hostname: control.hostname.clone(),
                os: control.os.clone(),
                arch: control.arch.clone(),
                client_ip: control.client_ip.clone(),
                version: control.version.clone(),
                tunnel_count,
                // #4: the tunnels this client had, so the dashboard
                // can keep showing them as `offline`.
                tunnels: tunnel_summaries,
                disconnected_at: SystemTime::now(),
            })
            .await;
        }

        result
    }

    pub(crate) async fn register_data_conn(
        self: Arc<Self>,
        stream: DynStream,
        nw: NewDataConn,
        pre_login: PreLoginSlot,
        challenge_nonce: &str,
    ) -> Result<()> {
        if nw.session_id.trim().is_empty() {
            return Err(anyhow!("empty session_id for data conn"));
        }
        let control = self.sessions.get(&nw.session_id).await;
        let Some(control) = control else {
            return Err(anyhow!(
                "unknown session_id for data conn: {}",
                nw.session_id
            ));
        };
        // #11, hard cut: a data connection must prove possession of the
        // session secret (purpose "data-conn"). No legacy fallback — a
        // stream that fails the proof is closed here and never queued,
        // so it can neither read visitor traffic nor fill the pool.
        // #12: the proof is bound to this stream's fresh Challenge
        // nonce, not a client-chosen timestamp — no replay window.
        if nw.proof.is_empty()
            || !auth::verify_session_proof_nonce(
                control.session_secret(),
                "data-conn",
                &nw.session_id,
                &nw.proof,
                challenge_nonce,
            )
        {
            let token_id = control.token_id();
            tracing::debug!(
                token_id = %token_id.get(..16).unwrap_or(token_id),
                session_id = %sanitize_for_logging(&nw.session_id),
                "data conn proof rejected"
            );
            if let Some(suppressed) = self.data_proof_log.record() {
                tracing::warn!(
                    token_id = %token_id.get(..16).unwrap_or(token_id),
                    session_id = %sanitize_for_logging(&nw.session_id),
                    suppressed,
                    "data conn proof rejected (aggregated, at most one line per 10s)"
                );
            }
            return Err(anyhow::Error::new(AlreadyLoggedRejection(format!(
                "data conn proof failed for session_id={}",
                nw.session_id
            ))));
        }
        // #11: a full pool refuses the stream instead of queueing it, so
        // a flood of forged connections cannot block the real client's
        // data connections. The rejected stream is dropped (closed) here.
        if !control.push_data_conn(stream).await {
            let token_id = control.token_id();
            tracing::debug!(
                token_id = %token_id.get(..16).unwrap_or(token_id),
                session_id = %sanitize_for_logging(&nw.session_id),
                "data conn pool full; closing stream"
            );
            if let Some(suppressed) = self.data_pool_full_log.record() {
                tracing::warn!(
                    token_id = %token_id.get(..16).unwrap_or(token_id),
                    session_id = %sanitize_for_logging(&nw.session_id),
                    suppressed,
                    "data conn pool full; closing stream (aggregated, at most one line per 10s)"
                );
            }
            return Err(anyhow::Error::new(AlreadyLoggedRejection(format!(
                "data conn pool full for session_id={}",
                nw.session_id
            ))));
        }
        // #13: proven data connection — release the pre-login slot.
        pre_login.lock().await.take();
        Ok(())
    }
}

fn short_session_id() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    hex[..16].to_owned()
}

#[cfg(test)]
mod auth_reason_tests {
    use super::auth_failure_reason;

    #[test]
    fn empty_response_is_missing() {
        assert!(auth_failure_reason("").contains("missing"));
        assert!(auth_failure_reason("  ").contains("missing"));
    }

    #[test]
    fn unmatched_response_names_wrong_token() {
        assert!(auth_failure_reason("deadbeef").contains("wrong token"));
    }
}
