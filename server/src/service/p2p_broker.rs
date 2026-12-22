//! Server-side P2P broker — coordinates the address-exchange handshake
//! between two orbien clients that want to establish a direct tunnel.
//!
//! # Protocol flow
//!
//! ```text
//! Client A (initiator)          Broker                  Client B (responder)
//!   │                              │                              │
//!   │── P2pReq {peer=B, token,     │                              │
//!   │           tunnel_name} ─────>│                              │
//!   │                              │── P2pInfo {token, tunnel_name,│
//!   │                              │     responder=true} ────────>│
//!   │<─ P2pInfo {token} ──────────│                              │
//!   │── P2pAddr {token, cands_A} ─>│                              │
//!   │                              │<─ P2pAddr {token, cands_B} ──│
//!   │<─ P2pReady {tunnel_name} ────│── P2pReady {tunnel_name,     │
//!   │                              │     responder=true} ────────>│
//!   │                              │                              │
//!   │  (UDP hole-punch / TCP connect — no more server involvement)
//! ```
//!
//! # Authorization (#7)
//!
//! The broker is not the authorization point — it cannot know
//! whether B wants A's direct connection. That decision is B's:
//! the responder copy of `P2pInfo`/`P2pReady` carries the tunnel
//! name and `responder=true`, and a `p2p-v3` client refuses unless
//! that tunnel is marked `p2p = { service = true }` in its config.
//! What the broker does enforce, so a crafted `P2pReq` cannot be
//! used to probe or flood other sessions:
//!
//! - both sessions must have advertised `p2p-v3` (an old client
//!   has no opt-in check and is never paired);
//! - no self-pairing, no duplicate broker token;
//! - field limits: token ≤ 64 chars of `[A-Za-z0-9_-]`, tunnel
//!   name under the usual tunnel-name rule, ≤ 16 candidates and
//!   every candidate a parseable socket address;
//! - a per-initiator request rate limit and pending caps
//!   (per session, counting both roles, and global);
//! - error strings never echo the token, tunnel name, or session
//!   id back into logs.
//!
//! Pending requests expire after [`BROKER_TTL`] if the peer does not
//! respond. A background task evicts them on a timer; requests also
//! evict opportunistically.

use crate::control::validate::valid_tunnel_name;
use crate::control::Control;
use anyhow::{anyhow, Result};
use orbien_core::msg::{Message, P2pAddr, P2pInfo, P2pReady, P2pReq};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// How long a pending P2P request is kept before being garbage-collected.
pub const BROKER_TTL: Duration = Duration::from_secs(30);

/// Broker token cap: at most 64 chars of `[A-Za-z0-9_-]` (a UUID
/// fits). The token is a correlation id, never a secret.
const MAX_TOKEN_LEN: usize = 64;
/// Candidate addresses per `P2pAddr` (#7). Each one becomes a
/// punch target on the peer, so the list is short.
const MAX_CANDIDATES: usize = 16;
/// Pending handshakes one session may be part of, in either role.
/// Counts the responder side too, so a victim cannot be flooded
/// with pairings it never asked for.
const MAX_PENDING_PER_SESSION: usize = 4;
/// Pending handshakes across all sessions.
const MAX_PENDING_GLOBAL: usize = 256;
/// `P2pReq` rate limit per initiator session.
const MAX_REQS_PER_WINDOW: usize = 10;
const RATE_WINDOW: Duration = Duration::from_secs(60);
/// How often the background task evicts expired pending pairs.
const EVICT_INTERVAL: Duration = Duration::from_secs(10);

/// State kept for one half of an in-progress P2P handshake.
struct PendingHalf {
    control: Arc<Control>,
    observed_addr: SocketAddr,
    candidates: Option<String>,
    created_at: Instant,
}

/// A pair of halves — initiator + responder — keyed by the shared broker token.
struct PendingPair {
    initiator: PendingHalf,
    responder: PendingHalf,
    /// Tunnel name supplied by the initiator in `P2pReq`; echoed to
    /// the responder in `P2pInfo` and to both sides in `P2pReady`
    /// so the responder can check its per-tunnel P2P opt-in (#7).
    tunnel_name: String,
}

#[derive(Default)]
struct BrokerState {
    pending: HashMap<String, PendingPair>,
    /// Recent `P2pReq` instants per initiator session, for the
    /// rate limit. Pruned on every request; empty deques removed.
    req_times: HashMap<String, VecDeque<Instant>>,
}

impl BrokerState {
    fn evict_stale(&mut self) {
        let before = self.pending.len();
        self.pending
            .retain(|_, pair| pair.initiator.created_at.elapsed() < BROKER_TTL);
        let evicted = before - self.pending.len();
        if evicted > 0 {
            tracing::debug!(evicted, "evicted stale P2P broker entries");
        }
    }

    fn pending_for(&self, session_id: &str) -> usize {
        self.pending
            .values()
            .filter(|pair| {
                pair.initiator.control.session_id() == session_id
                    || pair.responder.control.session_id() == session_id
            })
            .count()
    }
}

/// Shared broker state, protected by a single `Mutex`.
pub struct P2pBroker {
    state: Mutex<BrokerState>,
}

impl P2pBroker {
    pub fn new() -> Arc<Self> {
        let broker = Arc::new(Self {
            state: Mutex::new(BrokerState::default()),
        });
        // Timed eviction (#7): pending pairs must expire even if no
        // new request ever arrives to trigger the opportunistic
        // sweep. Weak reference: the task ends with the broker.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&broker);
            handle.spawn(async move {
                loop {
                    tokio::time::sleep(EVICT_INTERVAL).await;
                    let Some(broker) = weak.upgrade() else {
                        break;
                    };
                    broker.state.lock().await.evict_stale();
                }
            });
        }
        broker
    }

    // ── Step 1: initiator sends P2pReq ────────────────────────────────────────

    pub async fn handle_req(
        &self,
        req: P2pReq,
        initiator_ctrl: Arc<Control>,
        initiator_peer: SocketAddr,
        responder_ctrl: Arc<Control>,
    ) -> Result<()> {
        // Field limits first, before any state is touched. Error
        // strings are fixed: the token/name are attacker-chosen
        // and must not reach the log unescaped (#7).
        if !valid_p2p_token(&req.token) {
            return Err(anyhow!("P2pReq: invalid token"));
        }
        if !valid_tunnel_name(&req.tunnel_name) {
            return Err(anyhow!("P2pReq: invalid tunnel name"));
        }
        if initiator_ctrl.session_id() == responder_ctrl.session_id() {
            return Err(anyhow!("P2pReq: cannot pair a session with itself"));
        }
        // Capability gate (#7): an old client has no per-tunnel
        // opt-in check and would attach the punch to any tunnel's
        // backend. Never pair one, in either role. The error does
        // not say which side lacks the capability.
        if !initiator_ctrl.supports_p2p() || !responder_ctrl.supports_p2p() {
            return Err(anyhow!("P2pReq: peer does not support p2p-v3"));
        }

        let token = req.token.clone();
        let tunnel_name = req.tunnel_name.clone();
        let responder_addr = responder_ctrl.peer_addr();

        // Build both messages before taking the lock. Only the
        // responder copy names the tunnel and flags the role: it
        // is the side that must authorize (#7).
        let info_to_responder = Message::P2pInfo(P2pInfo {
            token: token.clone(),
            peer_addr: initiator_peer.to_string(),
            error: String::new(),
            tunnel_name: tunnel_name.clone(),
            responder: true,
        });
        let info_to_initiator = Message::P2pInfo(P2pInfo {
            token: token.clone(),
            peer_addr: responder_addr.to_string(),
            error: String::new(),
            tunnel_name: String::new(),
            responder: false,
        });

        // Rate limit, caps, duplicate check and insert are one
        // critical section, so concurrent requests cannot race
        // past any of them.
        {
            let mut state = self.state.lock().await;
            state.evict_stale();

            let now = Instant::now();
            {
                let times = state
                    .req_times
                    .entry(initiator_ctrl.session_id().to_string())
                    .or_default();
                while times
                    .front()
                    .is_some_and(|t| now.duration_since(*t) >= RATE_WINDOW)
                {
                    times.pop_front();
                }
                if times.len() >= MAX_REQS_PER_WINDOW {
                    return Err(anyhow!("P2pReq: rate limit exceeded"));
                }
            }
            if state.pending.contains_key(&token) {
                return Err(anyhow!("P2pReq: token already in use"));
            }
            if state.pending.len() >= MAX_PENDING_GLOBAL {
                return Err(anyhow!("P2pReq: too many pending handshakes"));
            }
            if state.pending_for(initiator_ctrl.session_id()) >= MAX_PENDING_PER_SESSION
                || state.pending_for(responder_ctrl.session_id()) >= MAX_PENDING_PER_SESSION
            {
                return Err(anyhow!("P2pReq: too many pending handshakes for session"));
            }
            state
                .req_times
                .entry(initiator_ctrl.session_id().to_string())
                .or_default()
                .push_back(now);
            state.pending.insert(
                token.clone(),
                PendingPair {
                    initiator: PendingHalf {
                        control: Arc::clone(&initiator_ctrl),
                        observed_addr: initiator_peer,
                        candidates: None,
                        created_at: now,
                    },
                    responder: PendingHalf {
                        control: Arc::clone(&responder_ctrl),
                        observed_addr: responder_addr,
                        candidates: None,
                        created_at: now,
                    },
                    tunnel_name,
                },
            );
        } // lock released here — I/O below does NOT hold the mutex

        // If either send fails the pairing is dead; drop the
        // pending entry instead of leaving it to the TTL.
        let send = async {
            responder_ctrl
                .send_p2p_msg(info_to_responder)
                .await
                .map_err(|e| anyhow!("send P2pInfo to responder: {e}"))?;
            initiator_ctrl
                .send_p2p_msg(info_to_initiator)
                .await
                .map_err(|e| anyhow!("send P2pInfo to initiator: {e}"))?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if send.is_err() {
            self.state.lock().await.pending.remove(&token);
        }
        send
    }

    // ── Step 2: a client sends P2pAddr ────────────────────────────────────────

    pub async fn handle_addr(&self, addr_msg: P2pAddr, from_session_id: &str) -> Result<()> {
        if !valid_p2p_token(&addr_msg.token) {
            return Err(anyhow!("P2pAddr: invalid token"));
        }
        if !valid_candidates(&addr_msg.candidates) {
            return Err(anyhow!("P2pAddr: invalid candidates"));
        }
        let token = addr_msg.token.clone();

        // --- critical section: read/update map state only, no I/O ---
        let ready_pair: Option<(Arc<Control>, Arc<Control>, P2pReady)> = {
            let mut state = self.state.lock().await;
            state.evict_stale();

            let pair = state
                .pending
                .get_mut(&token)
                .ok_or_else(|| anyhow!("P2pAddr: unknown token"))?;

            if pair.initiator.control.session_id() == from_session_id {
                pair.initiator.candidates = Some(addr_msg.candidates.clone());
            } else if pair.responder.control.session_id() == from_session_id {
                pair.responder.candidates = Some(addr_msg.candidates.clone());
            } else {
                return Err(anyhow!("P2pAddr: session is not part of this handshake"));
            }

            let both_ready =
                pair.initiator.candidates.is_some() && pair.responder.candidates.is_some();

            if both_ready {
                let pair = state.pending.remove(&token).unwrap();
                let ready = P2pReady {
                    token: token.clone(),
                    initiator_candidates: pair.initiator.candidates.unwrap_or_default(),
                    responder_candidates: pair.responder.candidates.unwrap_or_default(),
                    initiator_observed_addr: pair.initiator.observed_addr.to_string(),
                    responder_observed_addr: pair.responder.observed_addr.to_string(),
                    tunnel_name: pair.tunnel_name,
                    responder: false,
                    fec: pair.initiator.control.supports_p2p_fec()
                        && pair.responder.control.supports_p2p_fec(),
                    obfs: pair.initiator.control.supports_p2p_obfs()
                        && pair.responder.control.supports_p2p_obfs(),
                };
                Some((pair.initiator.control, pair.responder.control, ready))
            } else {
                None
            }
        }; // lock released here

        // --- I/O outside the lock ---
        if let Some((initiator_ctrl, responder_ctrl, ready)) = ready_pair {
            let mut ready_responder = ready.clone();
            ready_responder.responder = true;
            let (ri, rr) = tokio::join!(
                initiator_ctrl.send_p2p_msg(Message::P2pReady(ready)),
                responder_ctrl.send_p2p_msg(Message::P2pReady(ready_responder)),
            );
            if let Err(e) = ri {
                tracing::warn!(error = %e, "P2pReady send to initiator failed");
            }
            if let Err(e) = rr {
                tracing::warn!(error = %e, "P2pReady send to responder failed");
            }
        }

        Ok(())
    }

    /// Number of pending (incomplete) P2P handshakes — for observability.
    #[allow(dead_code)]
    pub async fn pending_count(&self) -> usize {
        self.state.lock().await.pending.len()
    }
}

impl Default for P2pBroker {
    fn default() -> Self {
        Self {
            state: Mutex::new(BrokerState::default()),
        }
    }
}

/// Broker token rule (#7): 1..=64 chars of `[A-Za-z0-9_-]`. A
/// fixed charset keeps the token safe to correlate in logs and
/// rules out log-injection through it.
fn valid_p2p_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Candidate list rule (#7): at most [`MAX_CANDIDATES`]
/// comma-separated socket addresses, every one parseable. An
/// empty list is allowed (a client with no candidates yet still
/// completes the handshake and falls back to relay).
fn valid_candidates(candidates: &str) -> bool {
    if candidates.trim().is_empty() {
        return true;
    }
    let parts: Vec<&str> = candidates.split(',').collect();
    parts.len() <= MAX_CANDIDATES && parts.iter().all(|c| c.trim().parse::<SocketAddr>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::test_control;
    use orbien_core::msg::{self, CAPABILITY_P2P_V3};
    use tokio::io::DuplexStream;

    fn p2p_control(session_id: &str) -> (Arc<Control>, DuplexStream) {
        let (mut control, peer) = test_control(session_id);
        Arc::get_mut(&mut control)
            .expect("fresh control is uniquely owned")
            .set_capabilities(vec![CAPABILITY_P2P_V3.to_string()]);
        (control, peer)
    }

    fn req(token: &str, tunnel_name: &str) -> P2pReq {
        P2pReq {
            peer_session_id: "responder".into(),
            token: token.into(),
            preferred_local_port: 0,
            tunnel_name: tunnel_name.into(),
        }
    }

    fn peer() -> SocketAddr {
        "203.0.113.1:5000".parse().unwrap()
    }

    #[tokio::test]
    async fn broker_ttl_constant_is_reasonable() {
        assert!(BROKER_TTL.as_secs() >= 10, "TTL too short");
        assert!(BROKER_TTL.as_secs() <= 120, "TTL too long");
    }

    #[tokio::test]
    async fn pending_count_starts_at_zero() {
        let broker = P2pBroker::new();
        assert_eq!(broker.pending_count().await, 0);
    }

    #[test]
    fn token_and_candidate_rules() {
        assert!(valid_p2p_token("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!valid_p2p_token(""));
        assert!(!valid_p2p_token(&"a".repeat(65)));
        assert!(!valid_p2p_token("tok en"));
        assert!(!valid_p2p_token("tok\nen"));
        assert!(valid_candidates(""));
        assert!(valid_candidates("127.0.0.1:1, [::1]:2"));
        assert!(!valid_candidates("not-an-addr"));
        assert!(!valid_candidates("127.0.0.1:1,"));
        let many = (0..17)
            .map(|i| format!("127.0.0.1:{}", 1000 + i))
            .collect::<Vec<_>>()
            .join(",");
        assert!(!valid_candidates(&many));
    }

    /// The happy path still works, and only the responder copy of
    /// P2pInfo/P2pReady carries the tunnel name + role flag (#7).
    #[tokio::test]
    async fn pairing_marks_responder_copy() {
        let broker = P2pBroker::new();
        let (initiator, mut init_peer) = p2p_control("initiator");
        let (responder, mut resp_peer) = p2p_control("responder");

        broker
            .handle_req(req("tok-1", "web"), initiator, peer(), responder)
            .await
            .unwrap();
        assert_eq!(broker.pending_count().await, 1);

        match msg::read_msg(&mut resp_peer).await.unwrap() {
            Message::P2pInfo(info) => {
                assert!(info.responder);
                assert_eq!(info.tunnel_name, "web");
            }
            other => panic!("expected P2pInfo, got {other:?}"),
        }
        match msg::read_msg(&mut init_peer).await.unwrap() {
            Message::P2pInfo(info) => {
                assert!(!info.responder);
                assert!(info.tunnel_name.is_empty());
            }
            other => panic!("expected P2pInfo, got {other:?}"),
        }

        broker
            .handle_addr(
                P2pAddr {
                    token: "tok-1".into(),
                    candidates: "127.0.0.1:40001".into(),
                },
                "initiator",
            )
            .await
            .unwrap();
        broker
            .handle_addr(
                P2pAddr {
                    token: "tok-1".into(),
                    candidates: "127.0.0.1:40002".into(),
                },
                "responder",
            )
            .await
            .unwrap();
        assert_eq!(broker.pending_count().await, 0);

        match msg::read_msg(&mut resp_peer).await.unwrap() {
            Message::P2pReady(ready) => {
                assert!(ready.responder);
                assert_eq!(ready.tunnel_name, "web");
            }
            other => panic!("expected P2pReady, got {other:?}"),
        }
        match msg::read_msg(&mut init_peer).await.unwrap() {
            Message::P2pReady(ready) => assert!(!ready.responder),
            other => panic!("expected P2pReady, got {other:?}"),
        }
    }

    /// #7: a session that never advertised p2p-v3 (old client, no
    /// opt-in check) is never paired, in either role, and nothing
    /// is sent to it.
    #[tokio::test]
    async fn capability_gate_refuses_old_client() {
        let broker = P2pBroker::new();
        let (initiator, _init_peer) = p2p_control("initiator");
        let (old_responder, mut old_peer) = test_control("responder");
        let err = broker
            .handle_req(req("tok-1", "web"), initiator, peer(), old_responder)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("p2p-v3"), "{err}");
        assert_eq!(broker.pending_count().await, 0);
        // Nothing was written to the old client (a timeout, or an
        // immediate EOF from the un-run test control, both mean
        // zero bytes arrived).
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(
            Duration::from_millis(50),
            tokio::io::AsyncReadExt::read(&mut old_peer, &mut buf),
        )
        .await;
        assert!(
            matches!(read, Err(_)) || matches!(read, Ok(Ok(0))),
            "old client must receive nothing, got {read:?}"
        );
    }

    #[tokio::test]
    async fn duplicate_token_and_self_request_rejected() {
        let broker = P2pBroker::new();
        let (initiator, _ip) = p2p_control("initiator");
        let (responder, _rp) = p2p_control("responder");
        broker
            .handle_req(
                req("tok-1", "web"),
                Arc::clone(&initiator),
                peer(),
                Arc::clone(&responder),
            )
            .await
            .unwrap();
        // Same token again: rejected, original pairing untouched.
        let err = broker
            .handle_req(
                req("tok-1", "web"),
                Arc::clone(&initiator),
                peer(),
                Arc::clone(&responder),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already in use"), "{err}");
        assert_eq!(broker.pending_count().await, 1);
        // Self-pairing.
        let err = broker
            .handle_req(
                req("tok-2", "web"),
                Arc::clone(&initiator),
                peer(),
                initiator,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("itself"), "{err}");
    }

    #[tokio::test]
    async fn field_limits_rejected_before_state() {
        let broker = P2pBroker::new();
        let (initiator, _ip) = p2p_control("initiator");
        let (responder, _rp) = p2p_control("responder");
        for bad in [
            req("bad token!", "web"),
            req("", "web"),
            req("tok-1", ""),
            req("tok-1", "bad/name"),
            req(&"a".repeat(65), "web"),
        ] {
            assert!(
                broker
                    .handle_req(bad, Arc::clone(&initiator), peer(), Arc::clone(&responder))
                    .await
                    .is_err(),
                "invalid P2pReq must be rejected"
            );
        }
        assert_eq!(broker.pending_count().await, 0);
        // P2pAddr field limits.
        assert!(broker
            .handle_addr(
                P2pAddr {
                    token: "tok-1".into(),
                    candidates: "evil".into(),
                },
                "initiator",
            )
            .await
            .is_err());
    }

    /// #7: pending caps count both roles, so one initiator cannot
    /// flood a victim responder with pairings.
    #[tokio::test]
    async fn pending_cap_counts_responder_side() {
        let broker = P2pBroker::new();
        let (responder, _rp) = p2p_control("responder");
        let mut keep = Vec::new();
        for i in 0..MAX_PENDING_PER_SESSION {
            let (initiator, ip) = p2p_control(&format!("initiator-{i}"));
            keep.push(ip);
            broker
                .handle_req(
                    req(&format!("tok-{i}"), "web"),
                    initiator,
                    peer(),
                    Arc::clone(&responder),
                )
                .await
                .unwrap();
        }
        let (initiator, _ip) = p2p_control("initiator-x");
        let err = broker
            .handle_req(req("tok-x", "web"), initiator, peer(), responder)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("too many pending"), "{err}");
    }

    /// #7: the per-initiator rate limit trips even when each
    /// request completes (pending cap never reached).
    #[tokio::test]
    async fn req_rate_limit_trips() {
        let broker = P2pBroker::new();
        let (initiator, _ip) = p2p_control("initiator");
        let (responder, _rp) = p2p_control("responder");
        for i in 0..MAX_REQS_PER_WINDOW {
            let token = format!("tok-{i}");
            broker
                .handle_req(
                    req(&token, "web"),
                    Arc::clone(&initiator),
                    peer(),
                    Arc::clone(&responder),
                )
                .await
                .unwrap();
            // Complete the handshake so the pending cap stays clear.
            for sid in ["initiator", "responder"] {
                broker
                    .handle_addr(
                        P2pAddr {
                            token: token.clone(),
                            candidates: String::new(),
                        },
                        sid,
                    )
                    .await
                    .unwrap();
            }
        }
        let err = broker
            .handle_req(req("tok-over", "web"), initiator, peer(), responder)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rate limit"), "{err}");
    }
}
