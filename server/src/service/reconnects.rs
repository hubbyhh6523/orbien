//! Reconnect history (#4, slice 2): the server records one event per
//! ended control session — when it ended, why, how long the previous
//! connection lasted, and the client's own reconnect attempt count.
//!
//! Events are recorded by the server, not trusted from the client: the
//! reason comes from what the server observed (heartbeat watchdog,
//! dashboard kick, a new login replacing a live session, or the client
//! closing the connection), and only the attempt count comes from the
//! client's `Login`. A session that never ends (server restart) leaves
//! no event; history is in-memory and lost on restart, like the offline
//! client records.
//!
//! Bounds: last [`MAX_RECONNECT_EVENTS`] events per client, at most
//! [`super::MAX_TRACKED_CLIENTS`] tracked clients, entries expire
//! [`super::OFFLINE_TTL`] after their last event. Cleanup happens on
//! insert; there is no background task (same pattern as `record_offline`).

use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

/// Last N events kept per client. Older events are dropped; the
/// per-client total counter keeps counting past the cap.
pub(crate) const MAX_RECONNECT_EVENTS: usize = 100;

/// Why the previous connection ended, as observed by the server.
/// Serialized as the lowercase reason code the dashboard shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectReason {
    /// A new login with a valid resume proof took over this live session.
    Replaced,
    /// The heartbeat watchdog fired (no ping within the timeout).
    HeartbeatTimeout,
    /// The server ended the session: a dashboard kick, or the session
    /// was dropped for sending too many unexpected messages. Both are
    /// server-initiated terminations, so they share this bucket.
    Kicked,
    /// The client closed the connection (or the read loop errored);
    /// nothing else was noted about the session.
    ClosedByClient,
}

/// One reconnect event, as returned by
/// `GET /api/v1/clients/:id/reconnects` (newest first).
#[derive(Debug, Clone, Serialize)]
pub struct ReconnectEvent {
    /// RFC 3339 (UTC) timestamp when the previous connection ended.
    pub at: String,
    /// Why it ended.
    pub reason: ReconnectReason,
    /// How long the previous connection lasted, in seconds.
    #[serde(rename = "prevDurationSecs")]
    pub prev_duration_secs: u64,
    /// The client's own reconnect attempt count from its `Login`
    /// (0 on the first login of that client process).
    pub attempt: u32,
}

struct ClientHistory {
    /// Total reconnects ever recorded for this client (uncapped; the
    /// dashboard badge shows this, the list shows the last 100).
    total: u64,
    events: VecDeque<ReconnectEvent>,
    /// Unix seconds of the newest event; drives TTL expiry.
    last_event_unix: i64,
}

/// Per-client reconnect history, keyed by session id.
pub(crate) struct ReconnectHistory {
    clients: HashMap<String, ClientHistory>,
}

impl ReconnectHistory {
    pub(crate) fn new() -> Self {
        Self {
            clients: HashMap::new(),
        }
    }

    /// Record one ended session. `at` is when it ended; the event's
    /// display timestamp is formatted here, once.
    pub(crate) fn record(
        &mut self,
        session_id: &str,
        at: SystemTime,
        reason: ReconnectReason,
        prev_duration_secs: u64,
        attempt: u32,
    ) {
        let now_unix = at
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        // #4: expire entries older than the offline-record TTL and cap
        // the tracked clients at the same limit as the offline table,
        // so the two stay in step.
        self.clients.retain(|_, h| {
            now_unix.saturating_sub(h.last_event_unix) < super::OFFLINE_TTL.as_secs() as i64
        });
        if self.clients.len() >= super::MAX_TRACKED_CLIENTS
            && !self.clients.contains_key(session_id)
        {
            if let Some(oldest) = self
                .clients
                .iter()
                .min_by_key(|(_, h)| h.last_event_unix)
                .map(|(k, _)| k.clone())
            {
                self.clients.remove(&oldest);
            }
        }
        let entry = self
            .clients
            .entry(session_id.to_string())
            .or_insert(ClientHistory {
                total: 0,
                events: VecDeque::new(),
                last_event_unix: now_unix,
            });
        entry.total += 1;
        entry.last_event_unix = now_unix;
        entry.events.push_front(ReconnectEvent {
            at: chrono::DateTime::<chrono::Utc>::from(at).to_rfc3339(),
            reason,
            prev_duration_secs,
            attempt,
        });
        while entry.events.len() > MAX_RECONNECT_EVENTS {
            entry.events.pop_back();
        }
    }

    /// (total reconnects, events newest first) for one client.
    /// `None` when this client has no recorded reconnects.
    pub(crate) fn events(&self, session_id: &str) -> Option<(u64, Vec<ReconnectEvent>)> {
        self.clients
            .get(session_id)
            .map(|h| (h.total, h.events.iter().cloned().collect()))
    }

    /// Total reconnects per client, for the dashboard badge.
    pub(crate) fn totals(&self) -> HashMap<String, u64> {
        self.clients
            .iter()
            .map(|(id, h)| (id.clone(), h.total))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn tracked_clients(&self) -> usize {
        self.clients.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn per_client_cap_keeps_newest_100() {
        let mut h = ReconnectHistory::new();
        for i in 0..150 {
            h.record(
                "s1",
                at(1000 + i),
                ReconnectReason::ClosedByClient,
                i,
                i as u32,
            );
        }
        let (total, events) = h.events("s1").expect("history");
        assert_eq!(total, 150, "total keeps counting past the cap");
        assert_eq!(events.len(), MAX_RECONNECT_EVENTS);
        assert_eq!(events[0].prev_duration_secs, 149, "newest first");
        assert_eq!(events[99].prev_duration_secs, 50, "oldest kept is #50");
        assert!(h.events("unknown").is_none());
    }

    #[test]
    fn global_cap_and_ttl() {
        let mut h = ReconnectHistory::new();
        // A stale entry (25h old) must expire on the next insert.
        h.record("stale", at(1000), ReconnectReason::Kicked, 1, 0);
        for i in 0..(super::super::MAX_TRACKED_CLIENTS + 1) {
            h.record(
                &format!("s{i:04}"),
                at(100_000 + i as u64),
                ReconnectReason::Replaced,
                1,
                0,
            );
        }
        assert_eq!(h.tracked_clients(), super::super::MAX_TRACKED_CLIENTS);
        assert!(h.events("stale").is_none(), "expired entry must be gone");
        assert!(
            h.events("s0000").is_none(),
            "oldest entry must be dropped at the cap"
        );
        assert!(h
            .events(&format!("s{:04}", super::super::MAX_TRACKED_CLIENTS))
            .is_some());
    }

    #[test]
    fn reason_serializes_to_issue_codes() {
        let ev = ReconnectEvent {
            at: "2026-12-05T00:00:00+00:00".into(),
            reason: ReconnectReason::HeartbeatTimeout,
            prev_duration_secs: 90,
            attempt: 3,
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(json.contains("\"heartbeat_timeout\""), "{json}");
        assert!(json.contains("\"prevDurationSecs\":90"), "{json}");
        assert!(json.contains("\"attempt\":3"), "{json}");
    }
}
