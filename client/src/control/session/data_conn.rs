use super::*;

/// Burst above `pool_count` the client tolerates for simultaneous
/// `ReqDataConn` handling (#13). Mirrors the server's default
/// `limits.maxOutstandingDataConns`; the server enforces its own
/// configured cap too, this is the client-side backstop.
///
/// #64: this caps data connections *being established*, not data
/// connections in existence. Before, the counter covered the
/// whole join lifetime, so the default pool_count=1 locked the
/// session to 9 concurrent visitors no matter how idle they
/// were (yamux capacity 256, 3.5% utilised).
pub(super) const DATA_CONN_BURST: usize = 32;

/// Hard cap on data connections in existence per session (#64):
/// pooled idle + visitor-held. The establishment cap alone
/// would let a buggy or hostile server accumulate unbounded
/// join tasks by completing establishments one after another;
/// in yamux mode the stream cap (256 by default) binds first,
/// this is the backstop for non-mux transports and raised
/// stream caps. At ~41 KiB idle per connection this is ~42 MiB
/// worst case, reached only under a genuine visitor flood.
pub(super) const MAX_DATA_CONNS: usize = 1024;

/// Outcome of admitting one `ReqDataConn` (#64).
pub(super) enum DataConnAdmission {
    Admit,
    /// Refuse with this machine-readable reason tag, sent to the
    /// server in `ReqDataConnReject` when it negotiated
    /// `data-conn-reject-v1`.
    Reject(&'static str),
}

/// Admit one data connection against the establishment cap and
/// the total cap (#64), claiming both slots atomically enough
/// for counters (fetch_add, roll back on refusal). The
/// establishment slot is released by [`EstablishmentGuard`]
/// when `StartDataConn` arrives; the total slot is released
/// when the data task ends.
pub(super) fn admit_data_conn(
    establishing: &AtomicUsize,
    total: &AtomicUsize,
    establishment_cap: usize,
    total_cap: usize,
) -> DataConnAdmission {
    if total.fetch_add(1, Ordering::SeqCst) >= total_cap {
        total.fetch_sub(1, Ordering::SeqCst);
        return DataConnAdmission::Reject("total_cap");
    }
    if establishing.fetch_add(1, Ordering::SeqCst) >= establishment_cap {
        establishing.fetch_sub(1, Ordering::SeqCst);
        total.fetch_sub(1, Ordering::SeqCst);
        return DataConnAdmission::Reject("establishment_cap");
    }
    DataConnAdmission::Admit
}

/// RAII release of one establishment slot (#64). Dropped when
/// `StartDataConn` arrives (establishment done, join begins) or
/// on any establishment failure/cancellation.
struct EstablishmentGuard(Arc<AtomicUsize>);

impl Drop for EstablishmentGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Control {
    pub(super) async fn handle_req_data_conn(self: Arc<Self>) -> Result<()> {
        // #64: the establishment slot claimed at ReqDataConn is
        // released when StartDataConn arrives (explicit drop
        // below) or on any failure/cancellation (guard drop).
        // The join that follows counts only against the total.
        let establishing = EstablishmentGuard(Arc::clone(&self.data_conns_establishing));
        let mut data = self.connector.open().await?;

        // #12: announce the stream with an empty Hello, then read the
        // server's Challenge. The NewDataConn proof is bound to this
        // stream's fresh nonce, not a client-chosen timestamp, so a
        // captured proof cannot be replayed on another connection. The
        // Hello must come first (see start(): lazily-opened streams
        // are only announced by a write).
        msg::write_msg(&mut data, &Message::Hello(msg::Hello::default())).await?;
        let challenge = read_challenge(&mut data).await?;

        // #11: prove this data connection belongs to this session.
        let proof = if self.session_secret.is_empty() {
            String::new()
        } else {
            auth::compute_session_proof_nonce(
                &self.session_secret,
                "data-conn",
                &self.session_id,
                &challenge.nonce,
            )
        };
        msg::write_msg(
            &mut data,
            &Message::NewDataConn(NewDataConn {
                session_id: self.session_id.clone(),
                proof,
            }),
        )
        .await?;

        let start = tokio::select! {
            _ = self.cancel.cancelled() => {
                return Ok(());
            }
            msg = msg::read_msg(&mut data) => {
                match msg? {
                    Message::StartDataConn(s) => s,
                    other => {
                        return Err(anyhow!("expected StartDataConn, got {}", other.type_byte()))
                    }
                }
            }
        };

        // Establishment is done either way once StartDataConn
        // arrived; the join below must not hold the slot (#64).
        drop(establishing);
        if !start.error.is_empty() {
            return Err(anyhow!("StartDataConn error: {}", start.error));
        }

        self.tunnels.handle_data_conn(&start, data).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #64: held connections must not count against the
    /// establishment cap. Before, the counter covered the whole
    /// join lifetime, so with pool_count=1 the 10th concurrent
    /// visitor was refused no matter how idle the other 9 were.
    #[test]
    fn held_connections_do_not_block_new_establishments() {
        let establishing = AtomicUsize::new(0);
        let total = AtomicUsize::new(0);
        // 100 visitors establish one after another and stay held:
        // each establishment slot is released at StartDataConn,
        // only the total grows.
        for _ in 0..100 {
            assert!(matches!(
                admit_data_conn(&establishing, &total, 9, MAX_DATA_CONNS),
                DataConnAdmission::Admit
            ));
            establishing.fetch_sub(1, Ordering::SeqCst);
        }
        assert_eq!(total.load(Ordering::SeqCst), 100);
        assert_eq!(establishing.load(Ordering::SeqCst), 0);
    }

    /// #64: the establishment cap still bounds simultaneous
    /// connection attempts, and a refusal claims no slots.
    #[test]
    fn establishment_cap_refuses_and_rolls_back() {
        let establishing = AtomicUsize::new(9);
        let total = AtomicUsize::new(9);
        assert!(matches!(
            admit_data_conn(&establishing, &total, 9, MAX_DATA_CONNS),
            DataConnAdmission::Reject("establishment_cap")
        ));
        assert_eq!(establishing.load(Ordering::SeqCst), 9);
        assert_eq!(
            total.load(Ordering::SeqCst),
            9,
            "refusal must not leak the total slot"
        );
    }

    /// #64: the total cap is the backstop against unbounded join
    /// tasks, and its refusal also claims nothing.
    #[test]
    fn total_cap_refuses_and_rolls_back() {
        let establishing = AtomicUsize::new(0);
        let total = AtomicUsize::new(MAX_DATA_CONNS);
        assert!(matches!(
            admit_data_conn(&establishing, &total, 9, MAX_DATA_CONNS),
            DataConnAdmission::Reject("total_cap")
        ));
        assert_eq!(establishing.load(Ordering::SeqCst), 0);
        assert_eq!(total.load(Ordering::SeqCst), MAX_DATA_CONNS);
    }

    /// #64: the establishment guard releases exactly one slot on
    /// drop (StartDataConn arrival, failure, or cancellation).
    #[test]
    fn establishment_guard_releases_on_drop() {
        let counter = Arc::new(AtomicUsize::new(1));
        drop(EstablishmentGuard(Arc::clone(&counter)));
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }
}
