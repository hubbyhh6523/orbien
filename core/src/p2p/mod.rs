//! P2P direct-tunnel helpers used by the orbien *client*.
//!
//! The server-side broker lives in `server/src/service/p2p_broker.rs`.
//! This module contains the client-side candidate gathering and
//! hole-punch logic that runs after the server has exchanged
//! addresses via `P2pReady`.

pub mod crypto;
mod hole_punch;
pub mod stun;

pub use hole_punch::{
    bind_punch_sockets, filter_remote_candidates, gather_candidates, parse_candidates, punch,
    MAX_CANDIDATES,
};
pub use stun::{
    query_public_addr, query_public_addr_with_socket, query_public_addrs, StunQueryOptions,
};
