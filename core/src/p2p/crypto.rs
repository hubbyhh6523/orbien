//! Direct-path encryption for P2P tunnels (#7 slice 3).
//!
//! The punched UDP/KCP channel carries a Noise `NNpsk0`
//! handshake (`25519_ChaChaPoly_SHA256`, via `snow`) before any
//! mux frame: both sides prove possession of the shared
//! `secretKey` (PSK authentication) and derive ephemeral session
//! keys (forward secrecy — a later key leak does not decrypt a
//! recorded session). The tunnel name is bound into the Noise
//! prologue, so a handshake captured or relayed for one tunnel
//! cannot be replayed against another tunnel that happens to
//! share the key.
//!
//! There is no plaintext mode and no downgrade: a peer that
//! speaks the slice-2 plaintext hello, presents the wrong key,
//! or tampers with a handshake/transport message fails the
//! handshake or the AEAD check and the channel is torn down
//! before any application byte crosses. A server that
//! substitutes candidates (malicious or buggy broker) can at
//! most pair a client with an endpoint that does not know the
//! key; the traffic stays unreadable and unmodifiable.
//!
//! Transport records are length-prefixed by the caller; each
//! record is one Noise transport message (ChaChaPoly, 16-byte
//! tag, 64-bit nonce counter per direction managed by `snow`).
//! Nonce exhaustion needs 2^64 records in one direction —
//! unreachable for a channel that also dies on 15s of silence
//! and re-negotiates — so no rekey dance is implemented;
//! `snow` errors rather than reusing a nonce if it ever got
//! there, which tears the channel down (fail-closed).

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use snow::{Builder, HandshakeState, TransportState};

const PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";

/// Largest plaintext chunk in one transport record. Well under
/// the Noise 65535-byte message cap (tag included), so a mux
/// frame (≤64KiB payload + 9-byte header) spans a few records.
pub const MAX_RECORD_PLAINTEXT: usize = 16 * 1024;
/// AEAD tag overhead per record.
pub const RECORD_TAG_LEN: usize = 16;
/// Largest wire record (plaintext chunk + tag).
pub const MAX_RECORD_LEN: usize = MAX_RECORD_PLAINTEXT + RECORD_TAG_LEN;

/// Parse a configured `secretKey`: base64 (standard alphabet,
/// padding optional) encoding of exactly 32 random bytes, e.g.
/// from `openssl rand -base64 32`. A passphrase is deliberately
/// not accepted: the PSK is the only authentication on the
/// direct path, and a human-chosen secret would need a slow KDF
/// and still be guessable offline from a captured handshake.
pub fn parse_secret_key(text: &str) -> Result<[u8; 32]> {
    let text = text.trim();
    if text.is_empty() {
        bail!("secretKey is empty");
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text))
        .map_err(|_| anyhow!("secretKey is not valid base64"))?;
    let key: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
        anyhow!(
            "secretKey must decode to 32 bytes, got {} (generate one with `openssl rand -base64 32`)",
            v.len()
        )
    })?;
    Ok(key)
}

fn prologue(tunnel_name: &str) -> Vec<u8> {
    let mut p = b"orbien-p2p/2\0".to_vec();
    p.extend_from_slice(tunnel_name.as_bytes());
    p
}

/// One side of the NNpsk0 handshake. Two messages:
/// initiator -> responder, responder -> initiator; then both
/// sides call [`P2pHandshake::into_transport`].
pub struct P2pHandshake {
    state: HandshakeState,
}

impl P2pHandshake {
    /// Visitor side.
    pub fn initiator(key: &[u8; 32], tunnel_name: &str) -> Result<Self> {
        let state = Builder::new(PATTERN.parse().map_err(|e| anyhow!("noise pattern: {e}"))?)
            .prologue(&prologue(tunnel_name))
            .map_err(|e| anyhow!("noise prologue: {e}"))?
            .psk(0, key)
            .map_err(|e| anyhow!("noise psk: {e}"))?
            .build_initiator()
            .map_err(|e| anyhow!("noise initiator: {e}"))?;
        Ok(Self { state })
    }

    /// Service side.
    pub fn responder(key: &[u8; 32], tunnel_name: &str) -> Result<Self> {
        let state = Builder::new(PATTERN.parse().map_err(|e| anyhow!("noise pattern: {e}"))?)
            .prologue(&prologue(tunnel_name))
            .map_err(|e| anyhow!("noise prologue: {e}"))?
            .psk(0, key)
            .map_err(|e| anyhow!("noise psk: {e}"))?
            .build_responder()
            .map_err(|e| anyhow!("noise responder: {e}"))?;
        Ok(Self { state })
    }

    /// Produce the next handshake message (empty payload: the
    /// mux hello travels encrypted, after the handshake).
    pub fn write_message(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 1024];
        let n = self
            .state
            .write_message(&[], &mut buf)
            .map_err(|e| anyhow!("noise handshake write: {e}"))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Consume a handshake message. Any error — wrong key,
    /// tampering, wrong tunnel (prologue mismatch), a plaintext
    /// slice-2 hello — is fatal to the channel.
    pub fn read_message(&mut self, msg: &[u8]) -> Result<()> {
        let mut buf = vec![0u8; 1024];
        self.state
            .read_message(msg, &mut buf)
            .map_err(|_| anyhow!("noise handshake failed (wrong secretKey or tampered peer)"))?;
        Ok(())
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    pub fn into_transport(self) -> Result<P2pTransport> {
        let state = self
            .state
            .into_transport_mode()
            .map_err(|e| anyhow!("noise transport: {e}"))?;
        Ok(P2pTransport { state })
    }
}

/// Established transport state: encrypt/decrypt one record at a
/// time. Not `Sync`; the channel wraps it in a mutex (records
/// are small, the lock is never held across an await).
pub struct P2pTransport {
    state: TransportState,
}

impl P2pTransport {
    /// Encrypt one chunk (≤ [`MAX_RECORD_PLAINTEXT`]) into `out`
    /// (resized to chunk + tag).
    pub fn encrypt(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if plaintext.len() > MAX_RECORD_PLAINTEXT {
            bail!("record plaintext too large: {}", plaintext.len());
        }
        out.resize(plaintext.len() + RECORD_TAG_LEN, 0);
        let n = self
            .state
            .write_message(plaintext, out)
            .map_err(|e| anyhow!("noise encrypt: {e}"))?;
        out.truncate(n);
        Ok(())
    }

    /// Decrypt one wire record into `out`. Authentication
    /// failure (tamper, replay, wrong session) is an error.
    pub fn decrypt(&mut self, record: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if record.len() > MAX_RECORD_LEN {
            bail!("record too large: {}", record.len());
        }
        out.resize(record.len(), 0);
        let n = self
            .state
            .read_message(record, out)
            .map_err(|_| anyhow!("noise decrypt failed (tampered or replayed record)"))?;
        out.truncate(n);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn handshake_pair(
        initiator_key: &[u8; 32],
        responder_key: &[u8; 32],
        initiator_tunnel: &str,
        responder_tunnel: &str,
    ) -> Result<(P2pTransport, P2pTransport)> {
        let mut i = P2pHandshake::initiator(initiator_key, initiator_tunnel)?;
        let mut r = P2pHandshake::responder(responder_key, responder_tunnel)?;
        let m1 = i.write_message()?;
        r.read_message(&m1)?;
        let m2 = r.write_message()?;
        i.read_message(&m2)?;
        assert!(i.is_finished() && r.is_finished());
        Ok((i.into_transport()?, r.into_transport()?))
    }

    #[test]
    fn parse_secret_key_accepts_base64_32_bytes_only() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(key(7));
        assert_eq!(parse_secret_key(&encoded).unwrap(), key(7));
        let no_pad = encoded.trim_end_matches('=');
        assert_eq!(parse_secret_key(no_pad).unwrap(), key(7));
        assert!(parse_secret_key("").is_err());
        assert!(parse_secret_key("not base64!!").is_err());
        // A passphrase is not a key.
        assert!(parse_secret_key("hunter2hunter2hunter2hunter2").is_err());
        let short = base64::engine::general_purpose::STANDARD.encode([1u8; 16]);
        assert!(parse_secret_key(&short).is_err());
    }

    #[test]
    fn handshake_and_transport_roundtrip_both_directions() {
        let (mut i, mut r) = handshake_pair(&key(1), &key(1), "ssh", "ssh").unwrap();
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        for round in 0..3 {
            let msg = format!("hello {round}");
            i.encrypt(msg.as_bytes(), &mut wire).unwrap();
            assert_ne!(&wire[..msg.len()], msg.as_bytes(), "no plaintext on wire");
            r.decrypt(&wire, &mut plain).unwrap();
            assert_eq!(plain, msg.as_bytes());
            r.encrypt(b"ack", &mut wire).unwrap();
            i.decrypt(&wire, &mut plain).unwrap();
            assert_eq!(plain, b"ack");
        }
    }

    #[test]
    fn wrong_key_fails_handshake() {
        // NNpsk0 mixes the PSK into message 1: the responder
        // rejects a wrong-key initiator immediately.
        assert!(handshake_pair(&key(1), &key(2), "ssh", "ssh").is_err());
    }

    #[test]
    fn handshake_is_bound_to_tunnel_name() {
        // Same key, different tunnel: prologue mismatch fails.
        assert!(handshake_pair(&key(1), &key(1), "ssh", "db").is_err());
    }

    #[test]
    fn tampered_handshake_and_record_fail() {
        let mut i = P2pHandshake::initiator(&key(1), "ssh").unwrap();
        let mut r = P2pHandshake::responder(&key(1), "ssh").unwrap();
        let mut m1 = i.write_message().unwrap();
        let last = m1.len() - 1;
        m1[last] ^= 1;
        assert!(r.read_message(&m1).is_err());

        let (mut i, mut r) = handshake_pair(&key(1), &key(1), "ssh", "ssh").unwrap();
        let mut wire = Vec::new();
        i.encrypt(b"data", &mut wire).unwrap();
        let mut tampered = wire.clone();
        tampered[0] ^= 1;
        let mut plain = Vec::new();
        assert!(r.decrypt(&tampered, &mut plain).is_err());
        // Replay of a consumed record also fails (nonce moved on).
        r.decrypt(&wire, &mut plain).unwrap();
        assert!(r.decrypt(&wire, &mut plain).is_err());
    }

    #[test]
    fn plaintext_downgrade_is_rejected() {
        // A slice-2 peer sends its mux hello frame in plaintext;
        // as a handshake message it must not parse.
        let mut r = P2pHandshake::responder(&key(1), "ssh").unwrap();
        let mut hello_frame = Vec::new();
        hello_frame.extend_from_slice(&0u32.to_be_bytes());
        hello_frame.push(0);
        let payload = b"orbien-p2p/1 tcp ssh";
        hello_frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        hello_frame.extend_from_slice(payload);
        assert!(r.read_message(&hello_frame).is_err());
        // And a lone probe byte / zero byte is not a handshake.
        assert!(r.read_message(&[0]).is_err());
    }
}
