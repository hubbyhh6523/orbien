use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tls_parser::{parse_tls_extensions, parse_tls_handshake_client_hello, SNIType, TlsExtension};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Max bytes buffered while reassembling one ClientHello spread over
/// several TLS records (#9). A ClientHello is a few KiB in practice;
/// 64 KiB is four full records and bounds what a slow peer can make
/// us hold.
const MAX_HELLO_TOTAL: usize = 64 * 1024;

/// Why the SNI could not be read (#9). The caller maps each variant
/// to one fixed failure reason; the raw bytes are never exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniError {
    /// The peer closed the connection (or the read failed) before a
    /// complete ClientHello arrived.
    Closed,
    /// A complete ClientHello arrived but carries no SNI extension.
    MissingSni,
    /// The bytes are not a ClientHello: wrong record type, truncated
    /// or oversized record, unparsable handshake, a ClientHello whose
    /// names are all unusable, or the read timed out.
    InvalidHello,
}

impl std::fmt::Display for SniError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SniError::Closed => write!(f, "connection closed before TLS ClientHello"),
            SniError::MissingSni => write!(f, "TLS ClientHello missing SNI"),
            SniError::InvalidHello => write!(f, "invalid TLS ClientHello"),
        }
    }
}

impl std::error::Error for SniError {}

/// Normalize and validate a server name from a ClientHello (#9):
/// lowercase, strip trailing dots, DNS length limits (label at most
/// 63 bytes, total at most 253), LDH characters only (punycode
/// `xn--` names pass). Returns `None` for an unusable name; the
/// caller then tries the next SNI entry instead of failing the whole
/// lookup on one bad entry.
pub fn normalize_sni_name(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(lower)
}

/// Feed raw bytes to the ClientHello parser (#9). Returns
/// `Ok(Some(name))` once a complete ClientHello with a usable SNI has
/// been seen, `Ok(None)` when more bytes are needed, and `Err` when
/// the bytes cannot become a ClientHello. Never panics and never
/// allocates more than the size cap — the fuzz target feeds it
/// arbitrary input.
pub fn extract_sni_from_client_hello_bytes(buf: &[u8]) -> Result<Option<String>, SniError> {
    let mut pos = 0usize;
    let mut payload: Vec<u8> = Vec::new();
    let mut expected: Option<usize> = None;
    // Reassemble the handshake message from one or more TLS records.
    // A ClientHello split across several records is legal, so records
    // are consumed until the handshake message is complete.
    while expected.is_none_or(|e| payload.len() < e) {
        if buf.len() - pos < 5 {
            return Ok(None);
        }
        if buf[pos] != 0x16 {
            return Err(SniError::InvalidHello);
        }
        let record_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if record_len == 0 || record_len > 16 * 1024 {
            return Err(SniError::InvalidHello);
        }
        if buf.len() - pos < 5 + record_len {
            return Ok(None);
        }
        payload.extend_from_slice(&buf[pos + 5..pos + 5 + record_len]);
        if payload.len() > MAX_HELLO_TOTAL {
            return Err(SniError::InvalidHello);
        }
        if expected.is_none() && payload.len() >= 4 {
            if payload[0] != 0x01 {
                return Err(SniError::InvalidHello);
            }
            let len =
                ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
            let total = 4 + len;
            if total > MAX_HELLO_TOTAL {
                return Err(SniError::InvalidHello);
            }
            expected = Some(total);
        }
        pos += 5 + record_len;
    }
    let total = expected.unwrap();
    extract_sni_from_handshake(&payload[..total]).map(Some)
}

fn extract_sni_from_handshake(handshake: &[u8]) -> Result<String, SniError> {
    let (_, hello) =
        parse_tls_handshake_client_hello(&handshake[4..]).map_err(|_| SniError::InvalidHello)?;
    let Some(exts) = hello.ext else {
        return Err(SniError::MissingSni);
    };
    let (_, parsed) = parse_tls_extensions(exts).map_err(|_| SniError::InvalidHello)?;
    let mut saw_sni = false;
    for ext in parsed {
        let TlsExtension::SNI(list) = ext else {
            continue;
        };
        saw_sni = true;
        for (name_type, data) in list {
            if name_type != SNIType::HostName {
                continue;
            }
            // A bad entry does not stop the lookup of a later valid
            // one: non-UTF-8 and unusable names are skipped.
            let Ok(host) = std::str::from_utf8(data) else {
                continue;
            };
            if let Some(name) = normalize_sni_name(host) {
                return Ok(name);
            }
        }
    }
    if saw_sni {
        Err(SniError::InvalidHello)
    } else {
        Err(SniError::MissingSni)
    }
}

pub async fn peek_client_hello_sni<R: AsyncRead + Unpin>(
    reader: &mut R,
    read_timeout: Option<Duration>,
) -> Result<(String, Vec<u8>), SniError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    // #9: one total deadline from the first read, same shape as the #6
    // HTTP head timeout — a peer dripping one byte at a time must not
    // hold the connection open indefinitely.
    let deadline = read_timeout.map(|t| Instant::now() + t);

    loop {
        if let Some(sni) = extract_sni_from_client_hello_bytes(&buf)? {
            return Ok((sni, buf));
        }
        if buf.len() > MAX_HELLO_TOTAL {
            return Err(SniError::InvalidHello);
        }
        let n = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, reader.read(&mut tmp)).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(SniError::Closed),
                    Err(_) => return Err(SniError::InvalidHello),
                }
            }
            None => reader.read(&mut tmp).await.map_err(|_| SniError::Closed)?,
        };
        if n == 0 {
            return Err(SniError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let remain = &this.prefix[this.pos..];
            let n = remain.len().min(buf.remaining());
            buf.put_slice(&remain[..n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Poll;

    /// Build a minimal ClientHello record. `extensions` are
    /// (type, body) pairs in wire order; the SNI extension is built
    /// by `sni_ext`.
    fn client_hello_record(extensions: &[(u16, Vec<u8>)], legacy_version: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&legacy_version.to_be_bytes());
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session id length
        body.extend_from_slice(&4u16.to_be_bytes()); // cipher suites length
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]); // TLS_AES_128_GCM, TLS_AES_256_GCM
        body.push(1); // compression methods length
        body.push(0); // null compression
        let mut exts = Vec::new();
        for (ty, data) in extensions {
            exts.extend_from_slice(&ty.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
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
        record.extend_from_slice(&legacy_version.to_be_bytes());
        record.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        record.extend_from_slice(&msg);
        record
    }

    /// One SNI extension body with the given raw name entries
    /// (name_type, raw bytes); entries are tried in order.
    fn sni_ext(entries: &[(u8, &[u8])]) -> (u16, Vec<u8>) {
        let mut list = Vec::new();
        for (ty, name) in entries {
            list.push(*ty);
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        body.extend_from_slice(&list);
        (0x0000, body)
    }

    fn hello_with_names(names: &[&[u8]]) -> Vec<u8> {
        let entries: Vec<(u8, &[u8])> = names.iter().map(|n| (0u8, *n)).collect();
        client_hello_record(&[sni_ext(&entries)], 0x0303)
    }

    /// Split one complete ClientHello record into two TLS records at
    /// `split` bytes into the handshake message.
    fn split_record(record: &[u8], split: usize) -> Vec<u8> {
        let msg = &record[5..];
        let (first, second) = msg.split_at(split);
        let mut out = Vec::new();
        for part in [first, second] {
            out.push(0x16);
            out.extend_from_slice(&0x0301u16.to_be_bytes());
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    fn parse(bytes: &[u8]) -> Result<Option<String>, SniError> {
        extract_sni_from_client_hello_bytes(bytes)
    }

    #[test]
    fn golden_handbuilt_tls13_and_tls12() {
        // TLS 1.3-style hello (legacy 0x0303 + supported_versions).
        let mut exts = vec![sni_ext(&[(0, b"web.example.com")])];
        exts.push((0x002b, vec![0x02, 0x03, 0x04, 0x03, 0x03])); // supported_versions
        assert_eq!(
            parse(&client_hello_record(&exts, 0x0303)).unwrap(),
            Some("web.example.com".to_string())
        );
        // TLS 1.2-style hello (legacy 0x0303, no supported_versions).
        assert_eq!(
            parse(&hello_with_names(&[b"api.example.com"])).unwrap(),
            Some("api.example.com".to_string())
        );
    }

    #[test]
    fn real_client_captures() {
        // Captured ClientHellos, see testdata/README.md for how they
        // were recorded. The parser only reads the standard
        // ClientHello structure, so any client that speaks TLS works;
        // these pin the exact bytes real clients send.
        for (bytes, want) in [
            (
                include_bytes!("testdata/openssl-tls12.bin").as_slice(),
                "example.com",
            ),
            (
                include_bytes!("testdata/openssl-tls13.bin").as_slice(),
                "example.com",
            ),
            (
                include_bytes!("testdata/curl-tls13.bin").as_slice(),
                "example.com",
            ),
            (
                include_bytes!("testdata/python-tls13.bin").as_slice(),
                "example.com",
            ),
            (
                include_bytes!("testdata/rustls-tls13.bin").as_slice(),
                "example.com",
            ),
        ] {
            assert_eq!(parse(bytes).unwrap(), Some(want.to_string()),);
        }
    }

    #[test]
    fn name_normalization() {
        assert_eq!(
            parse(&hello_with_names(&[b"Web.Example.COM."])).unwrap(),
            Some("web.example.com".to_string())
        );
        assert_eq!(
            normalize_sni_name("Example.COM."),
            Some("example.com".to_string())
        );
        assert_eq!(normalize_sni_name(""), None);
        assert_eq!(normalize_sni_name("."), None);
        assert_eq!(
            normalize_sni_name("xn--nxasmq6b.example"),
            Some("xn--nxasmq6b.example".to_string())
        );
        // DNS length limits: label > 63, total > 253.
        assert_eq!(normalize_sni_name(&"a".repeat(64)), None);
        assert_eq!(
            normalize_sni_name(&format!("{}.com", "a".repeat(63))),
            Some(format!("{}.com", "a".repeat(63)))
        );
        assert_eq!(normalize_sni_name(&"a.".repeat(128)), None);
        // Invalid characters and labels.
        for bad in [
            "under_score.example",
            "has space.example",
            "wild*.example",
            "-lead.example",
            "trail-.example",
            "double..dot",
        ] {
            assert_eq!(normalize_sni_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn bad_entry_does_not_block_a_later_valid_one() {
        // Non-UTF-8 first entry, valid second entry.
        assert_eq!(
            parse(&hello_with_names(&[b"\xff\xfe", b"good.example.com"])).unwrap(),
            Some("good.example.com".to_string())
        );
        // Invalid first entry (underscore), valid second entry.
        assert_eq!(
            parse(&hello_with_names(&[
                b"bad_name.example",
                b"good.example.com"
            ]))
            .unwrap(),
            Some("good.example.com".to_string())
        );
        // All entries unusable: invalid, not "missing SNI".
        assert_eq!(
            parse(&hello_with_names(&[b"\xff\xfe", b"bad_name"])).unwrap_err(),
            SniError::InvalidHello
        );
        // No SNI extension at all: missing SNI.
        assert_eq!(
            parse(&client_hello_record(&[], 0x0303)).unwrap_err(),
            SniError::MissingSni
        );
        // Empty SNI list: present but unusable.
        assert_eq!(
            parse(&client_hello_record(&[(0x0000, vec![0x00, 0x00])], 0x0303)).unwrap_err(),
            SniError::InvalidHello
        );
    }

    #[test]
    fn multi_record_client_hello() {
        let record = hello_with_names(&[b"split.example.com"]);
        // Split inside the server_name extension value.
        let sni_at = record
            .windows(b"split.example.com".len())
            .position(|w| w == b"split.example.com")
            .unwrap()
            - 5;
        for split in [6, sni_at, sni_at + 3, record.len() - 6] {
            assert_eq!(
                parse(&split_record(&record, split)).unwrap(),
                Some("split.example.com".to_string()),
                "split at {split}"
            );
        }
        // Split into three records.
        let msg = &record[5..];
        let mut out = Vec::new();
        for part in [&msg[..10], &msg[10..40], &msg[40..]] {
            out.push(0x16);
            out.extend_from_slice(&0x0301u16.to_be_bytes());
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        assert_eq!(parse(&out).unwrap(), Some("split.example.com".to_string()));
    }

    #[test]
    fn malformed_inputs() {
        let good = hello_with_names(&[b"example.com"]);
        // Truncated record: header promises more than is present.
        assert_eq!(parse(&good[..good.len() - 10]).unwrap(), None);
        // Oversized record length.
        let mut big = good.clone();
        big[3..5].copy_from_slice(&(16 * 1024 + 1u16).to_be_bytes());
        assert_eq!(parse(&big).unwrap_err(), SniError::InvalidHello);
        // Wrong content type (application data).
        let mut app = good.clone();
        app[0] = 0x17;
        assert_eq!(parse(&app).unwrap_err(), SniError::InvalidHello);
        // Non-TLS bytes: a plain HTTP request.
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap_err(),
            SniError::InvalidHello
        );
        // Zero-length record.
        assert_eq!(
            parse(&[0x16, 0x03, 0x01, 0x00, 0x00]).unwrap_err(),
            SniError::InvalidHello
        );
        // Handshake message that is not a ClientHello (ServerHello).
        let mut sh = good.clone();
        sh[5] = 0x02;
        assert_eq!(parse(&sh).unwrap_err(), SniError::InvalidHello);
        // Empty input needs more data, it is not an error.
        assert_eq!(parse(&[]).unwrap(), None);
    }

    #[test]
    fn ech_routes_on_the_outer_name() {
        // Encrypted Client Hello (extension 0xfe0d) with an outer SNI:
        // the gateway can only see the outer name, so it routes on it.
        let ech_body = vec![0x00, 0x01, 0x02, 0x03];
        let exts = vec![sni_ext(&[(0, b"outer.example.com")]), (0xfe0d, ech_body)];
        assert_eq!(
            parse(&client_hello_record(&exts, 0x0303)).unwrap(),
            Some("outer.example.com".to_string())
        );
        // ECH with no outer SNI: nothing to route on.
        assert_eq!(
            parse(&client_hello_record(&[(0xfe0d, vec![0x00])], 0x0303)).unwrap_err(),
            SniError::MissingSni
        );
    }

    /// An AsyncRead that yields at most `chunk` bytes per read.
    struct ChunkReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk: usize,
    }

    impl AsyncRead for ChunkReader<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos >= self.data.len() {
                return Poll::Ready(Ok(()));
            }
            let n = self
                .chunk
                .min(self.data.len() - self.pos)
                .min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    /// An AsyncRead that never produces a byte.
    struct StallReader;

    impl AsyncRead for StallReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn split_across_tcp_segments_and_byte_at_a_time() {
        let record = hello_with_names(&[b"segmented.example.com"]);
        for chunk in [1, 3, 7] {
            let mut r = ChunkReader {
                data: &record,
                pos: 0,
                chunk,
            };
            let (sni, prefix) = peek_client_hello_sni(&mut r, None).await.unwrap();
            assert_eq!(sni, "segmented.example.com");
            assert_eq!(prefix, record);
        }
        // Multi-record hello, one byte at a time.
        let split = split_record(&record, 20);
        let mut r = ChunkReader {
            data: &split,
            pos: 0,
            chunk: 1,
        };
        let (sni, prefix) = peek_client_hello_sni(&mut r, None).await.unwrap();
        assert_eq!(sni, "segmented.example.com");
        assert_eq!(prefix, split);
    }

    /// An AsyncRead that yields its bytes, then stalls forever.
    struct PrefixThenStallReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl AsyncRead for PrefixThenStallReader<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos < self.data.len() {
                let n = (self.data.len() - self.pos).min(buf.remaining());
                buf.put_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn client_hello_timeout() {
        // Sends nothing: cut off at the deadline.
        let mut r = StallReader;
        let err = peek_client_hello_sni(&mut r, Some(Duration::from_millis(50)))
            .await
            .unwrap_err();
        assert_eq!(err, SniError::InvalidHello);
        // Sends a few bytes, then stalls: same deadline, not per read.
        let record = hello_with_names(&[b"slow.example.com"]);
        let mut r = PrefixThenStallReader {
            data: &record[..10],
            pos: 0,
        };
        let err = peek_client_hello_sni(&mut r, Some(Duration::from_millis(50)))
            .await
            .unwrap_err();
        assert_eq!(err, SniError::InvalidHello);
        // No timeout configured: a stalled reader would hang forever,
        // so only assert the fast path still works without one.
        let mut r = ChunkReader {
            data: &record,
            pos: 0,
            chunk: 2048,
        };
        let (sni, _) = peek_client_hello_sni(&mut r, None).await.unwrap();
        assert_eq!(sni, "slow.example.com");
    }

    #[test]
    fn fuzz_seeds_do_not_panic() {
        // Deterministic mutation sweep over a valid hello: the pure
        // parser must never panic or allocate beyond the cap. The
        // cargo-fuzz target covers this properly; this pins the
        // property in the normal test run.
        let good = hello_with_names(&[b"example.com"]);
        let mut state: u64 = 0x9e3779b97f4a7c15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2000 {
            let mut input = good.clone();
            let n = (next() % 8) as usize + 1;
            for _ in 0..n {
                let i = (next() as usize) % input.len();
                input[i] = next() as u8;
            }
            if next() % 2 == 0 {
                input.truncate((next() as usize) % (input.len() + 1));
            }
            let _ = parse(&input);
        }
        // Pure garbage.
        for len in [0, 1, 4, 5, 6, 100, 1000] {
            let input: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = parse(&input);
        }
    }
}
