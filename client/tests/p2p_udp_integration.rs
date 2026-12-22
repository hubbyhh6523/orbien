//! End-to-end tests for the P2P direct channel (#7 slices 2-3):
//! initiator `connect_initiator` <-> responder `serve_responder`
//! over real loopback UDP + KCP, wired to real local backends.
//!
//! The punch itself is covered in core (loopback pair) and by
//! the netns NAT E2E; here sockets are pre-bound on loopback.
//!
//! Run with: cargo test --test p2p_udp_integration

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    net::{TcpListener, UdpSocket},
    time::{timeout, Instant},
};
use tokio_util::sync::CancellationToken;

use orbien_client::control::p2p::{
    connect_initiator, serve_responder, MuxEvent, P2pChannel, PacingSettings,
};
use orbien_core::transport::obfs::ObfsSettings;

const KEY: [u8; 32] = [7u8; 32];

async fn bind_udp() -> (UdpSocket, SocketAddr) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    (sock, addr)
}

/// Establish a channel pair: responder serves `service` for
/// tunnel "svc" with the given tunnel protocol; initiator
/// connects as a visitor of `visitor_proto`.
async fn channel_pair(
    tunnel_proto: &str,
    visitor_proto: &str,
    service: String,
) -> (P2pChannel, CancellationToken) {
    channel_pair_obfs(tunnel_proto, visitor_proto, service, None).await
}

async fn channel_pair_obfs(
    tunnel_proto: &str,
    visitor_proto: &str,
    service: String,
    obfs: Option<ObfsSettings>,
) -> (P2pChannel, CancellationToken) {
    let (resp_sock, resp_addr) = bind_udp().await;
    let (init_sock, init_addr) = bind_udp().await;
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let responder = {
        let cancel = cancel.clone();
        let tunnel_proto = tunnel_proto.to_string();
        let obfs = obfs.clone();
        tokio::spawn(async move {
            serve_responder(
                vec![(resp_sock, init_addr)],
                "svc",
                &tunnel_proto,
                &service,
                &KEY,
                deadline,
                cancel,
                PacingSettings::off(),
                Duration::from_secs(1),
                None,
                obfs,
            )
            .await
        })
    };
    let channel = timeout(
        Duration::from_secs(10),
        connect_initiator(
            vec![(init_sock, resp_addr)],
            "svc",
            visitor_proto,
            &KEY,
            deadline,
            cancel.clone(),
            PacingSettings::off(),
            Duration::from_secs(1),
            None,
            obfs,
        ),
    )
    .await
    .expect("connect_initiator timed out")
    .expect("connect_initiator failed");
    // Responder task must still be serving.
    assert!(!responder.is_finished());
    drop(responder); // Detach; the tests stop the responder via cancel.
    (channel, cancel)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_streams_reach_backend_concurrently() {
    // Echo backend.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut rx, mut tx) = sock.split();
                let _ = tokio::io::copy(&mut rx, &mut tx).await;
            });
        }
    });

    let (channel, cancel) = channel_pair("tcp", "tcp", backend_addr.to_string()).await;

    let mut streams = Vec::new();
    for i in 0..3u8 {
        let stream = channel.open_stream().await.unwrap();
        assert!(stream.send(&vec![i; 5000]).await);
        streams.push((stream, i));
    }
    for (stream, i) in &mut streams {
        let mut got = Vec::new();
        while got.len() < 5000 {
            match timeout(Duration::from_secs(5), stream.recv()).await {
                Ok(Some(MuxEvent::Data(payload))) => got.extend_from_slice(&payload),
                other => panic!("stream {i}: unexpected {other:?}"),
            }
        }
        assert_eq!(got, vec![*i; 5000]);
    }
    // Closing one stream leaves the others usable.
    let (first, _) = streams.remove(0);
    first.close().await;
    let (stream, _) = &mut streams[0];
    assert!(stream.send(b"still-alive").await);
    let mut got = Vec::new();
    while got.len() < 11 {
        match timeout(Duration::from_secs(5), stream.recv()).await {
            Ok(Some(MuxEvent::Data(payload))) => got.extend_from_slice(&payload),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(got, b"still-alive");
    cancel.cancel();
}

/// The UDP backend must receive exactly the payload sent — no
/// hello/probe byte leaks into it — and datagram boundaries are
/// preserved in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_datagrams_exact_and_boundaries_preserved() {
    let backend = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let backend_addr = backend.local_addr().unwrap();
    let received = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    {
        let backend = Arc::clone(&backend);
        let received = Arc::clone(&received);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, src)) = backend.recv_from(&mut buf).await else {
                    break;
                };
                received.lock().await.push(buf[..n].to_vec());
                let _ = backend.send_to(&buf[..n], src).await;
            }
        });
    }

    let (channel, cancel) = channel_pair("udp", "udp", backend_addr.to_string()).await;
    let mut stream = channel.open_stream().await.unwrap();
    let payloads: Vec<Vec<u8>> = vec![b"one".to_vec(), vec![0xA5; 1100], b"three".to_vec()];
    for payload in &payloads {
        assert!(stream.send(payload).await);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    for want in &payloads {
        match timeout(Duration::from_secs(5), stream.recv()).await {
            Ok(Some(MuxEvent::Data(payload))) => assert_eq!(&payload, want),
            other => panic!("unexpected {other:?}"),
        }
    }
    // Backend saw exactly those datagrams, nothing before/between.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*received.lock().await, payloads);
    cancel.cancel();
}

/// A visitor whose protocol does not match the tunnel kind is
/// refused at hello time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_mismatch_refused() {
    let (resp_sock, resp_addr) = bind_udp().await;
    let (init_sock, init_addr) = bind_udp().await;
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let responder = tokio::spawn(serve_responder(
        vec![(resp_sock, init_addr)],
        "svc",
        "udp",
        "127.0.0.1:53",
        &KEY,
        deadline,
        cancel.clone(),
        PacingSettings::off(),
        Duration::from_secs(1),
        None,
        None,
    ));
    let result = timeout(
        Duration::from_secs(6),
        connect_initiator(
            vec![(init_sock, resp_addr)],
            "svc",
            "tcp",
            &KEY,
            deadline,
            cancel.clone(),
            PacingSettings::off(),
            Duration::from_secs(1),
            None,
            None,
        ),
    )
    .await
    .expect("connect timed out");
    assert!(result.is_err(), "mismatched visitor must not connect");
    let rejection = timeout(Duration::from_secs(2), responder)
        .await
        .expect("responder did not finish hello validation")
        .expect("responder task panicked")
        .expect_err("responder accepted mismatched protocol");
    assert_eq!(
        rejection.to_string(),
        "P2P visitor protocol tcp does not match tunnel protocol udp"
    );
    cancel.cancel();
}

/// A visitor with the wrong secretKey fails the Noise
/// handshake: no channel, and the backend is never dialed
/// (the responder errors out before serving).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_secret_key_refused() {
    let (resp_sock, resp_addr) = bind_udp().await;
    let (init_sock, init_addr) = bind_udp().await;
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let responder = tokio::spawn(serve_responder(
        vec![(resp_sock, init_addr)],
        "svc",
        "tcp",
        "127.0.0.1:9",
        &KEY,
        deadline,
        cancel.clone(),
        PacingSettings::off(),
        Duration::from_secs(1),
        None,
        None,
    ));
    let wrong = [9u8; 32];
    let result = timeout(
        Duration::from_secs(6),
        connect_initiator(
            vec![(init_sock, resp_addr)],
            "svc",
            "tcp",
            &wrong,
            deadline,
            cancel.clone(),
            PacingSettings::off(),
            Duration::from_secs(1),
            None,
            None,
        ),
    )
    .await
    .expect("connect timed out");
    assert!(result.is_err(), "wrong key must not establish a channel");
    let rejection = timeout(Duration::from_secs(2), responder)
        .await
        .expect("responder should exit after handshake failure")
        .expect("responder task panicked")
        .expect_err("responder accepted wrong key");
    assert_eq!(
        rejection.to_string(),
        "noise handshake failed (wrong secretKey or tampered peer)"
    );
    cancel.cancel();
}

/// P6: with obfs padding + jitter negotiated on both ends,
/// the direct channel (Noise handshake included) still
/// carries streams end to end over padded datagrams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obfs_padded_channel_carries_streams() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut rx, mut tx) = sock.split();
                let _ = tokio::io::copy(&mut rx, &mut tx).await;
            });
        }
    });
    let obfs = ObfsSettings {
        jitter: Duration::from_millis(3),
        ..ObfsSettings::default()
    };
    let (channel, cancel) =
        channel_pair_obfs("tcp", "tcp", backend_addr.to_string(), Some(obfs)).await;
    let mut stream = channel.open_stream().await.unwrap();
    assert!(stream.send(&vec![0x5Au8; 20000]).await);
    let mut got = Vec::new();
    while got.len() < 20000 {
        match timeout(Duration::from_secs(10), stream.recv()).await {
            Ok(Some(MuxEvent::Data(payload))) => got.extend_from_slice(&payload),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(got, vec![0x5Au8; 20000]);
    cancel.cancel();
}
