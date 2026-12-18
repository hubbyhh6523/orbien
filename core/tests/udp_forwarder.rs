//! #14: the client's UDP forwarder must cap its sockets/tasks and must
//! work with an IPv6 local service.
//!
//! Requires loopback UDP sendto for the echo replies.

use orbien_core::msg::{Message, UdpPacket};
use orbien_core::udp::forwarder;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// A UDP echo server that records the distinct source addresses it sees.
struct EchoServer {
    addr: SocketAddr,
    sources: Arc<tokio::sync::Mutex<HashSet<SocketAddr>>>,
    task: tokio::task::JoinHandle<()>,
}

impl EchoServer {
    async fn bind(bind: &str) -> Self {
        let sock = Arc::new(UdpSocket::bind(bind).await.unwrap());
        let addr = sock.local_addr().unwrap();
        let sources = Arc::new(tokio::sync::Mutex::new(HashSet::new()));
        let sources_w = Arc::clone(&sources);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        sources_w.lock().await.insert(peer);
                        let _ = sock.send_to(&buf[..n], peer).await;
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            sources,
            task,
        }
    }

    async fn source_count(&self) -> usize {
        self.sources.lock().await.len()
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn forwarder_caps_sockets_per_visitor() {
    let echo = EchoServer::bind("127.0.0.1:0").await;
    let (read_tx, read_rx) = mpsc::channel::<UdpPacket>(64);
    let (send_tx, mut send_rx) = mpsc::channel::<Message>(64);
    let task = tokio::spawn(forwarder(echo.addr, read_rx, send_tx, 1500, None, 2));
    // Three distinct visitors; the cap is two sockets.
    let visitors = [40000, 40001, 40002].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    for remote in visitors {
        read_tx
            .send(UdpPacket::new(
                remote.port().to_be_bytes().to_vec(),
                Some(remote),
            ))
            .await
            .unwrap();
    }
    // Replies may arrive in either order, but must match both allowed visitors.
    let mut expected = HashSet::from([visitors[0], visitors[1]]);
    for _ in 0..2 {
        let msg = tokio::time::timeout(Duration::from_secs(2), send_rx.recv())
            .await
            .expect("missing UDP reply")
            .expect("reply channel closed");
        let Message::UdpPacket(pkt) = msg else {
            panic!("expected a UDP reply");
        };
        let remote = pkt.remote_addr.unwrap().to_std().unwrap();
        assert!(
            expected.remove(&remote),
            "unexpected or duplicate reply: {remote}"
        );
        assert_eq!(pkt.content, remote.port().to_be_bytes());
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), send_rx.recv())
            .await
            .is_err(),
        "expected no further replies and an open channel"
    );
    assert_eq!(
        echo.source_count().await,
        2,
        "expected two forwarder sockets"
    );
    drop(read_tx);
    task.abort();
}

#[tokio::test]
async fn forwarder_works_with_ipv6_local_service() {
    let echo = EchoServer::bind("[::1]:0").await;
    assert!(echo.addr.is_ipv6(), "echo server must be IPv6");
    let (read_tx, read_rx) = mpsc::channel::<UdpPacket>(64);
    let (send_tx, mut send_rx) = mpsc::channel::<Message>(64);
    let task = tokio::spawn(forwarder(echo.addr, read_rx, send_tx, 1500, None, 16));
    let remote: SocketAddr = "127.0.0.1:41000".parse().unwrap();
    read_tx
        .send(UdpPacket::new(b"ping6".to_vec(), Some(remote)))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), send_rx.recv()).await;
    let msg = got
        .expect("IPv6 local service must reply")
        .expect("channel open");
    match msg {
        Message::UdpPacket(pkt) => assert_eq!(pkt.content.as_slice(), b"ping6"),
        other => panic!("unexpected message: {:?}", other.type_byte()),
    }
    drop(read_tx);
    task.abort();
}
