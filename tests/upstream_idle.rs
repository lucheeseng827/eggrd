//! `validation.upstream_pool_idle_timeout`: an idle connection to an upstream is closed after
//! it, so the next request dials again rather than reusing a socket the upstream may be closing.
//! Counted by the client ports the upstream sees: one port per connection.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use edgeguard::config::Config;
use edgeguard::{build_router, build_state};

/// An upstream that records the client port of each request it answers.
async fn upstream() -> (SocketAddr, Arc<Mutex<BTreeSet<u16>>>) {
    let ports: Arc<Mutex<BTreeSet<u16>>> = Arc::default();
    let seen = Arc::clone(&ports);
    let app = Router::new().fallback(move |ConnectInfo(peer): ConnectInfo<SocketAddr>| {
        let seen = Arc::clone(&seen);
        async move {
            seen.lock().unwrap().insert(peer.port());
            "app"
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    (addr, ports)
}

async fn edge(up: SocketAddr, idle: &str) -> SocketAddr {
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{up}");
    cfg.auth.mode = "none".into();
    cfg.ratelimit.enabled = false;
    cfg.validation.upstream_pool_idle_timeout = idle.into();
    let app = build_router(build_state(Arc::new(cfg)).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    addr
}

async fn get(edge: SocketAddr) {
    let status = reqwest::get(format!("http://{edge}/"))
        .await
        .unwrap()
        .status();
    assert_eq!(status, 200);
}

#[tokio::test]
async fn an_idle_upstream_connection_is_closed_after_the_idle_timeout() {
    let (up, ports) = upstream().await;
    // A timeout well clear of the back-to-back gap, so a slow runner does not expire it between.
    let edge = edge(up, "1500ms").await;
    get(edge).await;
    // Back to back, the pooled connection is reused...
    tokio::time::sleep(Duration::from_millis(100)).await;
    get(edge).await;
    assert_eq!(ports.lock().unwrap().len(), 1, "one connection while busy");
    // ...and once idle past the timeout, it is gone: the next request dials again.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    get(edge).await;
    assert_eq!(
        ports.lock().unwrap().len(),
        2,
        "a new connection after idling"
    );
}

#[tokio::test]
async fn with_no_idle_timeout_an_idle_connection_is_kept() {
    let (up, ports) = upstream().await;
    let edge = edge(up, "0").await;
    get(edge).await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    get(edge).await;
    assert_eq!(ports.lock().unwrap().len(), 1, "\"0\" keeps it");
}

/// A keep-alive HTTP/1.1 upstream on a raw socket, counting the connections the edge closes.
async fn counting_closes() -> (SocketAddr, Arc<AtomicUsize>) {
    let closes = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::clone(&closes);
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut head = Vec::new();
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        seen.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                    while let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                        head.drain(..end + 4);
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\napp")
                            .await;
                    }
                }
            });
        }
    });
    (addr, closes)
}

/// The timer closes an expired idle connection on its own, with no request to find it: the
/// upstream sees the edge hang up.
#[tokio::test]
async fn an_expired_idle_connection_is_closed_without_waiting_for_a_request() {
    for (idle, closed) in [("300ms", 1), ("0", 0)] {
        let (up, closes) = counting_closes().await;
        let edge = edge(up, idle).await;
        get(edge).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            closes.load(Ordering::SeqCst),
            closed,
            "upstream_pool_idle_timeout = {idle:?}"
        );
    }
}

#[test]
fn a_bad_idle_timeout_stops_the_edge_from_starting() {
    let mut cfg = Config::default();
    cfg.validation.upstream_pool_idle_timeout = "soon".into();
    let err = build_state(Arc::new(cfg)).err().expect("refused");
    assert!(
        format!("{err:#}").contains("validation.upstream_pool_idle_timeout"),
        "{err:#}"
    );
}
