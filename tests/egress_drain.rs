//! Egress mode's drain (I4): an upgraded tunnel has left hyper, so the listener waits for it
//! itself on shutdown (`egress::serve`). A tunnel that finishes inside `drain_timeout` finishes,
//! bytes after the signal included, and the listener stops as soon as it has; one still open at
//! `drain_timeout` is closed then. A request still waiting on its parent then (a `CONNECT`'s
//! answer, a forwarded response head) is answered `503` `shutdown`, and its one record is
//! written before the listener returns.

mod egress_support;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::routing::post;
use axum::Router;
use edgeguard::config::{Config, LogShipCfg};
use edgeguard::serve::ServeOpts;
use egress_support::*;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(5);
const DRAIN: Duration = Duration::from_millis(1_500);

/// A TCP origin that echoes what it gets, and closes when the client has. Its port.
async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    port
}

struct Listener {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<anyhow::Result<()>>,
    state: edgeguard::proxy::AppState,
}

/// `egress::serve` listing `origin.test` (127.0.0.1) on `port`, no drain delay, `DRAIN` to drain.
async fn listener(port: u16) -> Listener {
    listener_with(port, |_| {}).await
}

/// [`listener`], `f` applied to its config.
async fn listener_with(port: u16, f: impl FnOnce(&mut Config)) -> Listener {
    let mut cfg = Config::default();
    cfg.egress.enabled = true;
    cfg.egress.allow = vec![host("origin.test", &[port]), cidr("127.0.0.1/32", &[port])];
    f(&mut cfg);
    let state = edgeguard::build_state(Arc::new(cfg)).unwrap();
    let stub = Stub {
        names: HashMap::from([("origin.test.".into(), vec!["127.0.0.1:0".parse().unwrap()])]),
        asked: Arc::default(),
    };
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let opts = ServeOpts {
        drain_delay: Duration::ZERO,
        drain_timeout: DRAIN,
        ..ServeOpts::default()
    };
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(edgeguard::egress::serve(
        tcp,
        state.clone(),
        Arc::new(stub),
        opts,
        rx,
    ));
    Listener {
        addr,
        stop,
        task,
        state,
    }
}

async fn tunnel(addr: SocketAddr, port: u16) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!("CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tokio::time::timeout(WAIT, s.read_exact(&mut b))
            .await
            .unwrap()
            .unwrap();
        head.push(b[0]);
    }
    let head = String::from_utf8(head).unwrap();
    assert_eq!(statuses(&head), [200], "{head}");
    s
}

async fn echoes(s: &mut TcpStream, what: &[u8]) {
    s.write_all(what).await.unwrap();
    let mut got = vec![0u8; what.len()];
    tokio::time::timeout(WAIT, s.read_exact(&mut got))
        .await
        .expect("the tunnel answers")
        .unwrap();
    assert_eq!(got, what);
}

#[tokio::test]
async fn a_tunnel_that_finishes_inside_drain_timeout_is_waited_for() {
    let port = echo().await;
    let l = listener(port).await;
    let mut s = tunnel(l.addr, port).await;
    echoes(&mut s, b"before").await;
    let signalled = Instant::now();
    l.stop.send(true).unwrap();
    // Still carried after the signal; the listener is still waiting for it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    echoes(&mut s, b"after the signal").await;
    assert!(
        !l.task.is_finished(),
        "the listener stopped with a tunnel open"
    );
    // No new connection is taken. Windows retries a refused loopback connect for about 2 s, which is
    // longer than `DRAIN`, so one that has not connected by the timeout counts as refused.
    let connected =
        tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(l.addr)).await;
    assert!(
        !matches!(connected, Ok(Ok(_))),
        "the listener still accepts"
    );
    // The client finishes; the origin closes; the listener stops at once, well inside the window.
    s.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, s.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(WAIT, l.task)
        .await
        .expect("the listener stops")
        .unwrap()
        .unwrap();
    let took = signalled.elapsed();
    assert!(took < DRAIN, "{took:?}");
}

#[tokio::test]
async fn a_tunnel_still_open_at_drain_timeout_is_closed() {
    let port = echo().await;
    let l = listener(port).await;
    let mut s = tunnel(l.addr, port).await;
    echoes(&mut s, b"open").await;
    let signalled = Instant::now();
    l.stop.send(true).unwrap();
    // The client keeps it open; at `drain_timeout` it is closed from the proxy's side.
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(WAIT, s.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the tunnel was not closed");
    let took = signalled.elapsed();
    assert!(
        took >= DRAIN - Duration::from_millis(100) && took < DRAIN + Duration::from_secs(2),
        "{took:?}"
    );
    tokio::time::timeout(WAIT, l.task)
        .await
        .expect("the listener stops")
        .unwrap()
        .unwrap();
}

type Records = Arc<Mutex<Vec<String>>>;

/// An NDJSON collector: every record line POSTed to it, as sent.
async fn collector() -> (String, Records) {
    async fn ingest(State(records): State<Records>, body: String) {
        let mut all = records.lock().unwrap();
        for line in body.lines().filter(|l| !l.is_empty()) {
            all.push(line.to_string());
        }
    }
    let records: Records = Arc::default();
    let app = Router::new()
        .route("/", post(ingest))
        .with_state(Arc::clone(&records));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, records)
}

/// A parent proxy that reads each request head, counts it, and never answers: it holds the
/// connection for longer than any test runs.
async fn silent_parent() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&heads);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let h = Arc::clone(&h);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(1) => head.push(b[0]),
                        _ => return,
                    }
                }
                h.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(s);
            });
        }
    });
    (port, heads)
}

/// The listener with `silent_parent` on `parent` as its parent, `connect_timeout` far past the
/// drain, and `[log.ship]` to `url` with its shipper installed as `main` installs it: the
/// shipper's own stop, and its task, for the test to stop it as `main` does once the listener
/// has returned.
async fn shipping_through(
    port: u16,
    parent: u16,
    url: &str,
) -> (
    Listener,
    edgeguard::logship::LogShipper,
    watch::Sender<bool>,
    JoinHandle<()>,
) {
    let ship = LogShipCfg {
        enabled: true,
        url: url.into(),
        batch: 1,
        interval_secs: 1,
        ..Default::default()
    };
    let l = listener_with(port, |c| {
        c.egress.parent = format!("http://127.0.0.1:{parent}");
        c.egress.connect_timeout = "30s".into();
        c.log.ship = ship.clone();
    })
    .await;
    let (ship_stop, rx) = watch::channel(false);
    let (shipper, ship_task) = edgeguard::logship::spawn_joinable(&ship, "edge-test".into(), rx)
        .unwrap()
        .unwrap();
    assert!(l.state.metrics.set_log_shipper(shipper.clone()));
    (l, shipper, ship_stop, ship_task)
}

/// Send `request` and wait until the parent has its head: the request is then waiting on the
/// parent's answer.
async fn waiting_on_the_parent(addr: SocketAddr, request: &str, heads: &AtomicUsize) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let deadline = Instant::now() + WAIT;
    while heads.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the parent never got the request"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    s
}

/// What the client got before the proxy closed the connection.
async fn until_closed(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    tokio::time::timeout(WAIT, async {
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .expect("the proxy answers and closes after the drain");
    String::from_utf8_lossy(&out).into_owned()
}

/// A request still waiting on the parent when the drain runs out: the client is answered `503`
/// `shutdown` promptly, `egress::serve` returns within the drain and its grace, and the one record
/// is written before it does, so the shipper stopped after it (as `main` stops it) has it.
async fn cut_while_waiting_on_the_parent(request: impl FnOnce(u16) -> String) {
    let port = echo().await;
    let (parent, heads) = silent_parent().await;
    let (url, records) = collector().await;
    let (l, shipper, ship_stop, ship_task) = shipping_through(port, parent, &url).await;
    let mut s = waiting_on_the_parent(l.addr, &request(port), &heads).await;
    let signalled = Instant::now();
    l.stop.send(true).unwrap();
    let out = until_closed(&mut s).await;
    let answered = signalled.elapsed();
    assert_eq!(statuses(&out), [503], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("shutdown"), "{out}");
    // Cut at the drain's end, not before and not much after.
    assert!(
        answered >= DRAIN - Duration::from_millis(100) && answered < DRAIN + Duration::from_secs(2),
        "{answered:?}"
    );
    // The listener returns within the drain and the grace, whatever the parent does.
    tokio::time::timeout(
        DRAIN + edgeguard::egress::tunnel::CUT_GRACE + Duration::from_secs(1),
        l.task,
    )
    .await
    .expect("the listener stops within the bound")
    .unwrap()
    .unwrap();
    // As `main`: the shipper stops once the listener has returned, and flushes what it has.
    ship_stop.send(true).unwrap();
    tokio::time::timeout(WAIT, ship_task)
        .await
        .expect("the shipper stops")
        .unwrap();
    assert_eq!(
        shipper.stats().dropped_queue_full.load(Ordering::SeqCst),
        0,
        "a record came after the shipper stopped"
    );
    let records: Vec<Value> = records
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    assert_eq!(r["status"], 503, "{r}");
    assert_eq!(r["outcome"], "upstream_error", "{r}");
    assert_eq!(r["egress"]["reason"], "shutdown", "{r}");
    assert_eq!(r["egress"]["end"], "shutdown", "{r}");
    assert_eq!(
        r["egress"]["destination"],
        format!("origin.test:{port}"),
        "{r}"
    );
}

/// The finding this guards: a `CONNECT` whose parent answers only after the drain has run out
/// must not outlive the listener, nor write its record after the shipper has stopped.
#[tokio::test]
async fn a_connect_waiting_on_the_parent_at_the_drain_s_end_is_cut_and_recorded() {
    cut_while_waiting_on_the_parent(|port| {
        format!("CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n")
    })
    .await;
}

/// The same for a forwarded `http://` request whose parent never sends a response head.
#[tokio::test]
async fn a_forwarded_request_waiting_on_the_parent_at_the_drain_s_end_is_cut_and_recorded() {
    cut_while_waiting_on_the_parent(|port| {
        format!("GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n")
    })
    .await;
}
