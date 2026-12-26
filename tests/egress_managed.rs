//! Egress mode in managed mode: the listener stops when the reverse proxy stops (the owner's
//! decision, 2026-12-08, `docs/EGRESS-MODE.md` §9). With `boot_without_policy = "refuse"` and no
//! policy yet, `CONNECT` and absolute-form `http://` are `503` (`no-policy`, `Retry-After: 5`);
//! under an enforced over-quota verdict, `429` (`over-quota`, the verdict's `Retry-After`). Nothing
//! is resolved or connected to while stopped. A policy arriving, or the verdict clearing, lets
//! them through again; a tunnel opened before the verdict is not cut by it.

mod egress_support;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use edgeguard::config::Config;
use edgeguard::policy::{Policy, Pushed};
use egress_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(5);
/// For an answer on a connection the listener keeps open (a refused `CONNECT`).
const SHORT: Duration = Duration::from_millis(500);

/// Managed mode against a control plane that is never asked (the poller is not run here).
fn managed(c: &mut Config) {
    c.control_plane.enabled = true;
    c.control_plane.url = "http://127.0.0.1:9".into();
    c.control_plane.tenant_id = "t1".into();
    c.control_plane.edge_token = "edge-token".into();
}

/// The listener for an origin on `port`, listed, with `f` applied after managed mode.
async fn listener(port: u16, f: impl FnOnce(&mut Config)) -> Proxy {
    proxy(|c| {
        managed(c);
        c.egress.allow = vec![host("origin.test", &[port]), cidr("127.0.0.1/32", &[port])];
        f(c);
    })
    .await
}

/// The edge's policy layers, booted as `main` boots them (which sets the no-policy flag).
fn policy(p: &Proxy) -> Arc<Policy> {
    let cfg = Arc::clone(&p.state.runtime.load().cfg);
    Policy::new(cfg, p.state.runtime.clone(), p.state.policy_pending.clone()).unwrap()
}

fn connect(port: u16) -> String {
    format!("CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n")
}

fn get(port: u16) -> String {
    format!(
        "GET http://origin.test:{port}/x HTTP/1.1\r\nHost: origin.test:{port}\r\n\
         Connection: close\r\n\r\n"
    )
}

/// What `s` sends up to the end of a response head (or its end, or `WAIT`): however many reads
/// that takes.
async fn read_head(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(WAIT, async {
        loop {
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            out.extend_from_slice(&buf[..n]);
            if out.windows(4).any(|w| w == b"\r\n\r\n") {
                return;
            }
        }
    })
    .await;
    String::from_utf8_lossy(&out).into_owned()
}

/// `CONNECT`, then a request through the tunnel: the two status lines.
async fn tunnelled(p: &Proxy, port: u16) -> String {
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(connect(port).as_bytes()).await.unwrap();
    let head = read_head(&mut s).await;
    if statuses(&head) != [200] {
        return head;
    }
    s.write_all(
        format!("GET /in HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(WAIT, s.read_to_end(&mut rest)).await;
    head + &String::from_utf8_lossy(&rest)
}

#[tokio::test]
async fn no_policy_yet_stops_connect_and_http_until_one_arrives() {
    let (port, seen) = origin().await;
    let p = listener(port, |c| {
        c.control_plane.boot_without_policy = "refuse".into();
    })
    .await;
    let policy = policy(&p);
    assert!(policy.pending());

    for req in [connect(port), get(port)] {
        let got = raw(p.addr, req.as_bytes(), SHORT).await;
        assert_eq!(statuses(&got), [503], "{got}");
        assert_eq!(header(&got, "x-eggrd-egress"), Some("no-policy"), "{got}");
        assert_eq!(header(&got, "retry-after"), Some("5"), "{got}");
    }
    assert!(p.asked.lock().unwrap().is_empty(), "nothing is resolved");
    assert!(seen.lock().unwrap().is_empty(), "nothing is connected to");
    let metrics = p.metrics.render();
    assert!(
        metrics.contains("edgeguard_requests_total{outcome=\"no_policy\"} 2\n"),
        "{metrics}"
    );

    policy
        .apply_pushed(Pushed {
            etag: "\"v1\"".into(),
            body: "[auth]\nmode = \"none\"\n".into(),
        })
        .unwrap();
    assert!(!policy.pending());
    let got = tunnelled(&p, port).await;
    assert_eq!(statuses(&got), [200, 200], "{got}");
    let got = raw(p.addr, get(port).as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
    assert!(got.ends_with("hello from origin"), "{got}");
}

#[tokio::test]
async fn boot_without_policy_local_serves_on_the_file_as_the_reverse_proxy_does() {
    let (port, _) = origin().await;
    let p = listener(port, |_| {}).await;
    assert!(!policy(&p).pending());
    let got = raw(p.addr, get(port).as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
}

#[tokio::test]
async fn an_enforced_over_quota_verdict_stops_new_connections_until_it_clears() {
    let (port, seen) = origin().await;
    let p = listener(port, |c| c.control_plane.enforce_quota = true).await;
    // A tunnel opened before the verdict, kept open across it.
    let mut open = TcpStream::connect(p.addr).await.unwrap();
    open.write_all(connect(port).as_bytes()).await.unwrap();
    let head = read_head(&mut open).await;
    assert_eq!(statuses(&head), [200], "{head}");

    let quota = &p.state.quota;
    let reset = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 3600;
    quota.reset_epoch.store(reset, Ordering::Relaxed);
    quota.over_quota.store(true, Ordering::Relaxed);
    let asked = p.asked.lock().unwrap().len();
    let served = seen.lock().unwrap().len();
    for req in [connect(port), get(port)] {
        let got = raw(p.addr, req.as_bytes(), SHORT).await;
        assert_eq!(statuses(&got), [429], "{got}");
        assert_eq!(header(&got, "x-eggrd-egress"), Some("over-quota"), "{got}");
        let retry: i64 = header(&got, "retry-after").unwrap().parse().unwrap();
        assert!((3500..=3600).contains(&retry), "{got}");
    }
    assert_eq!(p.asked.lock().unwrap().len(), asked, "nothing is resolved");
    assert_eq!(
        seen.lock().unwrap().len(),
        served,
        "nothing is connected to"
    );
    let metrics = p.metrics.render();
    assert!(
        metrics.contains("edgeguard_requests_total{outcome=\"over_quota\"} 2\n"),
        "{metrics}"
    );

    // The tunnel opened before the verdict still carries a request.
    open.write_all(
        format!("GET /open HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(WAIT, open.read_to_end(&mut rest)).await;
    let rest = String::from_utf8_lossy(&rest);
    assert_eq!(statuses(&rest), [200], "{rest}");

    quota.over_quota.store(false, Ordering::Relaxed);
    let got = tunnelled(&p, port).await;
    assert_eq!(statuses(&got), [200, 200], "{got}");
    let got = raw(p.addr, get(port).as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
}

#[tokio::test]
async fn an_over_quota_verdict_not_enforced_stops_nothing() {
    let (port, _) = origin().await;
    let p = listener(port, |_| {}).await;
    p.state.quota.over_quota.store(true, Ordering::Relaxed);
    let got = raw(p.addr, get(port).as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
}

#[tokio::test]
async fn a_source_outside_the_list_is_refused_before_the_quota_is_said() {
    let (port, _) = origin().await;
    let p = listener(port, |c| {
        c.control_plane.enforce_quota = true;
        c.egress.sources = vec!["10.0.0.0/8".into()];
    })
    .await;
    p.state.quota.over_quota.store(true, Ordering::Relaxed);
    let got = raw(p.addr, connect(port).as_bytes(), SHORT).await;
    assert_eq!(statuses(&got), [403], "{got}");
    assert_eq!(header(&got, "x-eggrd-egress"), Some("source"), "{got}");
}

#[tokio::test]
async fn no_policy_is_said_before_sources_are_checked() {
    let (port, _) = origin().await;
    let p = listener(port, |c| {
        c.control_plane.boot_without_policy = "refuse".into();
        c.egress.sources = vec!["10.0.0.0/8".into()];
    })
    .await;
    assert!(policy(&p).pending());
    // The test client (loopback) is outside `sources`: still `503 no-policy`, not `403 source`.
    for req in [connect(port), get(port)] {
        let got = raw(p.addr, req.as_bytes(), SHORT).await;
        assert_eq!(statuses(&got), [503], "{got}");
        assert_eq!(header(&got, "x-eggrd-egress"), Some("no-policy"), "{got}");
    }
}

#[tokio::test]
async fn health_answers_while_no_policy_and_while_over_quota() {
    let health = b"GET /__edgeguard/health HTTP/1.1\r\nHost: proxy\r\nConnection: close\r\n\r\n";
    let (port, _) = origin().await;
    let p = listener(port, |c| {
        c.control_plane.boot_without_policy = "refuse".into();
        c.control_plane.enforce_quota = true;
    })
    .await;
    assert!(policy(&p).pending());
    let got = raw(p.addr, health, WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");

    p.state.quota.over_quota.store(true, Ordering::Relaxed);
    p.state.policy_pending.store(false, Ordering::Release);
    let got = raw(p.addr, connect(port).as_bytes(), SHORT).await;
    assert_eq!(statuses(&got), [429], "over quota now: {got}");
    let got = raw(p.addr, health, WAIT).await;
    assert_eq!(statuses(&got), [200], "{got}");
}

#[tokio::test]
async fn a_reset_already_past_says_retry_after_one_second_not_zero() {
    let (port, _) = origin().await;
    let p = listener(port, |c| c.control_plane.enforce_quota = true).await;
    p.state.quota.reset_epoch.store(1, Ordering::Relaxed);
    p.state.quota.over_quota.store(true, Ordering::Relaxed);
    let got = raw(p.addr, connect(port).as_bytes(), SHORT).await;
    assert_eq!(statuses(&got), [429], "{got}");
    assert_eq!(header(&got, "retry-after"), Some("1"), "{got}");
}
