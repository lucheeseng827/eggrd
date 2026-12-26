//! Egress mode across a config reload (I4): a tunnel keeps the runtime it was decided on, so a
//! reload that drops its destination leaves it open, and only new requests see the new list.

mod egress_support;

use std::sync::Arc;
use std::time::Duration;

use edgeguard::build_runtime;
use edgeguard::config::Config;
use egress_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(5);

/// A TCP origin that echoes what it gets. Its port.
async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// `CONNECT origin.test:port`: the answer's head, and the stream after it.
async fn connect(p: &Proxy, port: u16) -> (String, TcpStream) {
    let mut s = TcpStream::connect(p.addr).await.unwrap();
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
    (String::from_utf8(head).unwrap(), s)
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

fn listed(c: &mut Config, port: u16) {
    c.egress.allow = vec![host("origin.test", &[port]), cidr("127.0.0.1/32", &[port])];
}

#[tokio::test]
async fn an_open_tunnel_survives_a_reload_that_drops_its_destination() {
    let port = echo().await;
    let p = proxy(|c| listed(c, port)).await;
    let (head, mut tunnel) = connect(&p, port).await;
    assert_eq!(statuses(&head), [200], "{head}");
    echoes(&mut tunnel, b"before the reload").await;

    // What a hot reload does: a new runtime from the edited file, without origin.test.
    let mut cfg = Config::default();
    cfg.egress.enabled = true;
    cfg.egress.allow = vec![host("elsewhere.test", &[port])];
    p.state
        .runtime
        .store(Arc::new(build_runtime(Arc::new(cfg)).unwrap()));

    // The open tunnel carries on...
    echoes(&mut tunnel, b"after the reload").await;
    // ...and a new one, or a forwarded request, is decided on the new list.
    let (head, _) = connect(&p, port).await;
    assert_eq!(statuses(&head), [403], "{head}");
    assert_eq!(header(&head, "x-eggrd-egress"), Some("not-listed"));
    let out = raw_closed(
        p.addr,
        format!(
            "GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(header(&out, "x-eggrd-egress"), Some("not-listed"), "{out}");
    // Still open after both refusals.
    echoes(&mut tunnel, b"still").await;

    // A reload that lists it again opens it again for new tunnels.
    let mut cfg = Config::default();
    cfg.egress.enabled = true;
    listed(&mut cfg, port);
    p.state
        .runtime
        .store(Arc::new(build_runtime(Arc::new(cfg)).unwrap()));
    let (head, mut again) = connect(&p, port).await;
    assert_eq!(statuses(&head), [200], "{head}");
    echoes(&mut again, b"listed again").await;
}

#[tokio::test]
async fn a_reload_that_turns_egress_off_leaves_open_tunnels_and_refuses_new_ones() {
    let port = echo().await;
    let p = proxy(|c| listed(c, port)).await;
    let (head, mut tunnel) = connect(&p, port).await;
    assert_eq!(statuses(&head), [200], "{head}");
    p.state.runtime.store(Arc::new(
        build_runtime(Arc::new(Config::default())).unwrap(),
    ));
    echoes(&mut tunnel, b"still here").await;
    let (head, _) = connect(&p, port).await;
    assert_eq!(statuses(&head), [503], "{head}");
}
