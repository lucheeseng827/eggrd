//! Egress mode through a parent proxy (`egress.parent`, I4), against a small parent in this file
//! that records each request head it gets. eggrd decides first: an unlisted destination and a
//! name that resolves to a private address are refused without a byte to the parent. A listed one
//! goes to the parent by name, with eggrd's `Proxy-Authorization` and never the client's; a
//! `CONNECT` tunnels through it, and absolute-form `http://` reaches it as absolute-form. The
//! parent's `407` is `parent-refused`; a parent that cannot be reached, or whose certificate
//! `[outbound]` does not trust, is `502` `parent-unreachable`. An `https://` parent is verified
//! with `[outbound] extra_ca_path`.

mod common;
mod egress_support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use common::{Ca, Dir};
use edgeguard::config::Config;
use egress_support::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(5);
/// For an answer on a connection the listener keeps open (a refused `CONNECT`).
const SHORT: Duration = Duration::from_millis(500);

/// eggrd's credentials for the parent, and what they become.
const PARENT_USER: &str = "eggrd";
const PARENT_PASS: &str = "parent-s3cret";
/// A client's credentials for eggrd.
const CLIENT_PASS: &str = "client-pass";

fn ours() -> String {
    format!(
        "Basic {}",
        B64.encode(format!("{PARENT_USER}:{PARENT_PASS}"))
    )
}

fn client_auth() -> String {
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        B64.encode(format!("alice:{CLIENT_PASS}"))
    )
}

/// What the test parent does with a request.
#[derive(Clone, Copy)]
enum Mode {
    /// Tunnel a `CONNECT` (every name is 127.0.0.1); answer anything else itself.
    Pass,
    /// Answer every request with this status.
    Refuse(u16),
    /// Read the request, then close without a byte of answer.
    Close,
}

/// One request head the parent got, as text, and the body it read after it.
#[derive(Debug, Clone)]
struct Got {
    head: String,
    body: Vec<u8>,
}

impl Got {
    fn line(&self) -> &str {
        self.head.lines().next().unwrap_or_default()
    }

    fn header(&self, name: &str) -> Vec<&str> {
        self.head
            .split("\r\n")
            .skip(1)
            .filter_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.eq_ignore_ascii_case(name).then(|| v.trim())
            })
            .collect()
    }
}

struct TestParent {
    port: u16,
    /// Connections accepted.
    contacted: Arc<AtomicUsize>,
    got: Arc<Mutex<Vec<Got>>>,
}

/// A parent proxy on loopback, in the clear or (with `tls`) behind TLS.
async fn parent(mode: Mode, tls: Option<Arc<rustls::ServerConfig>>) -> TestParent {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let contacted = Arc::new(AtomicUsize::new(0));
    let got: Arc<Mutex<Vec<Got>>> = Arc::default();
    let (c, g) = (Arc::clone(&contacted), Arc::clone(&got));
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            let g = Arc::clone(&g);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    None => serve_one(s, mode, g).await,
                    Some(a) => {
                        if let Ok(s) = a.accept(s).await {
                            serve_one(s, mode, g).await;
                        }
                    }
                }
            });
        }
    });
    TestParent {
        port,
        contacted,
        got,
    }
}

async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    mode: Mode,
    got: Arc<Mutex<Vec<Got>>>,
) {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut b).await {
            Ok(1) => head.push(b[0]),
            _ => return,
        }
    }
    let head = String::from_utf8(head).unwrap();
    let mut rec = Got {
        head: head.clone(),
        body: Vec::new(),
    };
    if let Some(len) = rec.header("content-length").first() {
        let mut body = vec![0u8; len.parse().unwrap()];
        s.read_exact(&mut body).await.unwrap();
        rec.body = body;
    }
    let line = rec.line().to_string();
    got.lock().unwrap().push(rec);
    if let Mode::Close = mode {
        return;
    }
    if let Mode::Refuse(code) = mode {
        let _ = s
            .write_all(
                format!(
                    "HTTP/1.1 {code} No\r\nProxy-Authenticate: Basic realm=\"parent\"\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
        return;
    }
    if let Some(target) = line
        .strip_prefix("CONNECT ")
        .and_then(|r| r.split(' ').next())
    {
        let port = target.rsplit_once(':').unwrap().1;
        let Ok(mut up) = TcpStream::connect(format!("127.0.0.1:{port}")).await else {
            let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };
        s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        return;
    }
    let _ = s
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nhello via parent",
        )
        .await;
}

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

/// eggrd with Basic auth for alice, `origin.test` (127.0.0.1 through the stub, listed by `cidr`)
/// and `private.test` (10.0.0.5, not) on `port`, and `parent` as its parent.
fn base(c: &mut Config, port: u16, parent: &str) {
    c.auth.users.insert("alice".into(), CLIENT_PASS.into());
    c.egress.auth = "basic".into();
    c.egress.allow = vec![
        host("origin.test", &[port]),
        host("private.test", &[port]),
        cidr("127.0.0.1/32", &[port]),
    ];
    c.egress.parent = parent.into();
}

fn plain(p: &TestParent) -> String {
    format!("http://{PARENT_USER}:{PARENT_PASS}@127.0.0.1:{}", p.port)
}

#[tokio::test]
async fn a_connect_goes_through_the_parent_by_name_with_our_credentials_only() {
    let port = echo().await;
    let parent = parent(Mode::Pass, None).await;
    let p = proxy(|c| base(c, port, &plain(&parent))).await;
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(
        format!(
            "CONNECT Origin.Test:{port} HTTP/1.1\r\nHost: Origin.Test:{port}\r\n{}\r\n",
            client_auth()
        )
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
    s.write_all(b"through the parent").await.unwrap();
    let mut echoed = [0u8; 18];
    tokio::time::timeout(WAIT, s.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"through the parent");
    let got = parent.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    // The name as the client gave it, not the address eggrd checked.
    assert_eq!(
        got[0].line(),
        format!("CONNECT Origin.Test:{port} HTTP/1.1")
    );
    assert_eq!(got[0].header("host"), [format!("Origin.Test:{port}")]);
    // eggrd's credentials, once, and never the client's.
    assert_eq!(got[0].header("proxy-authorization"), [ours()]);
    assert!(!got[0]
        .head
        .contains(&B64.encode(format!("alice:{CLIENT_PASS}"))));
    // eggrd still resolved and checked the name (public_only): the stub was asked.
    assert!(p.asked.lock().unwrap().iter().any(|n| n == "origin.test."));
}

#[tokio::test]
async fn eggrd_refuses_before_the_parent_hears_of_it() {
    let port = echo().await;
    let parent = parent(Mode::Pass, None).await;
    let p = proxy(|c| base(c, port, &plain(&parent))).await;
    let auth = client_auth();
    for (target, reason) in [
        (format!("unlisted.test:{port}"), "not-listed"),
        (format!("origin.test:{}", port.wrapping_add(1)), "port"),
        (format!("private.test:{port}"), "private-address"),
    ] {
        let out = raw(
            p.addr,
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n").as_bytes(),
            SHORT,
        )
        .await;
        assert_eq!(statuses(&out), [403], "{target}: {out}");
        assert_eq!(header(&out, "x-eggrd-egress"), Some(reason), "{target}");
        let out = raw(
            p.addr,
            format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n{auth}Connection: close\r\n\r\n")
                .as_bytes(),
            SHORT,
        )
        .await;
        assert_eq!(header(&out, "x-eggrd-egress"), Some(reason), "{target}");
    }
    // A caller without credentials is eggrd's 407, not the parent's business either.
    let out = raw(
        p.addr,
        format!("CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n")
            .as_bytes(),
        SHORT,
    )
    .await;
    assert_eq!(statuses(&out), [407], "{out}");
    assert_eq!(parent.contacted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_parent_s_refusal_is_parent_refused() {
    let port = echo().await;
    for code in [407, 403, 502] {
        let parent = parent(Mode::Refuse(code), None).await;
        let p = proxy(|c| base(c, port, &plain(&parent))).await;
        let out = raw(
            p.addr,
            format!(
                "CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n{}\r\n",
                client_auth()
            )
            .as_bytes(),
            SHORT,
        )
        .await;
        assert_eq!(statuses(&out), [403], "{code}: {out}");
        assert_eq!(header(&out, "x-eggrd-egress"), Some("parent-refused"));
        // The parent's challenge is its own, not passed on.
        assert_eq!(header(&out, "proxy-authenticate"), None);
        assert_eq!(parent.contacted.load(Ordering::SeqCst), 1);
    }
    // Forwarded: the parent's 407 is parent-refused; another status is the answer, since it
    // cannot be told from the origin's.
    let parent407 = parent(Mode::Refuse(407), None).await;
    let p = proxy(|c| base(c, port, &plain(&parent407))).await;
    let get = format!(
        "GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\n{}Connection: close\r\n\r\n",
        client_auth()
    );
    let out = raw_closed(p.addr, get.as_bytes(), WAIT).await;
    assert_eq!(statuses(&out), [403], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("parent-refused"));
    let parent403 = parent(Mode::Refuse(403), None).await;
    let p = proxy(|c| base(c, port, &plain(&parent403))).await;
    let out = raw_closed(p.addr, get.as_bytes(), WAIT).await;
    assert_eq!(statuses(&out), [403], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), None, "{out}");
}

#[tokio::test]
async fn a_parent_that_cannot_be_reached_is_a_502() {
    let port = echo().await;
    let gone = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let p = proxy(|c| base(c, port, &format!("http://u:pw@127.0.0.1:{gone}"))).await;
    let auth = client_auth();
    let out = raw(
        p.addr,
        format!("CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n{auth}\r\n")
            .as_bytes(),
        // Not `SHORT`: Windows takes about 2 s to refuse a loopback connect.
        WAIT,
    )
    .await;
    assert_eq!(statuses(&out), [502], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("parent-unreachable"));
    assert!(out.contains("parent proxy could not be reached"), "{out}");
    let out = raw_closed(
        p.addr,
        format!("GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\n{auth}Connection: close\r\n\r\n")
            .as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(statuses(&out), [502], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("parent-unreachable"));
    assert!(
        p.metrics
            .render()
            .contains("edgeguard_requests_total{outcome=\"upstream_error\"} 2\n"),
        "{}",
        p.metrics.render()
    );
}

/// A parent that takes the connection and the forwarded request, then closes before answering:
/// `502` `parent-unreachable`, as a parent that cannot be dialled is, and not retried.
#[tokio::test]
async fn a_parent_that_closes_before_answering_a_forwarded_request_is_unreachable() {
    let port = echo().await;
    let parent = parent(Mode::Close, None).await;
    let p = proxy(|c| base(c, port, &plain(&parent))).await;
    let out = raw_closed(
        p.addr,
        format!(
            "GET http://origin.test:{port}/ HTTP/1.1\r\nHost: origin.test:{port}\r\n{}Connection: close\r\n\r\n",
            client_auth()
        )
        .as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(statuses(&out), [502], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("parent-unreachable"));
    assert!(out.contains("parent proxy could not be reached"), "{out}");
    // The parent had the request once: it is not sent again.
    assert_eq!(parent.got.lock().unwrap().len(), 1);
    assert_eq!(parent.contacted.load(Ordering::SeqCst), 1);
    assert!(
        p.metrics
            .render()
            .contains("edgeguard_requests_total{outcome=\"upstream_error\"} 1\n"),
        "{}",
        p.metrics.render()
    );
}

#[tokio::test]
async fn absolute_form_reaches_the_parent_as_absolute_form() {
    let port = echo().await;
    let parent = parent(Mode::Pass, None).await;
    let p = proxy(|c| base(c, port, &plain(&parent))).await;
    let req = format!(
        "POST http://Origin.Test:{port}/a/b?c=1 HTTP/1.1\r\nHost: elsewhere.test\r\n{}\
         Proxy-Connection: keep-alive\r\nX-End: kept\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        client_auth()
    );
    let out = raw_closed(p.addr, req.as_bytes(), WAIT).await;
    assert_eq!(statuses(&out), [200], "{out}");
    assert!(out.ends_with("hello via parent"), "{out}");
    let got = parent.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    let g = &got[0];
    assert_eq!(
        g.line(),
        format!("POST http://Origin.Test:{port}/a/b?c=1 HTTP/1.1")
    );
    // The URL's authority is Host, not what the client sent.
    assert_eq!(g.header("host"), [format!("Origin.Test:{port}")]);
    assert_eq!(g.header("proxy-authorization"), [ours()]);
    assert!(!g.head.contains(&B64.encode(format!("alice:{CLIENT_PASS}"))));
    assert!(g.header("proxy-connection").is_empty());
    assert_eq!(g.header("x-end"), ["kept"]);
    assert_eq!(g.header("via"), ["1.1 eggrd"]);
    // Framed by hyper: one length, the body whole.
    assert_eq!(g.header("content-length"), ["5"]);
    assert!(g.header("transfer-encoding").is_empty());
    assert_eq!(g.body, b"hello");
    // One client request is one request to the parent, on a connection of its own.
    let out = raw_closed(p.addr, req.as_bytes(), WAIT).await;
    assert_eq!(statuses(&out), [200], "{out}");
    assert_eq!(parent.contacted.load(Ordering::SeqCst), 2);
}

/// An `https://` parent's certificate from a private CA: trusted through `[outbound]
/// extra_ca_path`, and not without it.
#[tokio::test]
async fn an_https_parent_is_verified_with_the_outbound_trust() {
    edgeguard::tls::init_crypto();
    let dir = Dir::new();
    let ca = Ca::new("parent CA");
    let (cert, key) = dir.pair("parent", &ca.server(&["parent.test"]));
    let store =
        edgeguard::certstore::CertStore::load(&cert, &key, edgeguard::certstore::CertSource::File)
            .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(edgeguard::tls::provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(store);
    let tls = Arc::new(config);
    let port = echo().await;
    let parent = parent(Mode::Pass, Some(tls)).await;
    // parent.test resolves to 127.0.0.1 through the stub's wildcard.
    let url = format!(
        "https://{PARENT_USER}:{PARENT_PASS}@parent.test:{}",
        parent.port
    );
    let ca_path = dir.write("parent-ca.pem", &ca.pem);
    let trusted = proxy(|c| {
        base(c, port, &url);
        c.outbound.extra_ca_path = ca_path.clone();
    })
    .await;
    let connect = format!(
        "CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n{}\r\n",
        client_auth()
    );
    let mut s = TcpStream::connect(trusted.addr).await.unwrap();
    s.write_all(connect.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tokio::time::timeout(WAIT, s.read_exact(&mut b))
            .await
            .unwrap()
            .unwrap();
        head.push(b[0]);
    }
    assert_eq!(statuses(&String::from_utf8_lossy(&head)), [200]);
    s.write_all(b"tls").await.unwrap();
    let mut echoed = [0u8; 3];
    tokio::time::timeout(WAIT, s.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"tls");
    {
        let got = parent.got.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].header("proxy-authorization"), [ours()]);
    }
    // Without the CA, the parent is not trusted: 502, and nothing is sent to it.
    let untrusted = proxy(|c| base(c, port, &url)).await;
    let out = raw(untrusted.addr, connect.as_bytes(), SHORT).await;
    assert_eq!(statuses(&out), [502], "{out}");
    assert_eq!(header(&out, "x-eggrd-egress"), Some("parent-unreachable"));
    assert_eq!(parent.got.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn without_public_only_the_name_is_left_to_the_parent() {
    let port = echo().await;
    let parent = parent(Mode::Pass, None).await;
    let p = proxy(|c| {
        base(c, port, &plain(&parent));
        c.egress.public_only = false;
    })
    .await;
    let out = raw(
        p.addr,
        format!(
            "CONNECT nowhere.test:{port} HTTP/1.1\r\nHost: nowhere.test:{port}\r\n{}\r\n",
            client_auth()
        )
        .as_bytes(),
        SHORT,
    )
    .await;
    // Not listed: refused by eggrd, still.
    assert_eq!(header(&out, "x-eggrd-egress"), Some("not-listed"));
    let out = raw(
        p.addr,
        format!(
            "CONNECT origin.test:{port} HTTP/1.1\r\nHost: origin.test:{port}\r\n{}\r\n",
            client_auth()
        )
        .as_bytes(),
        SHORT,
    )
    .await;
    assert_eq!(statuses(&out), [200], "{out}");
    // Nothing was resolved here; the parent got the name.
    assert!(p.asked.lock().unwrap().is_empty(), "{:?}", p.asked);
    assert_eq!(
        parent.got.lock().unwrap()[0].line(),
        format!("CONNECT origin.test:{port} HTTP/1.1")
    );
}
