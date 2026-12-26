//! Shared by the egress forwarding tests: a resolver stub that records every name asked for, an
//! HTTP origin that records every request it gets, a listener that only counts connections, and
//! the egress listener itself (`serve::serve` with `egress::router`).
#![allow(dead_code)]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderValue, Request, Response};
use edgeguard::config::{Config, EgressEntryCfg};
use edgeguard::egress::{BoxFuture, Resolver};
use edgeguard::serve::{serve, ServeOpts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Names to addresses, without DNS, looked up exactly as asked and every lookup recorded as
/// asked: `origin.test.` (absolute) and `origin.test` (as given) are different keys, so a test
/// can model a name only the absolute lookup finds, one only the bare lookup finds (glibc's
/// `/etc/hosts`, which it does not search for an absolute name), and one each finds differently
/// (a search domain's answer). `*.`, when present, answers any other absolute name, except one
/// the map holds only as given (`hosts.test`), so only the proxy's fallback finds that.
pub struct Stub {
    pub names: HashMap<String, Vec<SocketAddr>>,
    pub asked: Arc<Mutex<Vec<String>>>,
}

impl Resolver for Stub {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        self.asked.lock().unwrap().push(host.to_string());
        let wildcard = || {
            let bare = host.strip_suffix('.')?;
            if self.names.contains_key(bare) {
                return None;
            }
            self.names.get("*.")
        };
        let found = self.names.get(host).or_else(wildcard).map(|addrs| {
            addrs
                .iter()
                .map(|a| SocketAddr::new(a.ip(), port))
                .collect()
        });
        Box::pin(async move {
            found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such name"))
        })
    }
}

/// One request as the origin got it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub uri: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// An HTTP origin on loopback: answers `hello from origin` with a hop-by-hop header of its own,
/// and records each request. Its port and what it saw.
pub async fn origin() -> (u16, Arc<Mutex<Vec<Seen>>>) {
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let log = Arc::clone(&seen);
    let app = axum::Router::new().fallback(move |req: Request<Body>| {
        let log = Arc::clone(&log);
        async move {
            let (parts, body) = req.into_parts();
            let body = to_bytes(body, 1 << 20).await.unwrap_or_default().to_vec();
            log.lock().unwrap().push(Seen {
                method: parts.method.to_string(),
                uri: parts.uri.to_string(),
                version: format!("{:?}", parts.version),
                headers: parts
                    .headers
                    .iter()
                    .map(|(n, v)| {
                        (
                            n.to_string(),
                            String::from_utf8_lossy(v.as_bytes()).into_owned(),
                        )
                    })
                    .collect(),
                body,
            });
            let mut resp = Response::new(Body::from("hello from origin"));
            let h = resp.headers_mut();
            h.insert("connection", HeaderValue::from_static("x-origin-hop"));
            h.insert("x-origin-hop", HeaderValue::from_static("1"));
            h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
            h.insert("x-origin", HeaderValue::from_static("kept"));
            resp
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, seen)
}

/// A listener that accepts, counts and holds connections, and never answers.
pub async fn trap() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            held.push(s);
        }
    });
    (port, count)
}

pub fn host(h: &str, ports: &[u16]) -> EgressEntryCfg {
    EgressEntryCfg {
        host: h.into(),
        ports: ports.to_vec(),
        ..Default::default()
    }
}

pub fn cidr(c: &str, ports: &[u16]) -> EgressEntryCfg {
    EgressEntryCfg {
        cidr: c.into(),
        ports: ports.to_vec(),
        ..Default::default()
    }
}

pub struct Proxy {
    pub addr: SocketAddr,
    pub metrics: Arc<edgeguard::metrics::Metrics>,
    pub asked: Arc<Mutex<Vec<String>>>,
    /// The state the listener runs on: its runtime, and managed mode's quota verdict and
    /// no-policy flag, for a test to drive.
    pub state: edgeguard::proxy::AppState,
    _shutdown: watch::Sender<bool>,
}

/// The egress listener for `cfg` (enabled here). The stub puts `origin.test.`, `evil.test.` and
/// every absolute name not named otherwise at 127.0.0.1 and `private.test.` at 10.0.0.5; and
/// `hosts.test` at 127.0.0.1 as given only (an `/etc/hosts` entry).
pub async fn proxy(f: impl FnOnce(&mut Config)) -> Proxy {
    proxy_with(
        HashMap::from([
            ("*.".into(), vec!["127.0.0.1:0".parse().unwrap()]),
            ("private.test.".into(), vec!["10.0.0.5:0".parse().unwrap()]),
            ("hosts.test".into(), vec!["127.0.0.1:0".parse().unwrap()]),
        ]),
        f,
    )
    .await
}

/// The egress listener for `cfg` (enabled here), its stub resolver answering `names` only.
pub async fn proxy_with(
    names: HashMap<String, Vec<SocketAddr>>,
    f: impl FnOnce(&mut Config),
) -> Proxy {
    let mut cfg = Config::default();
    cfg.egress.enabled = true;
    f(&mut cfg);
    let state = edgeguard::build_state(Arc::new(cfg)).unwrap();
    let metrics = state.metrics.clone();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let stub = Stub {
        names,
        asked: Arc::clone(&asked),
    };
    let app = edgeguard::egress::router(state.clone(), Arc::new(stub));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve(listener, None, app, ServeOpts::default(), rx));
    Proxy {
        addr,
        metrics,
        state,
        asked,
        _shutdown: tx,
    }
}

/// Send `raw` on a new connection and read until the proxy closes it (or `wait` passes): what
/// was read, partial or not.
pub async fn raw(proxy: SocketAddr, raw: &[u8], wait: Duration) -> String {
    send(proxy, raw, wait).await.0
}

/// As [`raw`], but the proxy must close the connection within `wait`: an answer followed by a
/// connection left open (with the rest of the bytes unread, or read later) fails the test.
pub async fn raw_closed(proxy: SocketAddr, raw: &[u8], wait: Duration) -> String {
    let (out, closed) = send(proxy, raw, wait).await;
    assert!(closed, "the proxy left the connection open after: {out}");
    out
}

/// What was read, and whether the proxy closed the connection (an end of stream or a reset)
/// before `wait` passed.
async fn send(proxy: SocketAddr, raw: &[u8], wait: Duration) -> (String, bool) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(raw).await.unwrap();
    let mut out = Vec::new();
    let closed = tokio::time::timeout(wait, async {
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .is_ok();
    (String::from_utf8_lossy(&out).into_owned(), closed)
}

/// An HTTP origin that answers every request with a body that never ends, written as fast as
/// the connection takes it. Its port.
pub async fn firehose() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                // No length: the body runs until the connection closes.
                if s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err() {
                    return;
                }
                let chunk = vec![b'x'; 64 * 1024];
                while s.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    port
}

/// The status codes of every response in `text`, in order.
pub fn statuses(text: &str) -> Vec<u16> {
    text.match_indices("HTTP/1.")
        .filter_map(|(i, _)| {
            let line = &text[i..];
            let line = &line[..line.find("\r\n")?];
            line.split(' ').nth(1)?.parse().ok()
        })
        .collect()
}

/// A response header's value (the first response's), by name.
pub fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let head = &text[..text.find("\r\n\r\n")?];
    head.split("\r\n").skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Every value of a response header (the first response's).
pub fn headers<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let Some(end) = text.find("\r\n\r\n") else {
        return Vec::new();
    };
    text[..end]
        .split("\r\n")
        .skip(1)
        .filter_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}
