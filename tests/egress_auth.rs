//! Egress mode, who is asking (I3): `egress.auth = "basic"` through the real listener. No
//! credentials, unusable ones or wrong ones are `407` with `Proxy-Authenticate: Basic
//! realm="eggrd"`, before anything is resolved; a user of `[auth]` or an API key as the password of
//! the user `key` gets through; a caller's `[[egress.principal]]` list replaces the default; a
//! flood of wrong passwords is `503` from the bounded hashing slots, not a queue of hashes; the
//! access record names the caller but never holds a credential; and `Proxy-Authorization` never
//! reaches the origin.

mod egress_support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::routing::post;
use axum::Router;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use edgeguard::config::{ApiKey, Config, EgressPrincipalCfg, LogShipCfg};
use egress_support::*;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const WAIT: Duration = Duration::from_secs(5);
/// For an answer on a connection the listener keeps open (a refused `CONNECT`).
const SHORT: Duration = Duration::from_millis(500);

const PASSWORD: &str = "s3cret-pass";
const KEY: &str = "k-SECRET-0123";

fn basic(user: &str, pass: &str) -> String {
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        B64.encode(format!("{user}:{pass}"))
    )
}

fn connect(host: &str, port: u16, auth: &str) -> String {
    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n")
}

fn get(host: &str, port: u16, auth: &str) -> String {
    format!(
        "GET http://{host}:{port}/x HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}Connection: close\r\n\r\n"
    )
}

/// `[auth]` with alice (plaintext: dev mode) and one key; egress on with Basic, the default list
/// `origin.test` on `port`.
fn base(c: &mut Config, port: u16) {
    c.auth.users.insert("alice".into(), PASSWORD.into());
    c.auth.users.insert("bob".into(), PASSWORD.into());
    c.auth.api_keys = vec![KEY.into()];
    c.egress.auth = "basic".into();
    c.egress.allow = vec![host("origin.test", &[port]), cidr("127.0.0.1/32", &[port])];
}

/// `CONNECT`, then a request through the tunnel: the two answers.
async fn tunnelled(p: &Proxy, host: &str, port: u16, auth: &str) -> String {
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(connect(host, port, auth).as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(WAIT, async {
        while !out.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    let head = String::from_utf8_lossy(&out).into_owned();
    if statuses(&head) != [200] {
        return head;
    }
    let inner = format!("GET /in HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    s.write_all(inner.as_bytes()).await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(WAIT, s.read_to_end(&mut rest)).await;
    head + &String::from_utf8_lossy(&rest)
}

/// Send `req` and read the answer's head, however long it takes to come (up to `wait`).
async fn head_of(addr: std::net::SocketAddr, req: String, wait: Duration) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(wait, async {
        while !out.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    String::from_utf8_lossy(&out).into_owned()
}

fn assert_challenged(got: &str) {
    assert_eq!(statuses(got), [407], "{got}");
    assert_eq!(
        header(got, "proxy-authenticate"),
        Some("Basic realm=\"eggrd\""),
        "{got}"
    );
    assert_eq!(header(got, "x-eggrd-egress"), Some("auth"), "{got}");
}

#[tokio::test]
async fn missing_unusable_or_wrong_credentials_are_407_before_anything_is_resolved() {
    let (port, seen) = origin().await;
    let p = proxy(|c| base(c, port)).await;
    let alice = B64.encode(format!("alice:{PASSWORD}"));
    for auth in [
        String::new(),
        basic("alice", "wrong"),
        basic("mallory", PASSWORD),
        basic("alice", ""),
        basic("key", "not-the-key"),
        basic("alice", KEY),
        format!("Proxy-Authorization: Bearer {KEY}\r\n"),
        "Proxy-Authorization: Basic !!!\r\n".into(),
        // Sent twice, even when both are right: which one a parent would read is not guessed.
        format!("Proxy-Authorization: Basic {alice}\r\nProxy-Authorization: Basic {alice}\r\n"),
        // The reverse proxy's header is not the proxy's.
        format!("Authorization: Basic {alice}\r\n"),
    ] {
        let got = raw(
            p.addr,
            connect("origin.test", port, &auth).as_bytes(),
            SHORT,
        )
        .await;
        assert_challenged(&got);
        let got = raw(p.addr, get("origin.test", port, &auth).as_bytes(), WAIT).await;
        assert_challenged(&got);
    }
    assert!(p.asked.lock().unwrap().is_empty(), "nothing is resolved");
    assert!(seen.lock().unwrap().is_empty(), "nothing is connected to");
    let metrics = p.metrics.render();
    assert!(
        metrics.contains("edgeguard_requests_total{outcome=\"unauthorized\"} 20\n"),
        "{metrics}"
    );
}

#[tokio::test]
async fn a_user_or_a_key_as_the_password_of_key_gets_through() {
    let (port, seen) = origin().await;
    let p = proxy(|c| base(c, port)).await;
    for auth in [basic("alice", PASSWORD), basic("key", KEY)] {
        let got = tunnelled(&p, "origin.test", port, &auth).await;
        assert_eq!(statuses(&got), [200, 200], "{got}");
        let got = raw(p.addr, get("origin.test", port, &auth).as_bytes(), WAIT).await;
        assert_eq!(statuses(&got), [200], "{got}");
        assert!(got.ends_with("hello from origin"), "{got}");
    }
    // Forwarded: the origin never sees the proxy's credentials (hop-by-hop), and a CONNECT
    // forwards no header at all.
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 4);
    for s in &seen {
        assert_eq!(s.header("proxy-authorization"), None, "{s:?}");
    }
}

#[tokio::test]
async fn sources_still_hold_with_auth_and_come_first() {
    let (port, _) = origin().await;
    let p = proxy(|c| {
        base(c, port);
        c.egress.sources = vec!["10.0.0.0/8".into()];
    })
    .await;
    let got = raw(
        p.addr,
        connect("origin.test", port, &basic("alice", PASSWORD)).as_bytes(),
        SHORT,
    )
    .await;
    assert_eq!(statuses(&got), [403], "{got}");
    assert_eq!(header(&got, "x-eggrd-egress"), Some("source"), "{got}");
}

#[tokio::test]
async fn a_principal_list_replaces_the_default_for_that_caller() {
    let (port, _) = origin().await;
    let key_principal = {
        // The key's principal, as the access log records it: what an operator names.
        let (url, records) = collector().await;
        let p = with_shipper(&url, |c| base(c, port)).await;
        let got = raw(
            p.0.addr,
            get("origin.test", port, &basic("key", KEY)).as_bytes(),
            WAIT,
        )
        .await;
        assert_eq!(statuses(&got), [200], "{got}");
        let r = record_for(&records, "http://origin.test", 1).await;
        r[0]["principal"].as_str().unwrap().to_string()
    };
    assert!(key_principal.starts_with("apikey:"), "{key_principal}");
    let p = proxy(|c| {
        base(c, port);
        c.egress.principal = vec![
            EgressPrincipalCfg {
                name: "alice".into(),
                allow: vec![host("a.test", &[port]), cidr("127.0.0.1/32", &[port])],
            },
            EgressPrincipalCfg {
                name: key_principal.clone(),
                allow: Vec::new(),
            },
        ];
    })
    .await;
    let alice = basic("alice", PASSWORD);
    let bob = basic("bob", PASSWORD);
    // Alice: her list, and only it.
    let got = tunnelled(&p, "a.test", port, &alice).await;
    assert_eq!(statuses(&got), [200, 200], "{got}");
    let got = raw(
        p.addr,
        connect("origin.test", port, &alice).as_bytes(),
        SHORT,
    )
    .await;
    assert_eq!(statuses(&got), [403], "{got}");
    assert_eq!(header(&got, "x-eggrd-egress"), Some("not-listed"), "{got}");
    let got = raw(p.addr, get("origin.test", port, &alice).as_bytes(), WAIT).await;
    assert_eq!(statuses(&got), [403], "{got}");
    // Bob has no list of his own: the default.
    let got = tunnelled(&p, "origin.test", port, &bob).await;
    assert_eq!(statuses(&got), [200, 200], "{got}");
    let got = raw(p.addr, connect("a.test", port, &bob).as_bytes(), SHORT).await;
    assert_eq!(statuses(&got), [403], "{got}");
    // The key's list is empty: it reaches nothing, not the default.
    let got = raw(
        p.addr,
        connect("origin.test", port, &basic("key", KEY)).as_bytes(),
        SHORT,
    )
    .await;
    assert_eq!(statuses(&got), [403], "{got}");
    assert_eq!(header(&got, "x-eggrd-egress"), Some("not-listed"), "{got}");
}

/// A named key is `apikey:<name>`: its list is named that way, and so a rotated key keeps it. A
/// bare key's access record names its derived id.
#[tokio::test]
async fn a_named_keys_list_is_matched_by_its_name() {
    const NAMED: &str = "k-NAMED-4567";
    let (port, _) = origin().await;
    let (url, records) = collector().await;
    let p = with_shipper(&url, |c| {
        base(c, port);
        c.auth.api_keys.push(ApiKey::named("ci-runner", NAMED));
        c.egress.principal = vec![EgressPrincipalCfg {
            name: "apikey:ci-runner".into(),
            allow: vec![host("a.test", &[port]), cidr("127.0.0.1/32", &[port])],
        }];
    })
    .await;
    let named = basic("key", NAMED);
    // Its own list, and only it.
    let got = tunnelled(&p.0, "a.test", port, &named).await;
    assert_eq!(statuses(&got), [200, 200], "{got}");
    let got = raw(
        p.0.addr,
        connect("origin.test", port, &named).as_bytes(),
        SHORT,
    )
    .await;
    assert_eq!(statuses(&got), [403], "{got}");
    assert_eq!(header(&got, "x-eggrd-egress"), Some("not-listed"), "{got}");
    // The bare key has no list: the default, under its derived id.
    let got = raw(
        p.0.addr,
        get("origin.test", port, &basic("key", KEY)).as_bytes(),
        WAIT,
    )
    .await;
    assert_eq!(statuses(&got), [200], "{got}");
    let r = record_for(&records, "http://origin.test", 1).await;
    assert_eq!(
        r[0]["principal"].as_str(),
        Some(ApiKey::bare(KEY).principal().as_str())
    );
}

/// Through the real listener, with no assumption about timing: every guess is answered `407`
/// (it was hashed) or `503` with `Retry-After: 1` (`auth_busy`, no slot), at once or after at
/// most the one hash it waited for, never in a queue behind the others. That every guess is
/// `503` while the slots are taken is `who.rs`'s test, which holds them itself.
#[tokio::test]
async fn a_flood_of_wrong_passwords_is_503_from_the_slots_not_a_queue_of_hashes() {
    let (port, _) = origin().await;
    let hash = edgeguard::hash_password(PASSWORD).unwrap();
    let p = proxy(|c| {
        base(c, port);
        c.auth.users.insert("alice".into(), hash);
        c.auth.max_concurrent_hashes = 1;
    })
    .await;
    let flood: Vec<_> = (0..24)
        .map(|i| {
            let req = connect("origin.test", port, &basic("alice", &format!("guess-{i}")));
            let addr = p.addr;
            tokio::spawn(async move {
                let started = Instant::now();
                let got = head_of(addr, req, Duration::from_secs(60)).await;
                (got, started.elapsed())
            })
        })
        .collect();
    let (mut busy, mut denied) = (0, 0);
    for task in flood {
        let (got, took) = task.await.unwrap();
        match statuses(&got).as_slice() {
            [503] => {
                assert_eq!(header(&got, "retry-after"), Some("1"), "{got}");
                busy += 1;
            }
            [407] => denied += 1,
            other => panic!("{other:?} after {took:?}: {got}"),
        }
    }
    assert_eq!(busy + denied, 24);
    assert!(
        denied >= 1,
        "the first to take the slot is hashed, and answered 407"
    );
    let metrics = p.metrics.render();
    assert!(
        metrics.contains(&format!(
            "edgeguard_requests_total{{outcome=\"auth_busy\"}} {busy}\n"
        )),
        "{metrics}"
    );
    assert!(
        metrics.contains(&format!(
            "edgeguard_requests_total{{outcome=\"unauthorized\"}} {denied}\n"
        )),
        "{metrics}"
    );
    // The right password is still checked (and then remembered).
    let got = tunnelled(&p, "origin.test", port, &basic("alice", PASSWORD)).await;
    assert_eq!(statuses(&got), [200, 200], "{got}");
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

/// The listener with `[log.ship]` to `url`, its shipper installed as `main` installs it.
async fn with_shipper(url: &str, f: impl FnOnce(&mut Config)) -> (Proxy, watch::Sender<bool>) {
    let ship = LogShipCfg {
        enabled: true,
        url: url.into(),
        batch: 1,
        interval_secs: 1,
        ..Default::default()
    };
    let p = proxy(|c| {
        f(c);
        c.log.ship = ship.clone();
    })
    .await;
    let (stop, rx) = watch::channel(false);
    let shipper = edgeguard::logship::spawn(&ship, "edge-test".into(), rx)
        .unwrap()
        .unwrap();
    assert!(p.state.metrics.set_log_shipper(shipper));
    (p, stop)
}

/// The first `n` records whose target starts with `prefix`, once the collector has them.
async fn record_for(records: &Records, prefix: &str, n: usize) -> Vec<Value> {
    let deadline = Instant::now() + WAIT;
    loop {
        let found: Vec<Value> = records
            .lock()
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|r| r["target"].as_str().is_some_and(|t| t.starts_with(prefix)))
            .collect();
        if found.len() >= n {
            return found;
        }
        assert!(Instant::now() < deadline, "only {found:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn the_record_names_the_caller_and_never_holds_a_credential() {
    let (port, _) = origin().await;
    let (url, records) = collector().await;
    let (p, _stop) = with_shipper(&url, |c| base(c, port)).await;
    let ok = basic("alice", PASSWORD);
    let wrong = basic("alice", "wrong-s3cret");
    let key = basic("key", KEY);
    assert_eq!(
        statuses(&tunnelled(&p, "origin.test", port, &ok).await),
        [200, 200]
    );
    assert_eq!(
        statuses(&raw(p.addr, get("origin.test", port, &key).as_bytes(), WAIT).await),
        [200]
    );
    assert_challenged(
        &raw(
            p.addr,
            connect("origin.test", port, &wrong).as_bytes(),
            SHORT,
        )
        .await,
    );
    // The tunnel's record is written when it closes; three in all.
    let deadline = Instant::now() + WAIT;
    while records.lock().unwrap().len() < 3 {
        assert!(Instant::now() < deadline, "{:?}", records.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let lines = records.lock().unwrap().clone();
    for line in &lines {
        for secret in [
            PASSWORD,
            "wrong-s3cret",
            KEY,
            ok.trim_end(),
            wrong.trim_end(),
            key.trim_end(),
        ] {
            let b64 = secret
                .strip_prefix("Proxy-Authorization: Basic ")
                .unwrap_or(secret);
            assert!(!line.contains(b64), "{b64} in {line}");
        }
    }
    let parsed: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let by_status = |s: u64| parsed.iter().find(|r| r["status"] == s).unwrap();
    assert_eq!(
        by_status(407)["principal"],
        Value::Null,
        "a refused name is not who it is"
    );
    assert_eq!(by_status(407)["egress"]["reason"], "auth");
    assert_eq!(by_status(407)["outcome"], "unauthorized");
    let ok_records: Vec<&Value> = parsed.iter().filter(|r| r["status"] == 200).collect();
    assert_eq!(ok_records.len(), 2);
    assert!(ok_records.iter().any(|r| r["principal"] == "alice"));
    assert!(ok_records.iter().any(|r| r["principal"]
        .as_str()
        .is_some_and(|p| p.starts_with("apikey:"))));
}
