//! A5: argon2 Basic-auth passwords are hashed off the workers that serve requests, a bounded
//! number at a time, and remembered once they check out. Through the real pipeline, timed against
//! what one hash costs on this machine (about 20 ms in a release build, far more in a debug one),
//! so the bounds hold on either. The tests take turns: each keeps CPUs busy hashing, and another's
//! hashes beside it would slow its edge down for reasons that are not the edge's.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use edgeguard::config::Config;
use edgeguard::{build_router, build_state, hash_password};

/// Held by each test for its whole run, so they take turns.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

async fn upstream() -> SocketAddr {
    let app = Router::new().fallback(|| async { "app" });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// An edge with Basic auth for `admin` / `hunter2` (an argon2 hash), no rate limit, and
/// `max_concurrent_hashes` slots.
async fn edge(max_concurrent_hashes: usize) -> SocketAddr {
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{}", upstream().await);
    cfg.ratelimit.enabled = false;
    cfg.auth.mode = "basic".into();
    cfg.auth.users = BTreeMap::from([("admin".into(), hash_password("hunter2").unwrap())]);
    cfg.auth.max_concurrent_hashes = max_concurrent_hashes;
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

struct Answer {
    status: u16,
    retry_after: Option<String>,
    took: Duration,
    done: Instant,
}

async fn get(client: &reqwest::Client, edge: SocketAddr, password: Option<&str>) -> Answer {
    let mut req = client.get(format!("http://{edge}/"));
    if let Some(password) = password {
        let creds = B64.encode(format!("admin:{password}"));
        req = req.header("authorization", format!("Basic {creds}"));
    }
    let started = Instant::now();
    let resp = req.send().await.unwrap();
    let done = Instant::now();
    Answer {
        status: resp.status().as_u16(),
        retry_after: resp
            .headers()
            .get("retry-after")
            .map(|v| v.to_str().unwrap().to_owned()),
        took: done - started,
        done,
    }
}

/// How long one wrong password takes to refuse here, alone: one hash.
async fn one_hash(edge: SocketAddr) -> Duration {
    let answer = get(&edgeguard::tls::reqwest_client(), edge, Some("warm-up")).await;
    assert_eq!(answer.status, 401);
    answer.took
}

/// The worker count is the point: two, and four clients sending a new wrong password each time.
/// Hashed on the workers, as 0.7 did, all of them are hashing nearly all the time and a health
/// check waits its turn behind a hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_stays_fast_while_passwords_are_hashed() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let edge = edge(2).await;
    let hash = one_hash(edge).await;

    let stop = Arc::new(AtomicBool::new(false));
    let flood: Vec<_> = (0..4)
        .map(|client| {
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                let http = edgeguard::tls::reqwest_client();
                let mut hashed = 0;
                for guess in 0.. {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let answer = get(&http, edge, Some(&format!("guess-{client}-{guess}"))).await;
                    match answer.status {
                        401 => hashed += 1,
                        // Every slot taken: back off a little, as a client told to would.
                        503 => tokio::time::sleep(Duration::from_millis(5)).await,
                        other => panic!("a wrong password got {other}"),
                    }
                }
                hashed
            })
        })
        .collect();

    // Let the hashes get going, then time health checks among them.
    tokio::time::sleep(hash / 2).await;
    let http = edgeguard::tls::reqwest_client();
    let mut worst = Duration::ZERO;
    for _ in 0..10 {
        let started = Instant::now();
        let resp = http
            .get(format!("http://{edge}/__edgeguard/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        worst = worst.max(started.elapsed());
        tokio::time::sleep(hash / 10).await;
    }
    stop.store(true, Ordering::Relaxed);
    let mut hashed = 0;
    for client in flood {
        hashed += client.await.unwrap();
    }

    assert!(hashed > 0, "passwords were hashed while health was timed");
    // A floor for a release build on a loaded runner, where a quarter of a 20 ms hash is within
    // the scheduler's noise; hashing on the workers stalls health for whole hashes, far past it.
    let bound = (hash / 4).max(Duration::from_millis(15));
    assert!(
        worst < bound,
        "the slowest health check took {worst:?}, beside hashes that take {hash:?} each"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_past_the_slots_is_answered_503_at_once() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let edge = edge(1).await;
    let hash = one_hash(edge).await;

    // Six different wrong passwords at once, with one slot: one is hashed, the rest are not. The
    // clients are built first, since building one (its TLS roots) costs more than a 503 should.
    let clients: Vec<_> = (0..6).map(|_| edgeguard::tls::reqwest_client()).collect();
    let burst: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(guess, http)| {
            tokio::spawn(async move { get(&http, edge, Some(&format!("guess-{guess}"))).await })
        })
        .collect();
    let mut answers = Vec::new();
    for request in burst {
        answers.push(request.await.unwrap());
    }

    let busy: Vec<_> = answers.iter().filter(|a| a.status == 503).collect();
    let hashed: Vec<_> = answers.iter().filter(|a| a.status == 401).collect();
    assert!(!hashed.is_empty(), "one guess had the slot");
    assert!(
        !busy.is_empty(),
        "the others found it taken: {:?}",
        statuses(&answers)
    );
    assert_eq!(
        busy.len() + hashed.len(),
        answers.len(),
        "{:?}",
        statuses(&answers)
    );
    // A 503 is answered while the hash that holds the slot runs, not after it.
    let last_hash_done = hashed.iter().map(|a| a.done).max().unwrap();
    for answer in busy {
        assert_eq!(answer.retry_after.as_deref(), Some("1"));
        assert!(
            answer.done < last_hash_done && answer.took < hash / 2,
            "a 503 took {:?}, against {hash:?} for a hash: it waited for the slot",
            answer.took
        );
    }

    // Counted as its own outcome, not as a refusal.
    let metrics = reqwest::get(format!("http://{edge}/__edgeguard/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics
            .lines()
            .any(|l| l.starts_with("edgeguard_requests_total{outcome=\"auth_busy\"}")),
        "{metrics}"
    );
}

fn statuses(answers: &[Answer]) -> Vec<u16> {
    answers.iter().map(|a| a.status).collect()
}

/// A browser opening a page sends its requests at once, all with the same password: with a single
/// slot, every one gets in, since they wait on the one hash rather than each wanting a slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_of_requests_with_one_password_all_get_in_on_one_hash() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let edge = edge(1).await;
    let hash = one_hash(edge).await;

    let page: Vec<_> = (0..30)
        .map(|_| {
            tokio::spawn(async move {
                get(&edgeguard::tls::reqwest_client(), edge, Some("hunter2")).await
            })
        })
        .collect();
    for request in page {
        assert_eq!(request.await.unwrap().status, 200);
    }

    // Remembered: the next request is not hashed again.
    let again = get(&edgeguard::tls::reqwest_client(), edge, Some("hunter2")).await;
    assert_eq!(again.status, 200);
    assert!(
        again.took < hash / 4,
        "{:?} against {hash:?} for a hash",
        again.took
    );
    // Without credentials, or with the wrong ones, still refused.
    assert_eq!(
        get(&edgeguard::tls::reqwest_client(), edge, None)
            .await
            .status,
        401
    );
    assert_eq!(
        get(&edgeguard::tls::reqwest_client(), edge, Some("hunter3"))
            .await
            .status,
        401
    );
}
