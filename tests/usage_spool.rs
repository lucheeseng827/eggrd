//! Managed mode's usage spool, Day 3's drill: a partition, a restart during it, then healing must
//! bill every request served before the restart. Real pipeline, real report loop, a stub control
//! plane that can refuse every report, or take each one and never answer.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use tokio::net::TcpListener;
use tokio::sync::watch;

use edgeguard::config::Config;
use edgeguard::cp::report_loop;
use edgeguard::{build_router, build_state};

#[derive(Default)]
struct Plane {
    /// Partitioned: every report is refused.
    down: bool,
    refused: usize,
    /// A cut network: every report is taken and never answered.
    stall: bool,
    stalled: usize,
    /// A slow answer: each report is billed as it arrives, and answered 300 ms later.
    slow: bool,
    /// Requests in accepted reports.
    billed: u64,
}

async fn plane(state: Arc<Mutex<Plane>>) -> String {
    async fn usage(
        State(st): State<Arc<Mutex<Plane>>>,
        Json(body): Json<serde_json::Value>,
    ) -> StatusCode {
        let stall = {
            let mut st = st.lock().unwrap();
            st.stalled += usize::from(st.stall);
            st.stall
        };
        if stall {
            tokio::time::sleep(Duration::from_secs(60)).await;
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        let slow = {
            let mut st = st.lock().unwrap();
            if st.down {
                st.refused += 1;
                return StatusCode::SERVICE_UNAVAILABLE;
            }
            st.billed += body["requests"].as_u64().unwrap();
            st.slow
        };
        if slow {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        StatusCode::NO_CONTENT
    }
    let app = Router::new()
        .route("/v3/edge/:tenant/usage", post(usage))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn upstream() -> SocketAddr {
    let app = Router::new().fallback(|| async { "hello" });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "eg-usage-spool-it-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn managed(upstream: SocketAddr, cp_url: &str, cache_path: &str) -> Config {
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{upstream}");
    cfg.auth.mode = "none".into();
    cfg.ratelimit.enabled = false;
    cfg.control_plane.enabled = true;
    cfg.control_plane.url = cp_url.into();
    cfg.control_plane.tenant_id = "t1".into();
    cfg.control_plane.edge_token = "tok".into();
    cfg.control_plane.cache_path = cache_path.into();
    cfg
}

/// One life of the edge: its proxy and its report loop.
struct Edge {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    reporter: tokio::task::JoinHandle<()>,
}

async fn start(cfg: &Config) -> Edge {
    let state = build_state(Arc::new(cfg.clone())).unwrap();
    let metrics = Arc::clone(&state.metrics);
    let client = state.cp.clone().unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let (stop, rx) = watch::channel(false);
    let reporter = tokio::spawn(report_loop(client, metrics, Duration::from_millis(50), rx));
    Edge {
        addr,
        stop,
        reporter,
    }
}

async fn serve(edge: &Edge, n: usize) {
    for _ in 0..n {
        let status = reqwest::get(format!("http://{}/", edge.addr))
            .await
            .unwrap()
            .status();
        assert_eq!(status, 200);
    }
}

/// The requests the spool at `path` holds, if it holds any.
fn kept(path: &str) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| v["usage"]["requests"].as_u64())
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never: {what}"));
}

#[tokio::test]
async fn a_restart_during_a_partition_bills_everything_once_the_partition_heals() {
    let dir = scratch();
    let cache = dir.join("policy.json").to_string_lossy().into_owned();
    let spool = format!("{cache}.usage");
    let state = Arc::new(Mutex::new(Plane::default()));
    let cfg = managed(upstream().await, &plane(Arc::clone(&state)).await, &cache);

    // Partitioned: 10 requests served, every report refused.
    state.lock().unwrap().down = true;
    let first = start(&cfg).await;
    serve(&first, 10).await;
    until("a report refused", || state.lock().unwrap().refused >= 1).await;
    // 3 more, then a graceful restart before the next report: the last report is refused too, and
    // everything stays on disk, these 3 included.
    serve(&first, 3).await;
    let _ = first.stop.send(true);
    first.reporter.await.unwrap();
    assert!(std::path::Path::new(&spool).exists(), "kept on disk");

    // The next run, still partitioned, serves 2 more; then the partition heals.
    let second = start(&cfg).await;
    serve(&second, 2).await;
    let refused = state.lock().unwrap().refused;
    until("a report refused after the restart", || {
        state.lock().unwrap().refused > refused
    })
    .await;
    state.lock().unwrap().down = false;
    until("all 15 billed", || state.lock().unwrap().billed == 15).await;
    until("the spool removed once reported", || {
        !std::path::Path::new(&spool).exists()
    })
    .await;

    // Nothing is billed twice.
    let _ = second.stop.send(true);
    second.reporter.await.unwrap();
    assert_eq!(state.lock().unwrap().billed, 15);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_hard_stop_keeps_what_the_last_refused_report_carried() {
    let dir = scratch();
    let cache = dir.join("policy.json").to_string_lossy().into_owned();
    let spool = format!("{cache}.usage");
    let state = Arc::new(Mutex::new(Plane::default()));
    let cfg = managed(upstream().await, &plane(Arc::clone(&state)).await, &cache);

    state.lock().unwrap().down = true;
    let first = start(&cfg).await;
    serve(&first, 7).await;
    until("the 7 kept on disk", || kept(&spool) == Some(7)).await;
    // Killed: no final report, no last write.
    first.reporter.abort();
    let _ = first.reporter.await;

    state.lock().unwrap().down = false;
    let second = start(&cfg).await;
    until("the 7 billed by the next run", || {
        state.lock().unwrap().billed == 7
    })
    .await;
    let _ = second.stop.send(true);
    second.reporter.await.unwrap();
    assert_eq!(state.lock().unwrap().billed, 7);
    assert!(!std::path::Path::new(&spool).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_report_waiting_on_the_network_does_not_hold_back_the_spool() {
    // On a cut network a report waits out the client's 10s timeout, longer than the 5s the edge
    // gives its reporter to stop. Stopped meanwhile, the reporter abandons that report and keeps
    // everything on disk at once: what the report carried and what was served since.
    let dir = scratch();
    let cache = dir.join("policy.json").to_string_lossy().into_owned();
    let spool = format!("{cache}.usage");
    let state = Arc::new(Mutex::new(Plane::default()));
    let cfg = managed(upstream().await, &plane(Arc::clone(&state)).await, &cache);

    state.lock().unwrap().stall = true;
    let first = start(&cfg).await;
    serve(&first, 4).await;
    until("a report waiting on the plane", || {
        state.lock().unwrap().stalled >= 1
    })
    .await;
    let _ = first.stop.send(true);
    until("the 4 kept on disk well before the client gives up", || {
        kept(&spool) == Some(4)
    })
    .await;
    // Its last report waits on the plane too; the edge would exit after 5s.
    first.reporter.abort();
    let _ = first.reporter.await;

    state.lock().unwrap().stall = false;
    let second = start(&cfg).await;
    until("the 4 billed by the next run", || {
        state.lock().unwrap().billed == 4
    })
    .await;
    let _ = second.stop.send(true);
    second.reporter.await.unwrap();
    assert_eq!(state.lock().unwrap().billed, 4);
    assert!(!std::path::Path::new(&spool).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_stop_while_the_plane_answers_bills_nothing_twice() {
    // The plane has billed the report and its answer is on the way when the edge stops. Waiting
    // for it, briefly, is what keeps that usage from going out again in the last report.
    let dir = scratch();
    let cache = dir.join("policy.json").to_string_lossy().into_owned();
    let state = Arc::new(Mutex::new(Plane {
        slow: true,
        ..Default::default()
    }));
    let cfg = managed(upstream().await, &plane(Arc::clone(&state)).await, &cache);
    let edge = start(&cfg).await;
    serve(&edge, 3).await;
    until("the 3 billed, the answer still on its way", || {
        state.lock().unwrap().billed >= 3
    })
    .await;
    let _ = edge.stop.send(true);
    edge.reporter.await.unwrap();
    assert_eq!(state.lock().unwrap().billed, 3, "billed once");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn without_a_cache_path_nothing_is_kept_on_disk() {
    // The old behaviour, and why `doctor` asks for a cache_path: a restart during a partition
    // loses what was served.
    let state = Arc::new(Mutex::new(Plane::default()));
    let cfg = managed(upstream().await, &plane(Arc::clone(&state)).await, "");
    state.lock().unwrap().down = true;
    let first = start(&cfg).await;
    serve(&first, 3).await;
    let _ = first.stop.send(true);
    first.reporter.await.unwrap();

    state.lock().unwrap().down = false;
    let second = start(&cfg).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = second.stop.send(true);
    second.reporter.await.unwrap();
    assert_eq!(state.lock().unwrap().billed, 0);
}
