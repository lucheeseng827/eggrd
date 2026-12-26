//! Managed mode's per-consumer usage: requests through the real pipeline, reported by the real
//! report loop to a stub control plane, which refuses one report so the loop must carry it over.

use std::net::SocketAddr;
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
    /// Refuse this many reports with a `503` before accepting.
    refuse: usize,
    reports: Vec<serde_json::Value>,
}

async fn plane(state: Arc<Mutex<Plane>>) -> String {
    async fn usage(
        State(st): State<Arc<Mutex<Plane>>>,
        Json(body): Json<serde_json::Value>,
    ) -> StatusCode {
        let mut st = st.lock().unwrap();
        if st.refuse > 0 {
            st.refuse -= 1;
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        st.reports.push(body);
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
    // `/fail` answers `503`, the upstream's own error that the report's `status_5xx` counts.
    let app = Router::new()
        .route(
            "/fail",
            axum::routing::get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        )
        .fallback(|| async { "hello" });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn get(edge: SocketAddr, key: Option<&str>) -> u16 {
    get_path(edge, "/", key).await
}

async fn get_path(edge: SocketAddr, path: &str, key: Option<&str>) -> u16 {
    let mut req = edgeguard::tls::reqwest_client().get(format!("http://{edge}{path}"));
    if let Some(k) = key {
        req = req.header("X-API-Key", k);
    }
    req.send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn each_report_names_its_consumers_and_a_refused_one_is_carried_over() {
    let state = Arc::new(Mutex::new(Plane {
        refuse: 1,
        ..Default::default()
    }));
    let cp_url = plane(Arc::clone(&state)).await;
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{}", upstream().await);
    cfg.ratelimit.enabled = false;
    cfg.auth.mode = "apikey".into();
    cfg.auth.api_keys = vec!["key-alpha".into(), "key-beta".into()];
    cfg.control_plane.enabled = true;
    cfg.control_plane.url = cp_url;
    cfg.control_plane.tenant_id = "t1".into();
    cfg.control_plane.edge_token = "tok".into();

    let app_state = build_state(Arc::new(cfg)).unwrap();
    let metrics = Arc::clone(&app_state.metrics);
    let client = app_state.cp.clone().unwrap();
    let app = build_router(app_state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    for _ in 0..3 {
        assert_eq!(get(edge, Some("key-alpha")).await, 200);
    }
    assert_eq!(get_path(edge, "/fail", Some("key-beta")).await, 503);
    for _ in 0..2 {
        assert_eq!(get(edge, None).await, 401, "refused before authentication");
    }

    let (stop, rx) = watch::channel(false);
    let reporter = tokio::spawn(report_loop(client, metrics, Duration::from_millis(50), rx));
    // The first report is refused; its usage must arrive in a later one, not be lost.
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.lock().unwrap().reports.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a report got through");
    let _ = stop.send(true);
    reporter.await.unwrap();

    let reports = std::mem::take(&mut state.lock().unwrap().reports);
    let requests: u64 = reports
        .iter()
        .map(|r| r["requests"].as_u64().unwrap())
        .sum();
    assert_eq!(requests, 6, "{reports:?}");
    let errors: u64 = reports
        .iter()
        .map(|r| r["status_5xx"].as_u64().unwrap_or(0))
        .sum();
    assert_eq!(
        errors, 1,
        "the upstream's 503, not the edge's 401s: {reports:?}"
    );
    let mut by_consumer = std::collections::BTreeMap::<String, u64>::new();
    for report in &reports {
        let consumers = report
            .get("consumers")
            .and_then(|c| c.as_array())
            .cloned()
            .unwrap_or_default();
        let sum: u64 = consumers
            .iter()
            .map(|c| c["requests"].as_u64().unwrap())
            .sum();
        assert_eq!(sum, report["requests"].as_u64().unwrap(), "{report}");
        for c in consumers {
            *by_consumer
                .entry(c["consumer"].as_str().unwrap().to_string())
                .or_default() += c["requests"].as_u64().unwrap();
        }
    }
    let counts: Vec<u64> = by_consumer.values().copied().collect();
    assert_eq!(by_consumer.get("_anon"), Some(&2), "{by_consumer:?}");
    assert_eq!(
        by_consumer.len(),
        3,
        "two keys and the anonymous consumer: {by_consumer:?}"
    );
    assert!(
        counts.contains(&3) && counts.contains(&1),
        "{by_consumer:?}"
    );
    assert!(
        by_consumer
            .keys()
            .filter(|k| k.starts_with("apikey:"))
            .count()
            == 2,
        "named as the consumer series name them: {by_consumer:?}"
    );
}
