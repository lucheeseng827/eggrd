//! EG-HARD-125: the one-time-code preset, run as the checklist prints it.
//!
//! The config is read out of `docs/security/HARDENING-CHECKLIST.md` itself, so the block a reader
//! copies is the block this test enforces: sending a code is refused on the fourth try within the
//! burst, with a `Retry-After` measured in minutes, and checking a code has a bucket of its own.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;

use edgeguard::config::Config;
use edgeguard::{build_router, build_state};

/// The first ```toml block under the `### EG-HARD-125` heading.
fn preset() -> String {
    // LF line endings first: a Windows checkout (core.autocrlf) gives the file CRLF, and the
    // "```toml\n" marker below is then never found.
    let doc = include_str!("../docs/security/HARDENING-CHECKLIST.md").replace("\r\n", "\n");
    let item = doc
        .split("\n### ")
        .find(|s| s.starts_with("EG-HARD-125 "))
        .expect("EG-HARD-125 is in the checklist");
    let block = item
        .split("```toml\n")
        .nth(1)
        .expect("EG-HARD-125 has a TOML block");
    block.split("```").next().unwrap().to_string()
}

async fn upstream() -> SocketAddr {
    let app = Router::new().fallback(|| async { "ok" });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn edge() -> SocketAddr {
    let mut cfg: Config = toml::from_str(&preset()).expect("the preset parses as a config");
    cfg.server.upstream = format!("http://{}", upstream().await);
    cfg.auth.mode = "none".into();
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

async fn post(edge: SocketAddr, path: &str) -> (u16, Option<u64>) {
    let resp = edgeguard::tls::reqwest_client()
        .post(format!("http://{edge}{path}"))
        .send()
        .await
        .unwrap();
    let retry = resp
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().parse::<u64>().unwrap());
    (resp.status().as_u16(), retry)
}

#[test]
fn the_preset_names_both_routes() {
    let cfg: Config = toml::from_str(&preset()).unwrap();
    let names: Vec<&str> = cfg
        .ratelimit
        .routes
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(names, ["otp-send", "otp-verify"]);
}

#[tokio::test]
async fn sending_is_refused_on_the_fourth_try_and_checking_is_not() {
    let edge = edge().await;
    for i in 1..=3 {
        assert_eq!(
            post(edge, "/api/otp/send").await.0,
            200,
            "send {i} is admitted"
        );
    }
    let (status, retry) = post(edge, "/api/otp/send").await;
    assert_eq!(status, 429, "the fourth send is refused");
    let retry = retry.expect("a 429 says when to come back");
    assert!(
        (60..=12 * 60).contains(&retry),
        "5/hour refills one send every 12 minutes, so the wait is minutes: got {retry}s"
    );

    // Checking a code draws on its own bucket: the sends did not use it up.
    for i in 1..=5 {
        assert_eq!(
            post(edge, "/api/otp/verify").await.0,
            200,
            "verify {i} is admitted"
        );
    }
    assert_eq!(
        post(edge, "/api/otp/verify").await.0,
        429,
        "the sixth check within the burst is refused"
    );
}
