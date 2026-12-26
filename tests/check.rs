//! `edgeguard check`: the front-door check against real servers on loopback.
//!
//! - an eggrd TLS edge on its defaults, with the plain-HTTP redirect listener beside it, must come
//!   out with nothing failed;
//! - a server that gets everything wrong must fail exactly the checks it should, and be told so
//!   with names and never values;
//! - the check must stay passive: the requests one visit makes, and no others;
//! - `--public-only` must refuse a loopback target before connecting;
//! - the CLI's exit codes and JSON must be what a pipeline can rely on.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderValue, Request, Response};
use axum::routing::any;
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::watch;

use common::{Ca, Dir};
use edgeguard::config::Config;
use edgeguard::frontdoor::{
    self, Options, Report, Severity, Status, SystemResolver, EXT_BANNERS, EXT_CERT_TRUST,
    EXT_COOKIE_HTTPONLY, EXT_COOKIE_SECURE, EXT_CORS, EXT_CSP, EXT_CSP_INLINE, EXT_FRAMING,
    EXT_HSTS, EXT_HTTPS, EXT_NOSNIFF, EXT_REDIRECT,
};
use edgeguard::serve::{serve, ServeOpts};
use edgeguard::{build_router, build_state};

/// Requests a server saw: method, path and query, and whether an `Origin` came with it.
type Seen = Arc<Mutex<Vec<(String, String, bool)>>>;

fn record(seen: &Seen, req: &Request<Body>) {
    seen.lock().unwrap().push((
        req.method().to_string(),
        req.uri()
            .path_and_query()
            .map(|p| p.to_string())
            .unwrap_or_default(),
        req.headers().contains_key(header::ORIGIN),
    ));
}

/// A plain app: an HTML page that sets a cookie with no attributes.
async fn app() -> SocketAddr {
    let app = Router::new().fallback(any(|| async {
        let mut resp = Response::new(Body::from("<!doctype html><title>app</title>"));
        let h = resp.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        h.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("sid=v4lue; Path=/"),
        );
        resp
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

struct Site {
    https: SocketAddr,
    http: SocketAddr,
    ca: Ca,
    seen: Seen,
    plain_seen: Seen,
    _dir: Dir,
    _stop: watch::Sender<bool>,
}

impl Site {
    fn url(&self) -> String {
        format!("https://localhost:{}/", self.https.port())
    }

    fn options(&self, trust_ca: bool) -> Options {
        let mut opts = Options::new(Arc::new(SystemResolver::default()));
        opts.timeout = Duration::from_secs(5);
        opts.http_port = Some(self.http.port());
        if trust_ca {
            opts.extra_roots = rustls_pemfile::certs(&mut self.ca.pem.as_bytes())
                .map(|c| c.unwrap())
                .collect();
        }
        opts
    }
}

/// An eggrd edge on its defaults over TLS, with its HTTP→HTTPS redirect listener.
async fn eggrd_edge() -> Site {
    edgeguard::tls::init_crypto();
    let dir = Dir::new();
    let ca = Ca::new("check CA");
    let (cert, key) = dir.pair("server", &ca.server(&["localhost"]));
    let mut cfg = Config::default();
    cfg.server.upstream = format!("http://{}", app().await);
    cfg.auth.mode = "none".into();
    cfg.ratelimit.enabled = false;
    cfg.tls.enabled = true;
    let store =
        edgeguard::certstore::CertStore::load(&cert, &key, edgeguard::certstore::CertSource::File)
            .unwrap();
    let tls = edgeguard::tls::server_config_with_alpn(store, None, true).unwrap();
    let edge = build_router(build_state(Arc::new(cfg)).unwrap());

    let seen: Seen = Arc::default();
    let counted = {
        let seen = Arc::clone(&seen);
        Router::new().fallback(any(move |req: Request<Body>| {
            record(&seen, &req);
            let edge = edge.clone();
            async move {
                use tower::ServiceExt;
                edge.oneshot(req).await.unwrap()
            }
        }))
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(serve(
        listener,
        Some(tls),
        counted,
        ServeOpts::default(),
        rx.clone(),
    ));

    let redirect = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = redirect.local_addr().unwrap();
    let hosts = edgeguard::tls::RedirectHosts::new(&[], Default::default());
    tokio::spawn(edgeguard::tls::serve_redirect(
        redirect,
        https.port(),
        308,
        hosts,
        None,
        ServeOpts::default(),
        rx,
    ));

    Site {
        https,
        http,
        ca,
        seen,
        plain_seen: Arc::default(),
        _dir: dir,
        _stop: stop,
    }
}

/// A site that gets everything wrong: no security headers, version banners, a bare session
/// cookie, any origin reflected with credentials, and a plain-HTTP port that serves the page.
async fn careless_site() -> Site {
    edgeguard::tls::init_crypto();
    let dir = Dir::new();
    let ca = Ca::new("careless CA");
    let (cert, key) = dir.pair("server", &ca.server(&["localhost"]));

    let page = |seen: Seen| {
        Router::new().fallback(any(move |req: Request<Body>| {
            record(&seen, &req);
            let origin = req.headers().get(header::ORIGIN).cloned();
            async move {
                let mut resp = Response::new(Body::from("<!doctype html><title>careless</title>"));
                let h = resp.headers_mut();
                h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
                h.insert(header::SERVER, HeaderValue::from_static("nginx/1.18.0"));
                h.insert("x-powered-by", HeaderValue::from_static("Express"));
                h.insert(
                    header::SET_COOKIE,
                    HeaderValue::from_static("session=SECRET-COOKIE-VALUE; Path=/"),
                );
                if let Some(o) = origin {
                    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
                    h.insert(
                        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                        HeaderValue::from_static("true"),
                    );
                }
                resp
            }
        }))
    };

    let store =
        edgeguard::certstore::CertStore::load(&cert, &key, edgeguard::certstore::CertSource::File)
            .unwrap();
    let tls = edgeguard::tls::server_config_with_alpn(store, None, false).unwrap();
    let seen: Seen = Arc::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(serve(
        listener,
        Some(tls),
        page(Arc::clone(&seen)),
        ServeOpts::default(),
        rx,
    ));

    let plain_seen: Seen = Arc::default();
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = plain.local_addr().unwrap();
    let plain_app = page(Arc::clone(&plain_seen));
    tokio::spawn(async move { axum::serve(plain, plain_app).await.unwrap() });

    Site {
        https,
        http,
        ca,
        seen,
        plain_seen,
        _dir: dir,
        _stop: stop,
    }
}

fn result<'a>(report: &'a Report, id: &str) -> &'a frontdoor::CheckResult {
    report
        .results
        .iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("{id} missing from the report"))
}

#[tokio::test]
async fn an_eggrd_edge_on_its_defaults_fails_nothing() {
    let site = eggrd_edge().await;
    let report = frontdoor::check(&site.url(), &site.options(true))
        .await
        .unwrap();

    let failed: Vec<_> = report
        .results
        .iter()
        .filter(|r| matches!(r.status, Status::Fail | Status::Unknown))
        .collect();
    assert!(failed.is_empty(), "{}", report.render_text());
    assert_eq!((report.grade.as_str(), report.score), ("A", 100));

    // What was read off the handshake is real, not defaults.
    let tls = report.tls.as_ref().unwrap();
    assert_eq!(tls.version, "TLS 1.3");
    assert!(tls.not_after.unwrap() > report.checked_at);
    assert_eq!(result(&report, EXT_REDIRECT.id).status, Status::Pass);
    // The edge made the app's bare cookie Secure and HttpOnly.
    assert_eq!(result(&report, EXT_COOKIE_SECURE.id).status, Status::Pass);
    assert_eq!(result(&report, EXT_COOKIE_HTTPONLY.id).status, Status::Pass);
}

#[tokio::test]
async fn a_certificate_from_a_private_ca_is_untrusted_and_an_f() {
    let site = eggrd_edge().await;
    let report = frontdoor::check(&site.url(), &site.options(false))
        .await
        .unwrap();
    let trust = result(&report, EXT_CERT_TRUST.id);
    assert_eq!(trust.status, Status::Fail);
    assert!(
        trust.detail.contains("no publicly trusted CA"),
        "{}",
        trust.detail
    );
    assert_eq!(report.grade, "F");
    // The rest is still graded: the handshake went on so the headers could be read.
    assert_eq!(result(&report, EXT_HSTS.id).status, Status::Pass);
}

#[tokio::test]
async fn a_careless_site_fails_what_it_should_and_no_value_is_printed() {
    let site = careless_site().await;
    let report = frontdoor::check(&site.url(), &site.options(true))
        .await
        .unwrap();

    for (check, want) in [
        (EXT_HTTPS, Status::Pass),
        (EXT_CERT_TRUST, Status::Pass),
        (EXT_REDIRECT, Status::Fail),
        (EXT_HSTS, Status::Fail),
        (EXT_CSP, Status::Fail),
        (EXT_CSP_INLINE, Status::NotApplicable),
        (EXT_FRAMING, Status::Fail),
        (EXT_NOSNIFF, Status::Fail),
        (EXT_BANNERS, Status::Fail),
        (EXT_COOKIE_SECURE, Status::Fail),
        (EXT_COOKIE_HTTPONLY, Status::Fail),
        (EXT_CORS, Status::Fail),
    ] {
        assert_eq!(
            result(&report, check.id).status,
            want,
            "{}\n{}",
            check.id,
            report.render_text()
        );
    }
    assert_eq!(result(&report, EXT_CORS.id).severity, Severity::Medium);
    assert!(result(&report, EXT_BANNERS.id)
        .detail
        .contains("nginx/1.18.0"));
    assert!(result(&report, EXT_COOKIE_SECURE.id)
        .detail
        .contains("session"));
    assert_eq!(report.grade, "F");

    let json = serde_json::to_string(&report).unwrap();
    let text = report.render_text();
    assert!(
        !json.contains("SECRET-COOKIE-VALUE") && !text.contains("SECRET-COOKIE-VALUE"),
        "a cookie value reached the report"
    );
}

#[tokio::test]
async fn the_check_is_one_visit_and_nothing_more() {
    let site = careless_site().await;
    let url = format!("https://localhost:{}/account?tab=1", site.https.port());
    frontdoor::check(&url, &site.options(true)).await.unwrap();

    let https = site.seen.lock().unwrap().clone();
    assert_eq!(
        https,
        vec![
            ("GET".into(), "/account?tab=1".into(), false),
            ("GET".into(), "/account?tab=1".into(), true),
        ],
        "HTTPS: one visit, then the same URL with an Origin"
    );
    let plain = site.plain_seen.lock().unwrap().clone();
    assert_eq!(
        plain,
        vec![("GET".into(), "/account".into(), false)],
        "plain HTTP gets the path, never the query"
    );
}

// --- What is sent where, and every hop graded ---------------------------------------------

/// A TLS server for `localhost` with a certificate from `ca`, recording what it is asked for and
/// answering with `respond`. The watch sender keeps it serving.
async fn tls_server(
    ca: &Ca,
    dir: &Dir,
    name: &str,
    respond: impl Fn() -> Response<Body> + Clone + Send + Sync + 'static,
) -> (SocketAddr, Seen, watch::Sender<bool>) {
    edgeguard::tls::init_crypto();
    let (cert, key) = dir.pair(name, &ca.server(&["localhost"]));
    let store =
        edgeguard::certstore::CertStore::load(&cert, &key, edgeguard::certstore::CertSource::File)
            .unwrap();
    let tls = edgeguard::tls::server_config_with_alpn(store, None, false).unwrap();
    let seen: Seen = Arc::default();
    let app = {
        let seen = Arc::clone(&seen);
        Router::new().fallback(any(move |req: Request<Body>| {
            record(&seen, &req);
            let respond = respond.clone();
            async move { respond() }
        }))
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(serve(listener, Some(tls), app, ServeOpts::default(), rx));
    (addr, seen, stop)
}

fn redirect(to: String) -> impl Fn() -> Response<Body> + Clone + Send + Sync + 'static {
    move || {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = axum::http::StatusCode::MOVED_PERMANENTLY;
        resp.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_str(&to).unwrap());
        resp
    }
}

fn page() -> Response<Body> {
    let mut resp = Response::new(Body::from("<!doctype html><title>p</title>"));
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    resp
}

fn trusting(ca: &Ca) -> Options {
    let mut opts = Options::new(Arc::new(SystemResolver::default()));
    opts.timeout = Duration::from_secs(5);
    opts.extra_roots = rustls_pemfile::certs(&mut ca.pem.as_bytes())
        .map(|c| c.unwrap())
        .collect();
    opts
}

#[tokio::test]
async fn a_server_whose_certificate_is_refused_never_gets_the_query() {
    let site = eggrd_edge().await;
    let url = format!("https://localhost:{}/reset?token=S3CRET", site.https.port());
    let report = frontdoor::check(&url, &site.options(false)).await.unwrap();
    assert_eq!(result(&report, EXT_CERT_TRUST.id).status, Status::Fail);
    let seen = site.seen.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the edge was visited");
    for (_, path, _) in &seen {
        assert_eq!(path, "/reset", "an unverified server got {path}");
    }
    assert!(!serde_json::to_string(&report).unwrap().contains("S3CRET"));
}

#[tokio::test]
async fn a_later_hop_with_an_untrusted_certificate_fails_trust() {
    let dir = Dir::new();
    let (trusted, untrusted) = (Ca::new("trusted CA"), Ca::new("untrusted CA"));
    let (second, _, _stop2) = tls_server(&untrusted, &dir, "second", page).await;
    let (first, _, _stop1) = tls_server(
        &trusted,
        &dir,
        "first",
        redirect(format!("https://localhost:{}/", second.port())),
    )
    .await;
    let mut opts = trusting(&trusted);
    opts.http_port = Some(closed_port().await);
    let report = frontdoor::check(&format!("https://localhost:{}/", first.port()), &opts)
        .await
        .unwrap();
    let trust = result(&report, EXT_CERT_TRUST.id);
    assert_eq!(trust.status, Status::Fail, "{}", report.render_text());
    assert!(
        trust.detail.contains("after the redirect"),
        "{}",
        trust.detail
    );
    assert_eq!(report.grade, "F");
}

#[tokio::test]
async fn a_redirect_to_plain_http_counts_even_at_the_hop_limit() {
    let dir = Dir::new();
    let ca = Ca::new("CA");
    let (site, _, _stop) =
        tls_server(&ca, &dir, "site", redirect("http://localhost/".to_string())).await;
    let mut opts = trusting(&ca);
    opts.http_port = Some(closed_port().await);
    opts.max_redirects = 0;
    let report = frontdoor::check(&format!("https://localhost:{}/", site.port()), &opts)
        .await
        .unwrap();
    assert_eq!(
        result(&report, frontdoor::EXT_NO_DOWNGRADE.id).status,
        Status::Fail
    );
}

#[tokio::test]
async fn starting_from_http_follows_the_redirect_with_its_query() {
    let dir = Dir::new();
    let ca = Ca::new("CA");
    let (https, seen, _stop) = tls_server(&ca, &dir, "site", page).await;
    let to = format!("https://localhost:{}/page?item=7", https.port());
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_port = plain.local_addr().unwrap().port();
    let to2 = to.clone();
    let app = Router::new().fallback(any(move || {
        let to = to2.clone();
        async move { redirect(to)() }
    }));
    tokio::spawn(async move { axum::serve(plain, app).await.unwrap() });

    let report = frontdoor::check(&format!("http://localhost:{plain_port}/"), &trusting(&ca))
        .await
        .unwrap();
    assert_eq!(result(&report, EXT_REDIRECT.id).status, Status::Pass);
    let paths: Vec<String> = seen.lock().unwrap().iter().map(|s| s.1.clone()).collect();
    assert_eq!(paths.first().map(String::as_str), Some("/page?item=7"));
    assert_eq!(
        report.final_url.as_deref(),
        Some(format!("https://localhost:{}/page", https.port()).as_str()),
        "shown without its query"
    );
}

/// A port nothing listens on.
async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test]
async fn public_only_refuses_loopback_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(Mutex::new(0usize));
    {
        let accepted = Arc::clone(&accepted);
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                *accepted.lock().unwrap() += 1;
            }
        });
    }
    let mut opts = Options::new(Arc::new(SystemResolver { public_only: true }));
    opts.http_port = Some(port);
    let report = frontdoor::check(&format!("https://127.0.0.1:{port}/"), &opts)
        .await
        .unwrap();
    let https = result(&report, EXT_HTTPS.id);
    assert_eq!(https.status, Status::Fail);
    assert!(
        https.detail.contains("not a public address"),
        "{}",
        https.detail
    );
    assert_eq!(result(&report, EXT_REDIRECT.id).status, Status::Unknown);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        *accepted.lock().unwrap(),
        0,
        "a refused target was connected to"
    );
}

// --- The CLI ------------------------------------------------------------------------------

fn bin() -> tokio::process::Command {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_edgeguard"))
}

#[tokio::test]
async fn the_cli_prints_json_and_exits_by_threshold() {
    let site = careless_site().await;
    let dir = Dir::new();
    let ca = dir.write("ca.pem", &site.ca.pem);
    let base = |extra: &[&str]| {
        let mut cmd = bin();
        cmd.args(["check", &site.url(), "--ca", &ca, "--timeout", "5"])
            .args(["--http-port", &site.http.port().to_string()])
            .args(extra);
        cmd
    };

    let out = base(&["--json"]).output().await.unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "a high failure fails the default threshold"
    );
    let report: Report = serde_json::from_slice(&out.stdout).expect("--json prints a report");
    assert_eq!(report.version, frontdoor::REPORT_VERSION);
    assert_eq!(report.grade, "F");

    let out = base(&["--fail-on", "never"]).output().await.unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("✗ EG-EXT-021"), "{text}");
    assert!(text.contains("fix: EG-HARD-140"), "{text}");
}

#[tokio::test]
async fn the_cli_refuses_what_it_cannot_check_with_exit_2() {
    for args in [
        vec!["check", "https://user:pw@example.com/"],
        vec!["check", "ftp://example.com/"],
    ] {
        let out = bin().args(&args).output().await.unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
    let out = bin().args(["check"]).output().await.unwrap();
    assert!(!out.status.success(), "no URL must not succeed");
    let out = bin()
        .args(["check", "https://example.com", "--fail-on", "sometimes"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success(), "a bad --fail-on must not succeed");
}
