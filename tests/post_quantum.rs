//! Post-quantum key exchange on the TLS listener (`[tls] post_quantum`).
//!
//! Real handshakes, in process, against `edgeguard::serve::serve` with the listener's own
//! `ServerConfig`: a client that offers only the hybrid `X25519MLKEM768` gets it with `"prefer"`
//! and is refused with `"off"`; a classical X25519 client is served by both. Each successful
//! handshake is counted by its group, and the request carries the group (what the access log
//! records as `tls_group`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Request;
use axum::routing::get;
use axum::Router;
use edgeguard::serve::{serve, ServeOpts};
use edgeguard::tls::PostQuantum;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// `/` answers with the key-exchange group the request's connection negotiated.
fn app() -> Router {
    Router::new().route(
        "/",
        get(|req: Request| async move {
            req.extensions()
                .get::<edgeguard::serve::TlsGroup>()
                .map(|g| g.0)
                .unwrap_or("none")
        }),
    )
}

struct Edge {
    addr: SocketAddr,
    metrics: edgeguard::metrics::Metrics,
    roots: rustls::RootCertStore,
    _shutdown: watch::Sender<bool>,
    /// The certificate and its private key: removed with the edge.
    dir: PathBuf,
}

impl Drop for Edge {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn edge(pq: PostQuantum) -> Edge {
    edgeguard::tls::init_crypto();
    let dir = std::env::temp_dir().join(format!(
        "eg-pq-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("cert.pem").to_string_lossy().into_owned();
    let key = dir.join("key.pem").to_string_lossy().into_owned();
    edgeguard::selfsigned::write_to(&["localhost".to_string()], 30, &cert, &key).unwrap();
    let store =
        edgeguard::certstore::CertStore::load(&cert, &key, edgeguard::certstore::CertSource::File)
            .unwrap();
    let server = edgeguard::tls::server_config_with_options(store, None, false, pq).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut std::fs::read(&cert).unwrap().as_slice()) {
        roots.add(c.unwrap()).unwrap();
    }

    let metrics = edgeguard::metrics::Metrics::new();
    let opts = ServeOpts {
        stats: metrics.listener_stats("public"),
        ..ServeOpts::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    tokio::spawn(serve(listener, Some(server), app(), opts, rx));
    Edge {
        addr,
        metrics,
        roots,
        _shutdown: shutdown,
        dir,
    }
}

/// A client that offers exactly `groups`, in that order.
fn client(e: &Edge, groups: Vec<&'static dyn SupportedKxGroup>) -> tokio_rustls::TlsConnector {
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: groups,
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(e.roots.clone())
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// Handshake with `groups`, then `GET /`: the group the client saw negotiated and the one the edge
/// attached to the request; `Err` with the handshake's error.
async fn handshake(
    e: &Edge,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Result<(String, String), std::io::Error> {
    let tcp = TcpStream::connect(e.addr).await.unwrap();
    let mut s = client(e, groups)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await?;
    let negotiated = format!(
        "{:?}",
        s.get_ref()
            .1
            .negotiated_key_exchange_group()
            .expect("a TLS 1.3 handshake negotiates a group")
            .name()
    );
    s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    s.read_to_string(&mut response).await.ok();
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((negotiated, body))
}

fn ml_kem_only() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519MLKEM768]
}

fn classical() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519]
}

async fn counted(e: &Edge, group: &str, n: u64) {
    let line = format!(
        "edgeguard_tls_handshake_groups_total{{listener=\"public\",group=\"{group}\"}} {n}\n"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while !e.metrics.render().contains(&line) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never: {line}{}", e.metrics.render()));
}

#[tokio::test]
async fn prefer_gives_an_ml_kem_client_the_hybrid_group_and_a_classical_one_x25519() {
    let e = edge(PostQuantum::Prefer).await;
    let (negotiated, seen) = handshake(&e, ml_kem_only())
        .await
        .expect("a client offering only X25519MLKEM768 is served with prefer");
    assert_eq!(negotiated, "X25519MLKEM768");
    assert_eq!(seen, "X25519MLKEM768", "the request carries the group");

    let (negotiated, seen) = handshake(&e, classical())
        .await
        .expect("a classical client is served with prefer");
    assert_eq!(negotiated, "X25519");
    assert_eq!(seen, "X25519");

    // A client offering both, hybrid first (what browsers and OpenSSL 3.5 send), gets the hybrid.
    let both = vec![kx_group::X25519MLKEM768, kx_group::X25519];
    let (negotiated, _) = handshake(&e, both).await.unwrap();
    assert_eq!(negotiated, "X25519MLKEM768");

    counted(&e, "X25519MLKEM768", 2).await;
    counted(&e, "X25519", 1).await;
    counted(&e, "secp256r1", 0).await;
}

#[tokio::test]
async fn off_refuses_an_ml_kem_only_client_and_serves_a_classical_one() {
    let e = edge(PostQuantum::Off).await;
    let refused = handshake(&e, ml_kem_only()).await;
    assert!(
        refused.is_err(),
        "a client offering only X25519MLKEM768 must fail with post_quantum = \"off\": {refused:?}"
    );

    let (negotiated, seen) = handshake(&e, classical())
        .await
        .expect("a classical client is served with off");
    assert_eq!(negotiated, "X25519");
    assert_eq!(seen, "X25519");

    // Hybrid first, X25519 beside it: the edge picks X25519, as 0.7 did.
    let both = vec![kx_group::X25519MLKEM768, kx_group::X25519];
    let (negotiated, _) = handshake(&e, both).await.unwrap();
    assert_eq!(negotiated, "X25519");

    counted(&e, "X25519", 2).await;
    counted(&e, "X25519MLKEM768", 0).await;
}
