//! Connectors (experimental, 0.8): an app that takes no inbound connections, published through a
//! connector that dials out to the edge.
//!
//! `edgeguard connect` runs next to the app. It dials the edge's `[connect] listen` address over
//! TLS, presenting a client certificate from the CA the edge's `connect.ca_path` names, and
//! verifying the edge's certificate against its own `--ca`. Both sides offer ALPN [`ALPN`] and
//! nothing else. On that connection the roles swap: the edge is the HTTP/2 client and the
//! connector the server, so the edge sends the app's requests down a connection the app's side
//! opened, and no firewall in front of the app has to let anything in. The connector forwards
//! each request to the app (`--upstream`) over HTTP/1.1 and streams the answer back.
//!
//! The edge names a connection by its certificate (`[[connect.connectors]] allowed`), keeps one per
//! connector (a new one replaces the last: a connector restarted before the edge noticed the old
//! connection die), and sends `connector://<name>` targets through it. Both sides ping every
//! [`PING_EVERY`] and drop a connection that does not answer within [`PING_TIMEOUT`]; the
//! connector then dials again, backing off from 1 s to 30 s. While no connector is connected, a
//! request for it fails as a target that refuses connections does ([`NotConnected`]): a pool
//! tries its next target.
//!
//! The edge checks an open connection's certificate again every [`RECHECK_EVERY`]. Once it is no
//! longer good, the connection gets no new requests, those in flight have [`EXPIRED_GRACE`] to
//! finish, and it is closed.
//!
//! Not in 0.8: WebSocket and other upgrades through a connector (HTTP/2 would need extended
//! CONNECT), an `https://` app behind a connector, more than one connector per name, and
//! enrolment, issuing a connector its certificate, which is the control plane's.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::body::Body;
use axum::http::{header, HeaderValue, Request, Response, StatusCode, Uri, Version};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tracing::{info, warn};

use crate::certstore::CertInfo;
use crate::client_auth::{ClientCert, NamePattern};
use crate::config::ConnectCfg;

/// The ALPN protocol both sides offer, and the only one: a connection that negotiates anything
/// else, or nothing, is not a connector's. Versioned, so a later protocol can be told apart.
pub const ALPN: &[u8] = b"eggrd-connect/1";

/// How often each side pings the other over an idle connection.
pub const PING_EVERY: Duration = Duration::from_secs(20);
/// How long a ping may go unanswered before the connection is dropped.
pub const PING_TIMEOUT: Duration = Duration::from_secs(10);
/// TCP connect and TLS handshake, each.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in progress on the connect port at once. Anyone who reaches the port can start one,
/// so past this a new connection is closed at once rather than held for HANDSHAKE_TIMEOUT.
pub const MAX_HANDSHAKES: usize = 64;
/// How often the edge checks an open connection's certificate again, as at its handshake: a
/// connection lasts for days, and the certificate can expire meanwhile.
pub const RECHECK_EVERY: Duration = Duration::from_secs(10);
/// How long requests in flight have to finish once a connection's certificate is no longer good.
pub const EXPIRED_GRACE: Duration = Duration::from_secs(30);
/// The connector's wait before dialling again: from the first, doubling to the last.
const BACKOFF_FIRST: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The connector a target URL names: `connector://<name>`.
pub fn target_name(url: &str) -> Option<&str> {
    url.strip_prefix("connector://")
        .map(|name| name.trim_end_matches('/'))
}

/// A connector name: what follows `connector://`, so a URL's host. Lowercase letters, digits and
/// `-`, neither first nor last, at most 63 bytes.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    anyhow::ensure!(
        ok,
        "connector name {name:?}: lowercase letters, digits and '-' (not first or last), at most \
         63 of them"
    );
    Ok(())
}

/// No connector is connected as the name a request is for. Classified as a failed connection
/// ([`crate::upstream::UpstreamResult::classify`]), since nothing reached the app: a pool tries its
/// next target.
#[derive(Debug)]
pub struct NotConnected(pub String);

impl std::fmt::Display for NotConnected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no connector is connected as {:?}", self.0)
    }
}

impl std::error::Error for NotConnected {}

/// Whether `e`, or an error under it, is [`NotConnected`]: the request found no open connection
/// for its connector.
pub fn is_not_connected(e: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(e), |e| e.source()).any(|e| e.is::<NotConnected>())
}

/// A request a connector does not carry in 0.8.
#[derive(Debug)]
pub struct Unsupported(&'static str);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Unsupported {}

/// `[connect]`, checked: what the edge's listener needs.
pub struct Settings {
    pub listen: SocketAddr,
    pub cert_path: String,
    pub key_path: String,
    pub ca_path: String,
    /// Each connector's name and the certificate names that may serve as it, in config order.
    connectors: Vec<(String, Vec<NamePattern>)>,
    /// [`RECHECK_EVERY`], but for tests.
    pub recheck_every: Duration,
    /// [`EXPIRED_GRACE`], but for tests.
    pub expired_grace: Duration,
}

impl Settings {
    /// `None` when `[connect]` is off.
    pub fn from_cfg(cfg: &ConnectCfg) -> Result<Option<Settings>> {
        if !cfg.enabled {
            return Ok(None);
        }
        let listen = cfg
            .listen
            .parse()
            .with_context(|| format!("connect.listen = {:?} is not an address:port", cfg.listen))?;
        for (key, value) in [
            ("cert_path", &cfg.cert_path),
            ("key_path", &cfg.key_path),
            ("ca_path", &cfg.ca_path),
        ] {
            anyhow::ensure!(
                !value.is_empty(),
                "connect.{key} is required with [connect] enabled"
            );
        }
        anyhow::ensure!(
            !cfg.connectors.is_empty(),
            "[connect] is enabled with no [[connect.connectors]]: no connector could serve anything"
        );
        let mut connectors = Vec::with_capacity(cfg.connectors.len());
        for c in &cfg.connectors {
            check_name(&c.name).context("connect.connectors[].name")?;
            anyhow::ensure!(
                !connectors.iter().any(|(n, _)| n == &c.name),
                "connect.connectors lists {:?} twice",
                c.name
            );
            anyhow::ensure!(
                !c.allowed.is_empty(),
                "connect.connectors {:?} has no allowed names: the CA alone does not say which \
                 connector a certificate is",
                c.name
            );
            let allowed = c
                .allowed
                .iter()
                .map(|p| NamePattern::parse("connect.connectors[].allowed", p))
                .collect::<Result<Vec<_>>>()?;
            connectors.push((c.name.clone(), allowed));
        }
        Ok(Some(Settings {
            listen,
            cert_path: cfg.cert_path.clone(),
            key_path: cfg.key_path.clone(),
            ca_path: cfg.ca_path.clone(),
            connectors,
            recheck_every: RECHECK_EVERY,
            expired_grace: EXPIRED_GRACE,
        }))
    }

    /// The connector a verified certificate serves as: the first whose `allowed` matches one of
    /// its names.
    pub fn connector_for(&self, cert: &ClientCert) -> Option<&str> {
        self.connectors
            .iter()
            .find(|(_, allowed)| {
                cert.identities()
                    .any(|name| allowed.iter().any(|p| p.matches(name)))
            })
            .map(|(name, _)| name.as_str())
    }

    pub fn names(&self) -> Vec<&str> {
        self.connectors.iter().map(|(n, _)| n.as_str()).collect()
    }
}

/// Every `connector://` target in `cfg`: `server.upstream`, then the routes' targets and backups.
pub fn targets_in(cfg: &crate::config::Config) -> Vec<&str> {
    std::iter::once(cfg.server.upstream.as_str())
        .chain(cfg.upstreams.iter().flat_map(|u| {
            std::iter::once(u.target.as_str())
                .chain(u.targets.iter().map(|t| t.url.as_str()))
                .chain(u.backup.iter().map(|t| t.url.as_str()))
        }))
        .filter_map(target_name)
        .collect()
}

/// Refuse a `connector://` target `[connect]` does not provide.
pub fn check_targets(cfg: &crate::config::Config) -> Result<()> {
    for name in targets_in(cfg) {
        anyhow::ensure!(
            cfg.connect.enabled,
            "an upstream is connector://{name}, but [connect] is not enabled"
        );
        anyhow::ensure!(
            cfg.connect.connectors.iter().any(|c| c.name == name),
            "an upstream is connector://{name}, but [[connect.connectors]] has no connector \
             named {name:?}"
        );
    }
    Ok(())
}

/// The connectors connected now, each with the HTTP/2 client half of its connection.
#[derive(Default)]
pub struct Registry {
    live: Mutex<HashMap<String, Live>>,
    next: AtomicU64,
}

struct Live {
    id: u64,
    sender: SendRequest<Body>,
}

impl Registry {
    /// Make `sender` the connection for `name`, replacing the one before (dropped, so its
    /// connection closes). The id is what [`Registry::unregister`] takes.
    fn register(&self, name: &str, sender: SendRequest<Body>) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let old = self
            .live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.to_string(), Live { id, sender });
        if old.is_some() {
            info!(
                connector = name,
                "a new connection replaces the connector's last one"
            );
        }
        id
    }

    /// Forget `name`'s connection, if it is still connection `id` and not one that replaced it.
    fn unregister(&self, name: &str, id: u64) {
        let mut live = self.live.lock().unwrap_or_else(|p| p.into_inner());
        if live.get(name).is_some_and(|l| l.id == id) {
            live.remove(name);
        }
    }

    /// Whether a connector is connected as `name`.
    pub fn connected(&self, name: &str) -> bool {
        self.sender(name).is_some_and(|s| !s.is_closed())
    }

    fn sender(&self, name: &str) -> Option<SendRequest<Body>> {
        self.live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(name)
            .map(|l| l.sender.clone())
    }

    /// Send `req`, for `connector://<name>/...`, through that connector.
    pub async fn send(
        &self,
        name: &str,
        req: Request<Body>,
    ) -> Result<Response<Incoming>, BoxError> {
        if req.headers().contains_key(header::UPGRADE) {
            return Err(Box::new(Unsupported(
                "an upgrade (a WebSocket) through a connector is not supported in 0.8",
            )));
        }
        let Some(mut sender) = self.sender(name) else {
            return Err(Box::new(NotConnected(name.to_string())));
        };
        // Nothing has been sent when this fails, so it is a connection that is not there.
        if sender.ready().await.is_err() {
            return Err(Box::new(NotConnected(name.to_string())));
        }
        let (mut parts, body) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .to_string();
        // HTTP/2 needs a scheme and an authority; the connector reads the path alone.
        parts.uri = format!("http://{name}{path}").parse::<Uri>()?;
        parts.version = Version::HTTP_2;
        Ok(sender
            .send_request(Request::from_parts(parts, body))
            .await?)
    }
}

/// The edge's listener for connectors, bound: startup fails when it cannot be.
pub struct Listener {
    tcp: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    /// What the handshake checks a connector's certificate with, to check it again later.
    verifier: Arc<dyn ClientCertVerifier>,
    settings: Arc<Settings>,
}

impl Listener {
    pub async fn bind(settings: Settings) -> Result<Listener> {
        let verifier = client_verifier(&settings)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(
            &settings,
            Arc::clone(&verifier),
        )?));
        let tcp = TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("binding connect.listen {}", settings.listen))?;
        Ok(Listener {
            tcp,
            acceptor,
            verifier,
            settings: Arc::new(settings),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.tcp.local_addr()?)
    }

    /// Accept connectors until `stop` flips. The connections are dropped with the task, so `stop`
    /// is the signal that comes after the public listener has drained: a request still in flight
    /// to a connector finishes.
    pub async fn run(self, registry: Arc<Registry>, mut stop: watch::Receiver<bool>) {
        warn!(
            listen = %self.settings.listen,
            connectors = ?self.settings.names(),
            "accepting connectors: experimental, the protocol may change before 1.0"
        );
        let mut tasks = tokio::task::JoinSet::new();
        let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES));
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                accepted = self.tcp.accept() => match accepted {
                    Ok((tcp, peer)) => {
                        let _ = tcp.set_nodelay(true);
                        let Ok(slot) = Arc::clone(&handshakes).try_acquire_owned() else {
                            tracing::debug!(%peer, "closed a connection to the connect port: too many handshakes in progress");
                            continue;
                        };
                        tasks.spawn(accept(
                            self.acceptor.clone(),
                            Arc::clone(&self.verifier),
                            tcp,
                            peer,
                            Arc::clone(&self.settings),
                            Arc::clone(&registry),
                            slot,
                        ));
                    }
                    Err(e) => {
                        warn!(error = %e, "accepting a connector's connection failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
}

/// One connector's connection: TLS, which certificate it is, then the edge's HTTP/2 client over
/// it, registered for as long as it lasts and its certificate is good.
async fn accept(
    acceptor: tokio_rustls::TlsAcceptor,
    verifier: Arc<dyn ClientCertVerifier>,
    tcp: TcpStream,
    peer: SocketAddr,
    settings: Arc<Settings>,
    registry: Arc<Registry>,
    handshake: tokio::sync::OwnedSemaphorePermit,
) {
    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            warn!(%peer, error = %e, "a connector's TLS handshake failed");
            return;
        }
        Err(_) => {
            warn!(%peer, "a connector's TLS handshake timed out");
            return;
        }
    };
    // The handshake is over, well or not: its slot is free for the next.
    drop(handshake);
    let (_, conn) = tls.get_ref();
    if conn.alpn_protocol() != Some(ALPN) {
        warn!(%peer, "refused a connection on the connect port that did not speak eggrd-connect/1");
        return;
    }
    // The verifier requires one, from connect.ca_path.
    let chain: Vec<CertificateDer<'static>> = conn
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|c| c.clone().into_owned())
        .collect();
    let Some(leaf) = chain.first() else {
        return;
    };
    let cert = ClientCert::from_der(leaf);
    let identity = cert
        .identities()
        .next()
        .map_or_else(|| format!("sha256:{}", cert.sha256), str::to_string);
    let Some(name) = settings.connector_for(&cert).map(str::to_string) else {
        warn!(
            %peer,
            certificate = %identity,
            "refused a connector: connect.ca_path issued its certificate, but no \
             [[connect.connectors]] allows any of its names"
        );
        return;
    };
    let expires_in_days = expires_in_days(&chain);
    let (tls, cut, closed) = tunnel(tls);
    let (sender, connection) = match hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(PING_EVERY)
        .keep_alive_timeout(PING_TIMEOUT)
        .keep_alive_while_idle(true)
        .handshake::<_, Body>(TokioIo::new(tls))
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            warn!(connector = %name, %peer, error = %e, "the HTTP/2 handshake with a connector failed");
            return;
        }
    };
    let id = registry.register(&name, sender);
    info!(connector = %name, %peer, certificate = %identity, expires_in_days, "connector connected");
    let over = async {
        // Over for new requests: the connector is gone, a new connection replaced this one, or
        // its certificate is no longer good.
        let ended = connection.await;
        registry.unregister(&name, id);
        match ended {
            Ok(()) => info!(connector = %name, %peer, "connector disconnected"),
            Err(e) => info!(connector = %name, %peer, error = %e, "connector disconnected"),
        }
        // Over for the requests in flight too.
        let _ = closed.await;
    };
    tokio::pin!(over);
    let refused = tokio::select! {
        () = &mut over => return,
        e = until_refused(&*verifier, &chain, settings.recheck_every) => e,
    };
    warn!(
        connector = %name,
        %peer,
        certificate = %identity,
        error = %refused,
        "a connector's certificate is no longer good: closing its connection. It needs a new \
         certificate, and `edgeguard connect` a restart to use it"
    );
    registry.unregister(&name, id);
    if tokio::time::timeout(settings.expired_grace, &mut over)
        .await
        .is_err()
    {
        warn!(
            connector = %name,
            %peer,
            after = ?settings.expired_grace,
            "cut the requests still in flight on a connection whose certificate is no longer good"
        );
        let _ = cut.send(());
    }
}

/// Days until the first certificate of `chain` expires. [`until_refused`] ends the connection then,
/// or later if the connector sent one that its path to the CA does not need.
fn expires_in_days(chain: &[CertificateDer<'static>]) -> Option<i64> {
    let now = crate::acme_budget::now_unix();
    chain
        .iter()
        .filter_map(|c| CertInfo::from_der(c).ok())
        .map(|c| c.days_left(now))
        .min()
}

/// Wait until `verifier` refuses `chain`, which it accepted at the handshake: the certificate, or
/// one between it and the CA, has expired. Checked by the clock each time, not with a timer to the
/// expiry, so a clock that is set or a machine that slept changes nothing.
async fn until_refused(
    verifier: &dyn ClientCertVerifier,
    chain: &[CertificateDer<'static>],
    every: Duration,
) -> rustls::Error {
    loop {
        tokio::time::sleep(every).await;
        if let Err(e) = verifier.verify_client_cert(&chain[0], &chain[1..], UnixTime::now()) {
            return e;
        }
    }
}

/// `io`, with a way to cut it and a way to know it is gone. hyper runs an HTTP/2 client connection
/// in a task of its own, which ends when the last request on it does and cannot be stopped sooner.
///
/// Sending on the first channel fails every read and write from then on; dropping it does nothing.
/// The second ends once hyper has let go of `io`.
fn tunnel<T>(
    io: T,
) -> (
    Tunnel<T>,
    oneshot::Sender<()>,
    oneshot::Receiver<Infallible>,
) {
    let (cut_tx, cut) = oneshot::channel();
    let (open, closed) = oneshot::channel();
    let tunnel = Tunnel {
        io,
        cut: Cut::Listening(cut),
        _open: open,
    };
    (tunnel, cut_tx, closed)
}

struct Tunnel<T> {
    io: T,
    cut: Cut,
    /// Dropped with the tunnel, which is what the other end waits for.
    _open: oneshot::Sender<Infallible>,
}

enum Cut {
    Listening(oneshot::Receiver<()>),
    /// Nobody can cut it any more.
    Never,
    Done,
}

impl<T> Tunnel<T> {
    /// Fails once the tunnel is cut; until then, wakes the caller when it is. Every read and write
    /// asks, since a connection stuck on a write reads nothing.
    fn check(&mut self, cx: &mut TaskContext<'_>) -> std::io::Result<()> {
        if let Cut::Listening(rx) = &mut self.cut {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Ok(()),
                Poll::Ready(Ok(())) => self.cut = Cut::Done,
                Poll::Ready(Err(_)) => self.cut = Cut::Never,
            }
        }
        match self.cut {
            Cut::Done => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "the edge cut the connection",
            )),
            _ => Ok(()),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tunnel<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tunnel<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn roots(path: &str, setting: &str) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in crate::tls::load_certs(path).with_context(|| setting.to_string())? {
        roots
            .add(cert)
            .with_context(|| format!("{setting} {path}: not a usable CA"))?;
    }
    Ok(roots)
}

fn client_verifier(s: &Settings) -> Result<Arc<dyn ClientCertVerifier>> {
    WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots(&s.ca_path, "connect.ca_path")?),
        Arc::new(crate::tls::provider()),
    )
    .build()
    .context("building the connectors' certificate verifier")
}

fn server_config(s: &Settings, verifier: Arc<dyn ClientCertVerifier>) -> Result<ServerConfig> {
    let provider = Arc::new(crate::tls::provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            crate::tls::load_certs(&s.cert_path).context("connect.cert_path")?,
            crate::tls::load_key(&s.key_path).context("connect.key_path")?,
        )
        .context("connect.cert_path and key_path")?;
    // A connector stays connected for days, so a full handshake on each dial costs nothing.
    crate::tls::no_resumption(&mut cfg);
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(cfg)
}

/// `edgeguard connect`'s settings.
#[derive(Debug, Clone)]
pub struct ConnectorOpts {
    /// The edge's `[connect] listen`, as `host:port`.
    pub edge: String,
    /// The name the edge's certificate is checked for. Default: `edge`'s host.
    pub server_name: Option<String>,
    /// The app: `http://host:port`, optionally with a path prefix.
    pub upstream: String,
    /// This connector's certificate and key, which the edge's `connect.ca_path` issued.
    pub cert_path: String,
    pub key_path: String,
    /// The CA the edge's certificate is checked against.
    pub ca_path: String,
}

/// A connector, checked and loaded: dial with [`Connector::run`].
pub struct Connector {
    edge: String,
    server_name: ServerName<'static>,
    tls: tokio_rustls::TlsConnector,
    upstream: Arc<str>,
    app: hyper_util::client::legacy::Client<
        hyper_util::client::legacy::connect::HttpConnector,
        Incoming,
    >,
}

impl Connector {
    /// Check `opts` and load its files, so a mistake fails at once, not on the first dial.
    pub fn new(opts: &ConnectorOpts) -> Result<Connector> {
        let host = opts
            .edge
            .rsplit_once(':')
            .map(|(host, _)| host.trim_start_matches('[').trim_end_matches(']'))
            .with_context(|| format!("--edge {:?} must be host:port", opts.edge))?;
        let server_name =
            ServerName::try_from(opts.server_name.as_deref().unwrap_or(host).to_string())
                .context("the edge's name to check its certificate for (--server-name)")?;
        let upstream = opts.upstream.trim_end_matches('/');
        let uri: Uri = upstream
            .parse()
            .with_context(|| format!("--upstream {:?} is not a URL", opts.upstream))?;
        anyhow::ensure!(
            uri.scheme_str() == Some("http") && uri.host().is_some(),
            "--upstream {:?} must be http://host[:port]: an https:// app behind a connector is not \
             supported in 0.8",
            opts.upstream
        );
        let provider = Arc::new(crate::tls::provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots(&opts.ca_path, "--ca")?)
            .with_client_auth_cert(
                crate::tls::load_certs(&opts.cert_path).context("--cert")?,
                crate::tls::load_key(&opts.key_path).context("--key")?,
            )
            .context("--cert and --key")?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Connector {
            edge: opts.edge.clone(),
            server_name,
            tls: tokio_rustls::TlsConnector::from(Arc::new(tls)),
            upstream: upstream.into(),
            app: hyper_util::client::legacy::Client::builder(TokioExecutor::new())
                .build_http::<Incoming>(),
        })
    }

    /// Dial the edge and serve it, dialling again whenever the connection ends, until `shutdown`
    /// flips.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let mut backoff = BACKOFF_FIRST;
        loop {
            let started = Instant::now();
            match self.serve_once(&mut shutdown).await {
                Ok(true) => return,
                Ok(false) => info!(edge = %self.edge, "the edge closed the tunnel"),
                Err(e) => warn!(edge = %self.edge, error = format!("{e:#}"), "the tunnel failed"),
            }
            // A connection that lasted starts the backoff over: the next failure is news.
            if started.elapsed() > BACKOFF_MAX {
                backoff = BACKOFF_FIRST;
            }
            info!(edge = %self.edge, in_secs = backoff.as_secs(), "dialling the edge again");
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = shutdown.changed() => return,
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }

    /// One connection, served until it ends. `Ok(true)` when it ended for `shutdown`.
    async fn serve_once(&self, shutdown: &mut watch::Receiver<bool>) -> Result<bool> {
        let tcp = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&self.edge))
            .await
            .context("connecting to the edge timed out")?
            .with_context(|| format!("connecting to the edge at {}", self.edge))?;
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            self.tls.connect(self.server_name.clone(), tcp),
        )
        .await
        .context("the TLS handshake with the edge timed out")?
        .context("the TLS handshake with the edge")?;
        anyhow::ensure!(
            tls.get_ref().1.alpn_protocol() == Some(ALPN),
            "the edge did not agree to eggrd-connect/1: is [connect] enabled there, and is {} its \
             connect.listen?",
            self.edge
        );
        info!(edge = %self.edge, upstream = %self.upstream, "connected to the edge");
        let (app, upstream) = (self.app.clone(), Arc::clone(&self.upstream));
        let service =
            hyper::service::service_fn(move |req| forward(app.clone(), Arc::clone(&upstream), req));
        let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(PING_EVERY)
            .keep_alive_timeout(PING_TIMEOUT)
            .max_concurrent_streams(256)
            .serve_connection(TokioIo::new(tls), service);
        tokio::pin!(conn);
        tokio::select! {
            ended = conn.as_mut() => {
                ended.context("the tunnel")?;
                Ok(false)
            }
            _ = shutdown.changed() => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_secs(10), conn).await;
                Ok(true)
            }
        }
    }
}

/// One request from the edge, to the app, and its answer back.
async fn forward(
    app: hyper_util::client::legacy::Client<
        hyper_util::client::legacy::connect::HttpConnector,
        Incoming,
    >,
    upstream: Arc<str>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    parts.uri = match format!("{upstream}{path}").parse() {
        Ok(uri) => uri,
        Err(_) => return Ok(bad_gateway("the request's path is not a URL path")),
    };
    // To the app over HTTP/1.1, which sets Host from the URL.
    parts.version = Version::HTTP_11;
    match app.request(Request::from_parts(parts, body)).await {
        Ok(resp) => Ok(resp.map(Body::new)),
        Err(e) => {
            warn!(
                upstream = %upstream,
                error = crate::upstream::error_chain(&e),
                "the app behind this connector did not answer"
            );
            Ok(bad_gateway("the app behind this connector did not answer"))
        }
    }
}

fn bad_gateway(why: &str) -> Response<Body> {
    let mut resp = Response::new(Body::from(format!("Bad Gateway: {why}\n")));
    *resp.status_mut() = StatusCode::BAD_GATEWAY;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConnectorCfg;

    #[test]
    fn not_connected_is_found_under_other_errors_and_nothing_else_is_it() {
        let away = NotConnected("orders".into());
        assert!(is_not_connected(&away));
        #[derive(Debug)]
        struct Sending(NotConnected);
        impl std::fmt::Display for Sending {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("sending")
            }
        }
        impl std::error::Error for Sending {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        assert!(
            is_not_connected(&Sending(NotConnected("orders".into()))),
            "under another error"
        );
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(!is_not_connected(&refused));
        assert!(!is_not_connected(&Unsupported("an upgrade")));
    }

    #[test]
    fn a_connector_target_names_its_connector() {
        assert_eq!(target_name("connector://orders"), Some("orders"));
        assert_eq!(target_name("connector://orders/"), Some("orders"));
        assert_eq!(target_name("http://orders"), None);
    }

    #[test]
    fn a_connector_name_is_a_host_label() {
        for ok in ["orders", "app-1", "a"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "Orders", "-app", "app-", "a.b", "a_b", &"a".repeat(64)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    fn cfg(connectors: Vec<ConnectorCfg>) -> ConnectCfg {
        ConnectCfg {
            enabled: true,
            cert_path: "edge.pem".into(),
            key_path: "edge.key".into(),
            ca_path: "ca.pem".into(),
            connectors,
            ..Default::default()
        }
    }

    fn connector(name: &str, allowed: &[&str]) -> ConnectorCfg {
        ConnectorCfg {
            name: name.into(),
            allowed: allowed.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn settings_need_files_connectors_and_their_names() {
        assert!(Settings::from_cfg(&ConnectCfg::default())
            .unwrap()
            .is_none());
        let ok = Settings::from_cfg(&cfg(vec![connector("orders", &["orders.connect"])]))
            .unwrap()
            .unwrap();
        assert_eq!(ok.names(), ["orders"]);
        for (bad, why) in [
            (cfg(vec![]), "no [[connect.connectors]]"),
            (cfg(vec![connector("orders", &[])]), "has no allowed names"),
            (
                cfg(vec![
                    connector("orders", &["a"]),
                    connector("orders", &["b"]),
                ]),
                "twice",
            ),
            (cfg(vec![connector("Orders", &["a"])]), "lowercase"),
            (
                ConnectCfg {
                    ca_path: String::new(),
                    ..cfg(vec![connector("orders", &["a"])])
                },
                "connect.ca_path is required",
            ),
            (
                ConnectCfg {
                    listen: "7443".into(),
                    ..cfg(vec![connector("orders", &["a"])])
                },
                "not an address:port",
            ),
        ] {
            let err = Settings::from_cfg(&bad).err().expect(why);
            assert!(format!("{err:#}").contains(why), "{err:#}");
        }
    }

    #[test]
    fn a_certificate_serves_as_the_first_connector_that_allows_one_of_its_names() {
        let settings = Settings::from_cfg(&cfg(vec![
            connector("orders", &["spiffe://example.org/connector/orders"]),
            connector(
                "reports",
                &[
                    "reports.connect.internal",
                    "spiffe://example.org/connector/*",
                ],
            ),
        ]))
        .unwrap()
        .unwrap();
        let cert = |names: &[&str]| ClientCert {
            names: crate::certstore::CertNames {
                uris: names
                    .iter()
                    .filter(|n| n.contains("://"))
                    .map(|n| n.to_string())
                    .collect(),
                dns: names
                    .iter()
                    .filter(|n| !n.contains("://"))
                    .map(|n| n.to_string())
                    .collect(),
                ..Default::default()
            },
            sha256: "00".into(),
        };
        assert_eq!(
            settings.connector_for(&cert(&["spiffe://example.org/connector/orders"])),
            Some("orders")
        );
        assert_eq!(
            settings.connector_for(&cert(&["reports.connect.internal"])),
            Some("reports")
        );
        // The prefix catches what orders's exact name does not.
        assert_eq!(
            settings.connector_for(&cert(&["spiffe://example.org/connector/other"])),
            Some("reports")
        );
        assert_eq!(settings.connector_for(&cert(&["intruder.example"])), None);
    }

    /// A connector's certificate can come through an intermediate that expires before it does. The
    /// handshake checks that one too, so the check that comes after it has to.
    #[tokio::test]
    async fn an_expired_intermediate_is_refused_like_an_expired_certificate() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let now = time::OffsetDateTime::now_utc();
        let params = |ca: bool, secs: i64| {
            let mut p = CertificateParams::new(vec!["orders.connect".to_string()]).unwrap();
            p.not_before = now - time::Duration::days(1);
            p.not_after = now + time::Duration::seconds(secs);
            if ca {
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }
            p.distinguished_name
                .push(rcgen::DnType::CommonName, format!("{ca} {secs}"));
            p
        };
        let day = 86_400;
        let (root_key, mid_key, leaf_key) = (
            KeyPair::generate().unwrap(),
            KeyPair::generate().unwrap(),
            KeyPair::generate().unwrap(),
        );
        let root = params(true, 9 * day);
        let mut roots = RootCertStore::empty();
        roots
            .add(root.self_signed(&root_key).unwrap().der().clone())
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(crate::tls::provider()),
        )
        .build()
        .unwrap();
        let chain = |mid_secs: i64| {
            let mid = params(true, mid_secs);
            let mid_cert = mid
                .signed_by(&mid_key, &Issuer::from_params(&root, &root_key))
                .unwrap();
            let leaf = params(false, 5 * day)
                .signed_by(&leaf_key, &Issuer::from_params(&mid, &mid_key))
                .unwrap();
            vec![leaf.der().clone(), mid_cert.der().clone()]
        };
        let every = Duration::from_millis(100);
        let (good, short) = (chain(day), chain(3));
        let days = |chain| expires_in_days(chain).expect("a date");
        assert!(days(&good[..1]) >= 4, "the certificate");
        assert!(days(&good) <= 1, "its intermediate first");
        for c in [&good, &short] {
            verifier
                .verify_client_cert(&c[0], &c[1..], UnixTime::now())
                .expect("good at the handshake");
        }
        let e = tokio::time::timeout(
            Duration::from_secs(10),
            until_refused(&*verifier, &short, every),
        )
        .await
        .expect("refused once the intermediate has expired");
        assert!(format!("{e:?}").contains("Expired"), "{e:?}");
        let still = until_refused(&*verifier, &good, every);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), still)
                .await
                .is_err(),
            "a good one is not refused"
        );
    }

    /// Cutting a tunnel wakes a write that is stuck on a peer that reads nothing, and fails every
    /// read and write after it. Dropping the way to cut it does neither.
    #[tokio::test]
    async fn a_cut_tunnel_fails_a_stuck_write_and_an_uncut_one_goes_on() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (io, _peer) = tokio::io::duplex(4);
        let (mut tunnel, cut, closed) = tunnel(io);
        let stuck = tokio::spawn(async move {
            let write = tunnel.write_all(b"more than four").await;
            (write, tunnel.read_u8().await)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!stuck.is_finished(), "the write waits for its peer");
        cut.send(()).unwrap();
        let (write, read) = tokio::time::timeout(Duration::from_secs(5), stuck)
            .await
            .expect("the cut wakes the write")
            .unwrap();
        for e in [write.unwrap_err(), read.unwrap_err()] {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionAborted);
        }
        assert!(closed.await.is_err(), "gone with its tunnel");

        let (io, mut peer) = tokio::io::duplex(4);
        let (mut tunnel, cut, _closed) = super::tunnel(io);
        drop(cut);
        tunnel.write_all(b"ok").await.unwrap();
        peer.write_all(b"ok").await.unwrap();
        assert_eq!(tunnel.read_u8().await.unwrap(), b'o');
    }

    #[tokio::test]
    async fn a_request_for_a_connector_that_is_not_there_fails_as_a_refused_connection() {
        let registry = Registry::default();
        assert!(!registry.connected("orders"));
        let err = registry
            .send("orders", Request::new(Body::empty()))
            .await
            .unwrap_err();
        assert_eq!(
            crate::upstream::UpstreamResult::classify(&*err),
            crate::upstream::UpstreamResult::ConnectError
        );
        let upgrade = Request::builder()
            .header(header::UPGRADE, "websocket")
            .body(Body::empty())
            .unwrap();
        let err = registry.send("orders", upgrade).await.unwrap_err();
        assert!(err.to_string().contains("not supported"), "{err}");
    }
}
