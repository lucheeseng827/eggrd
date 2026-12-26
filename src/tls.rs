//! TLS termination via `rustls` + `tokio-rustls`.
//!
//! axum 0.7 has no built-in TLS, so the shared accept loop in [`crate::serve`] completes the rustls
//! handshake and hands the encrypted stream to hyper, serving the same axum [`Router`] the
//! plaintext path uses. This module builds the [`ServerConfig`] for it. Certificates come either
//! from PEM files ([`load_server_config`]) or from ACME (which writes those same files; see
//! [`crate::acme`]).

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::http::{HeaderValue, Request, StatusCode};
use axum::response::IntoResponse;
use axum::Router;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

/// Install the process-wide default crypto provider with post-quantum key exchange preferred
/// ([`provider`]). Idempotent and best-effort: if a provider is already installed this is a no-op.
///
/// aws-lc-rs is the only rustls provider linked. reqwest is built with its `*-no-provider`
/// feature, so it takes the process default and PANICS ("No provider set") if none is installed:
/// every reqwest client in this crate is built from [`reqwest_builder`], which calls this first.
/// `edgeguard` (serve) installs the default itself right after loading the config, with
/// [`init_crypto_for`] and `[upstream_tls] post_quantum`, before any client is built.
pub fn init_crypto() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        init_crypto_for(PostQuantum::Prefer);
    }
}

/// `reqwest::Client::builder()`, with the process-default crypto provider installed first
/// ([`init_crypto`]). reqwest is built `*-no-provider`, so `build()` panics ("No provider set")
/// with none installed: every reqwest client in this crate is built from here, and clippy's
/// `disallowed-methods` (`clippy.toml`) forbids the direct constructors.
#[allow(clippy::disallowed_methods)]
pub fn reqwest_builder() -> reqwest::ClientBuilder {
    init_crypto();
    reqwest::Client::builder()
}

/// A reqwest client with the default settings, as `reqwest::Client::new()` (which panics the same way
/// on a build failure), from [`reqwest_builder`].
pub fn reqwest_client() -> reqwest::Client {
    reqwest_builder()
        .build()
        .expect("a reqwest client with the default settings builds")
}

/// Install [`provider_for`]`(pq)` as the process-wide default, which every outbound client that
/// has no rustls config of its own uses (reqwest's, and redis's `rediss://`). Returns `false`
/// when a provider was already installed with other key-exchange groups: the first one stays.
pub fn init_crypto_for(pq: PostQuantum) -> bool {
    if provider_for(pq).install_default().is_ok() {
        return true;
    }
    default_post_quantum() == Some(pq)
}

/// Whether to offer the hybrid post-quantum key exchange `X25519MLKEM768`: `[tls]` and
/// `[upstream_tls]` `post_quantum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PostQuantum {
    /// `X25519MLKEM768` first, then the classical groups (the default).
    #[default]
    Prefer,
    /// The classical groups only, as eggrd 0.7: X25519, P-256, P-384.
    Off,
}

impl PostQuantum {
    /// Parse a `post_quantum` value; `key` names the setting in the error
    /// (`tls.post_quantum`).
    pub fn parse(value: &str, key: &str) -> Result<PostQuantum> {
        match value {
            "prefer" => Ok(PostQuantum::Prefer),
            "off" => Ok(PostQuantum::Off),
            other => anyhow::bail!("unknown {key} {other:?} (expected prefer|off)"),
        }
    }

    /// The value as it is written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            PostQuantum::Prefer => "prefer",
            PostQuantum::Off => "off",
        }
    }
}

/// The key-exchange groups offered (as a client) and accepted (as a server), most preferred
/// first. With [`PostQuantum::Prefer`] the hybrid `X25519MLKEM768` leads; a peer that does not know
/// it negotiates X25519 as before, with no extra round trip (a client sends key shares for both).
pub fn kx_groups(pq: PostQuantum) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> =
        vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    if pq == PostQuantum::Prefer {
        groups.insert(0, kx_group::X25519MLKEM768);
    }
    groups
}

/// The one rustls crypto provider this crate uses, aws-lc-rs, with the key-exchange groups of
/// [`kx_groups`]`(pq)`.
pub fn provider_for(pq: PostQuantum) -> rustls::crypto::CryptoProvider {
    rustls::crypto::CryptoProvider {
        kx_groups: kx_groups(pq),
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// [`provider_for`] with post-quantum key exchange preferred, the default.
pub fn provider() -> rustls::crypto::CryptoProvider {
    provider_for(PostQuantum::Prefer)
}

/// The process-wide default provider ([`init_crypto_for`]), installing [`provider`] if none is:
/// what the outbound clients that build their own rustls config use, so they offer the same
/// groups as those that take the default.
pub fn default_provider() -> Arc<rustls::crypto::CryptoProvider> {
    if let Some(installed) = rustls::crypto::CryptoProvider::get_default() {
        return installed.clone();
    }
    init_crypto();
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(provider()))
}

/// Which [`PostQuantum`] the installed default provider follows; `None` with none installed.
pub fn default_post_quantum() -> Option<PostQuantum> {
    let installed = rustls::crypto::CryptoProvider::get_default()?;
    Some(post_quantum_of(installed))
}

fn post_quantum_of(provider: &rustls::crypto::CryptoProvider) -> PostQuantum {
    let pq = provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768);
    if pq {
        PostQuantum::Prefer
    } else {
        PostQuantum::Off
    }
}

/// The key-exchange groups a handshake can negotiate, as the listener counts them
/// (`edgeguard_tls_handshake_groups_total`) and the access log names them (`tls_group`).
pub const TLS_GROUPS: [&str; 4] = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"];

/// The name of a negotiated key-exchange group, one of [`TLS_GROUPS`]; `None` for any other
/// (none can be negotiated: [`kx_groups`] offers no other).
pub fn group_name(group: rustls::NamedGroup) -> Option<&'static str> {
    match group {
        rustls::NamedGroup::X25519MLKEM768 => Some(TLS_GROUPS[0]),
        rustls::NamedGroup::X25519 => Some(TLS_GROUPS[1]),
        rustls::NamedGroup::secp256r1 => Some(TLS_GROUPS[2]),
        rustls::NamedGroup::secp384r1 => Some(TLS_GROUPS[3]),
        _ => None,
    }
}

/// Build a rustls [`ServerConfig`] from a PEM certificate chain and private key. Uses an
/// explicit provider ([`provider`]) so it doesn't depend on which provider happens to be the process
/// default. Advertises HTTP/1.1 via ALPN (the proxy speaks HTTP/1.1 upstream).
///
/// The certificate is served through a [`CertStore`](crate::certstore::CertStore), so it can be
/// replaced while the listener runs; use [`server_config`] with your own store to keep the handle.
pub fn load_server_config(cert_path: &str, key_path: &str) -> Result<Arc<ServerConfig>> {
    let store =
        crate::certstore::CertStore::load(cert_path, key_path, crate::certstore::CertSource::File)
            .context("building rustls ServerConfig (does the key match the certificate?)")?;
    server_config(store)
}

/// Build the listener's [`ServerConfig`] around a live [`CertStore`](crate::certstore::CertStore).
/// Every new handshake asks the store for the current certificate, so swapping the store's pair
/// takes effect on the next connection with no restart and no dropped connections.
pub fn server_config(store: Arc<crate::certstore::CertStore>) -> Result<Arc<ServerConfig>> {
    server_config_with(store)
}

/// [`server_config`] around any certificate resolver — a single [`CertStore`](crate::certstore::CertStore)
/// or an [`SniResolver`](crate::certstore::SniResolver) choosing between several by hostname.
pub fn server_config_with(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<Arc<ServerConfig>> {
    server_config_with_client_auth(resolver, None)
}

/// [`server_config_with`], verifying client certificates with `client_auth` when given
/// (`[tls.client_auth]`, mutual TLS).
///
/// With client authentication on, TLS session resumption is off: a resumed session is not verified
/// again (see `no_resumption`). Every connection pays a full handshake instead, which keep-alive
/// amortises.
pub fn server_config_with_client_auth(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    client_auth: Option<Arc<crate::client_auth::ClientAuth>>,
) -> Result<Arc<ServerConfig>> {
    server_config_with_alpn(resolver, client_auth, true)
}

/// The protocols the listener offers in ALPN, most preferred first: `h2` (with `http2`), then
/// `http/1.1`. The accept loop tells the two apart by the HTTP/2 preface, as it does for h2c, so
/// whichever the client picks is served.
pub fn alpn_protocols(http2: bool) -> Vec<Vec<u8>> {
    let mut protocols = Vec::with_capacity(2);
    if http2 {
        protocols.push(b"h2".to_vec());
    }
    protocols.push(b"http/1.1".to_vec());
    protocols
}

/// [`server_config_with_client_auth`], offering HTTP/2 only with `http2` (`tls.http2`).
pub fn server_config_with_alpn(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    client_auth: Option<Arc<crate::client_auth::ClientAuth>>,
    http2: bool,
) -> Result<Arc<ServerConfig>> {
    server_config_with_options(resolver, client_auth, http2, PostQuantum::Prefer)
}

/// [`server_config_with_alpn`], accepting the key-exchange groups of `pq` (`tls.post_quantum`):
/// with [`PostQuantum::Off`] a client that offers only `X25519MLKEM768` is refused, as by eggrd 0.7.
pub fn server_config_with_options(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    client_auth: Option<Arc<crate::client_auth::ClientAuth>>,
    http2: bool,
    pq: PostQuantum,
) -> Result<Arc<ServerConfig>> {
    let builder = ServerConfig::builder_with_provider(Arc::new(provider_for(pq)))
        .with_safe_default_protocol_versions()
        .context("selecting TLS protocol versions")?;
    let verifies_clients = client_auth.is_some();
    let mut config = match client_auth {
        Some(verifier) => builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver),
        None => builder.with_no_client_auth().with_cert_resolver(resolver),
    };
    if verifies_clients {
        no_resumption(&mut config);
    }
    config.alpn_protocols = alpn_protocols(http2);
    Ok(Arc::new(config))
}

/// Turn TLS session resumption off: no session cache and no tickets. For every listener that
/// verifies client certificates. A resumed session is not verified again: rustls restores the
/// certificate the original handshake accepted, so one that has expired or been revoked since would
/// keep connecting for as long as its session lived.
pub(crate) fn no_resumption(config: &mut ServerConfig) {
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
}

pub(crate) fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).with_context(|| format!("opening certificate file {path}"))?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing certificates from {path}"))?;
    anyhow::ensure!(!certs.is_empty(), "no certificates found in {path}");
    Ok(certs)
}

pub(crate) fn load_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path).with_context(|| format!("opening private key file {path}"))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("parsing private key from {path}"))?
        .with_context(|| format!("no private key found in {path}"))
}

/// Serve `app` over TLS on `listener` until `shutdown` flips true, then drain, with the default
/// `[server]` listener settings. See [`crate::serve::serve`], which this wraps, for the timeouts,
/// the connection cap and the drain.
pub async fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    app: Router,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    info!(listen = %listener.local_addr().map(|a| a.to_string()).unwrap_or_default(), "TLS listener up");
    crate::serve::serve(
        listener,
        Some(config),
        app,
        crate::serve::ServeOpts::default(),
        shutdown,
    )
    .await
}

/// The ACME HTTP-01 challenge prefix. The redirect listener never redirects here: a CA validating
/// a challenge must read the token over plain HTTP, and bouncing it to a port whose certificate is
/// the very thing being issued would deadlock issuance.
///
/// At startup `crate::acme` binds `:80` itself for the first order, and the redirect listener
/// starts only after it has released the port. A *renewal* happens while the redirect listener is
/// up and holding `:80`, so the order publishes its tokens to a shared
/// [`ChallengeMap`](crate::acme::ChallengeMap) and this listener answers them; any other path
/// under the prefix is `404`.
const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// Decide the `Location` for an HTTP request that should be served over HTTPS.
///
/// Returns `None` when the request must not be redirected — an absent, malformed, or non-allowed
/// `Host`. That case matters: `Host` is attacker-controlled, so reflecting it unchecked turns
/// this listener into an open redirect that borrows the site's name to send visitors elsewhere.
/// A security proxy must not ship the very hole it exists to close, so a host is only reflected
/// after it passes a syntactic check and, when `allowed` is non-empty, an allow-list check.
///
/// `tls_port` is appended when it is not 443, so a proxy on `:8443` redirects to `:8443` rather
/// than to a port nothing is listening on.
pub fn redirect_location(
    host_header: Option<&str>,
    path_and_query: &str,
    tls_port: u16,
    allowed: &RedirectHosts,
) -> Option<String> {
    let host = host_header?;
    let bare = split_authority(host)?;
    if !allowed.allows(bare) {
        return None;
    }
    Some(if tls_port == 443 {
        format!("https://{bare}{path_and_query}")
    } else {
        format!("https://{bare}:{tls_port}{path_and_query}")
    })
}

/// The hosts the redirect listener reflects into `Location`.
#[derive(Debug, Clone, Default)]
pub struct RedirectHosts {
    /// `tls.redirect_hosts`, matched exactly (ignoring case).
    listed: Vec<String>,
    /// `server.allowed_hosts`, used when `tls.redirect_hosts` is empty.
    served: crate::hosts::AllowedHosts,
}

impl RedirectHosts {
    /// `tls.redirect_hosts`, or when it is empty `server.allowed_hosts`; both empty, any host.
    pub fn new(redirect_hosts: &[String], allowed_hosts: crate::hosts::AllowedHosts) -> Self {
        RedirectHosts {
            listed: redirect_hosts.to_vec(),
            served: allowed_hosts,
        }
    }

    fn allows(&self, bare: &str) -> bool {
        if self.listed.is_empty() {
            self.served.allows_bare(bare)
        } else {
            self.listed.iter().any(|a| a.eq_ignore_ascii_case(bare))
        }
    }
}

/// Split a `Host` header into its host part, rejecting anything that is not a bare authority.
///
/// The whole header is validated, not just the part before the first colon. Taking
/// `host.split(':').next()` alone would quietly *repair* a malformed authority instead of
/// refusing it: `attacker.example:443@victim.example` would reduce to `attacker.example` and
/// produce a redirect, when a header that is not a valid authority has to be a `400`. A port is
/// only stripped once the remainder is confirmed to be digits, so userinfo, a second colon, or
/// any other junk fails the whole header rather than one component of it.
fn split_authority(host: &str) -> Option<&str> {
    // `None` = no port at all; `Some(p)` = a colon was present and `p` is everything after it,
    // which must then be a non-empty run of digits. Collapsing those two cases is what let
    // `host.example:` (a colon with nothing after it) through.
    let (bare, port) = match host.rfind(']') {
        // IPv6 literal: everything through the closing bracket is the host, and only `:<port>`
        // may follow it — any other trailing text is not an authority.
        Some(close) => {
            let rest = &host[close + 1..];
            match rest.strip_prefix(':') {
                Some(p) => (&host[..=close], Some(p)),
                None if rest.is_empty() => (&host[..=close], None),
                None => return None,
            }
        }
        None => match host.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host, None),
        },
    };
    if let Some(digits) = port {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    is_valid_host(bare).then_some(bare)
}

/// Accept only what can appear in an authority: hostname characters, or a bracketed IPv6 literal.
/// This is deliberately strict — it is the gate that keeps a header like
/// `Host: evil.example/@` or one carrying CR/LF out of a `Location` we sign our name to.
fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return !inner.is_empty() && inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    // No leading/trailing dot or hyphen, and nothing outside the LDH set.
    !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// The redirect listener's router: one catch-all that answers every method and path.
fn redirect_router(
    tls_port: u16,
    status: StatusCode,
    allowed: RedirectHosts,
    challenges: Option<crate::acme::ChallengeMap>,
) -> Router {
    let allowed = Arc::new(allowed);
    Router::new().fallback(move |req: Request<axum::body::Body>| {
        let allowed = Arc::clone(&allowed);
        let challenges = challenges.clone();
        async move {
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");

            if let Some(token) = req.uri().path().strip_prefix(ACME_CHALLENGE_PREFIX) {
                let answer = challenges
                    .as_ref()
                    .and_then(|m| crate::acme::challenge_response(m, token));
                return match answer {
                    Some(key_auth) => (StatusCode::OK, key_auth).into_response(),
                    None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
                };
            }

            // The same host the proxy uses: `:authority` for an HTTP/2 request, which sends no
            // `Host`. A request whose authority and `Host` differ, or that sends `Host` twice, is
            // refused here, whatever `redirect_hosts` says.
            let host = match crate::proxy::effective_host(req.headers(), req.uri()) {
                Ok(host) => host,
                Err(why) => {
                    return (StatusCode::BAD_REQUEST, format!("{why}\n")).into_response();
                }
            };

            match redirect_location(host.as_deref(), path_and_query, tls_port, &allowed) {
                Some(location) => match HeaderValue::from_str(&location) {
                    Ok(value) => (status, [(axum::http::header::LOCATION, value)]).into_response(),
                    Err(_) => (StatusCode::BAD_REQUEST, "bad host\n").into_response(),
                },
                None => (
                    StatusCode::BAD_REQUEST,
                    "this port serves only an HTTPS redirect; send a valid Host header\n",
                )
                    .into_response(),
            }
        }
    })
}

/// Validate a configured `tls.redirect_status`.
///
/// Called from startup *before* the plaintext listener binds, because the only other check used
/// to run inside the spawned serving task: a `redirect_status = 200` failed there, the task
/// logged a warning and ended, and the proxy carried on serving HTTPS with nothing on the
/// redirect port — so a typo turned into "connection refused" for every bare-hostname visitor
/// rather than a refusal to start. [`serve_redirect`] still calls it as a guard.
pub fn parse_redirect_status(status: u16) -> Result<StatusCode> {
    let parsed = StatusCode::from_u16(status)
        .with_context(|| format!("invalid tls.redirect_status {status}"))?;
    // NOT `is_redirection()`, which is true for the whole 3xx class and so accepts codes that do
    // not navigate: `304 Not Modified` is a cache validator, `305`/`306` are deprecated, and
    // `300 Multiple Choices` needs a body to choose from. A listener answering `304` with a
    // `Location` leaves the client sitting on plaintext — the exact failure this feature exists
    // to prevent, arrived at through a config value we accepted.
    anyhow::ensure!(
        matches!(status, 301 | 302 | 303 | 307 | 308),
        "tls.redirect_status must be 301, 302, 303, 307 or 308 (got {parsed}); \
         308 preserves the method and body, 301 is the older browser-facing convention"
    );
    Ok(parsed)
}

/// Serve plain-HTTP redirects to HTTPS on `listener` until `shutdown` flips, then drain, with the
/// listener settings in `opts`.
///
/// This exists because the common failure is not "the operator refused TLS" — it is a user typing
/// a bare hostname, the browser trying `:80` first, and the request either failing or being
/// answered in plaintext by the app. Terminating TLS only helps if plaintext traffic actually
/// arrives at it.
///
/// `status` should be 308 to preserve the method and body of a non-GET request, or 301 for the
/// classic browser-facing behaviour; [`crate::config::TlsCfg`] documents the choice.
pub async fn serve_redirect(
    listener: TcpListener,
    tls_port: u16,
    status: u16,
    allowed: RedirectHosts,
    challenges: Option<crate::acme::ChallengeMap>,
    opts: crate::serve::ServeOpts,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let status = parse_redirect_status(status)?;

    info!(
        listen = %listener.local_addr().map(|a| a.to_string()).unwrap_or_default(),
        to_port = tls_port,
        %status,
        "HTTP→HTTPS redirect listener up"
    );

    crate::serve::serve(
        listener,
        None,
        redirect_router(tls_port, status, allowed, challenges),
        opts,
        shutdown,
    )
    .await
    .context("HTTP→HTTPS redirect server error")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(groups: &[&'static dyn rustls::crypto::SupportedKxGroup]) -> Vec<String> {
        groups.iter().map(|g| format!("{:?}", g.name())).collect()
    }

    #[test]
    fn post_quantum_takes_prefer_or_off_and_names_the_key_on_anything_else() {
        assert_eq!(
            PostQuantum::parse("prefer", "tls.post_quantum").unwrap(),
            PostQuantum::Prefer
        );
        assert_eq!(
            PostQuantum::parse("off", "tls.post_quantum").unwrap(),
            PostQuantum::Off
        );
        assert_eq!(PostQuantum::default(), PostQuantum::Prefer);
        for bad in ["", "on", "Prefer", "require", "true"] {
            let e = PostQuantum::parse(bad, "upstream_tls.post_quantum")
                .unwrap_err()
                .to_string();
            assert!(e.contains("upstream_tls.post_quantum"), "{e}");
            assert!(e.contains("prefer|off"), "{e}");
        }
        for pq in [PostQuantum::Prefer, PostQuantum::Off] {
            assert_eq!(PostQuantum::parse(pq.as_str(), "k").unwrap(), pq);
        }
    }

    /// The lists the listener accepts and the clients offer, in order. `off` is exactly what
    /// 0.7 negotiated with ring: X25519, P-256, P-384.
    #[test]
    fn prefer_leads_with_the_hybrid_group_and_off_is_the_classical_list() {
        assert_eq!(
            names(&kx_groups(PostQuantum::Prefer)),
            ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
        );
        assert_eq!(
            names(&kx_groups(PostQuantum::Off)),
            ["X25519", "secp256r1", "secp384r1"]
        );
        assert_eq!(
            names(&provider_for(PostQuantum::Off).kx_groups),
            ["X25519", "secp256r1", "secp384r1"]
        );
        assert_eq!(
            names(&provider().kx_groups),
            names(&kx_groups(PostQuantum::Prefer))
        );
        assert_eq!(post_quantum_of(&provider()), PostQuantum::Prefer);
        assert_eq!(
            post_quantum_of(&provider_for(PostQuantum::Off)),
            PostQuantum::Off
        );
    }

    /// Every group either list can negotiate has a name in the series, and its own.
    #[test]
    fn every_negotiable_group_has_a_bounded_name() {
        for g in kx_groups(PostQuantum::Prefer) {
            let name = group_name(g.name()).expect("named");
            assert_eq!(name, format!("{:?}", g.name()));
            assert!(TLS_GROUPS.contains(&name));
        }
        assert_eq!(group_name(rustls::NamedGroup::FFDHE2048), None);
    }

    #[test]
    fn load_server_config_errors_on_missing_files() {
        assert!(load_server_config("/no/such/cert.pem", "/no/such/key.pem").is_err());
    }

    fn loc(host: Option<&str>, pq: &str, port: u16) -> Option<String> {
        redirect_location(host, pq, port, &RedirectHosts::default())
    }

    #[test]
    fn redirects_preserving_path_and_query() {
        assert_eq!(
            loc(Some("app.example.com"), "/a/b?x=1&y=2", 443).as_deref(),
            Some("https://app.example.com/a/b?x=1&y=2")
        );
    }

    #[test]
    fn rewrites_to_the_tls_port_when_it_is_not_443() {
        // The client connected to :80; the certificate is served on :8443, so sending them back
        // to the default port would point them at nothing.
        assert_eq!(
            loc(Some("localhost:80"), "/", 8443).as_deref(),
            Some("https://localhost:8443/")
        );
    }

    #[test]
    fn strips_the_plaintext_port_from_the_host_header() {
        assert_eq!(
            loc(Some("app.example.com:80"), "/", 443).as_deref(),
            Some("https://app.example.com/")
        );
    }

    #[test]
    fn keeps_ipv6_literals_bracketed() {
        assert_eq!(
            loc(Some("[::1]:80"), "/health", 8443).as_deref(),
            Some("https://[::1]:8443/health")
        );
        assert_eq!(loc(Some("[not-an-ip]"), "/", 443), None);
    }

    #[test]
    fn refuses_a_missing_or_malformed_host() {
        // Each of these would otherwise end up verbatim in a `Location` header sent under this
        // site's name — the open-redirect / header-injection case this gate exists for.
        assert_eq!(loc(None, "/", 443), None);
        assert_eq!(loc(Some(""), "/", 443), None);
        assert_eq!(loc(Some("evil.example/@good.example"), "/", 443), None);
        assert_eq!(loc(Some("host\r\nX-Injected: 1"), "/", 443), None);
        assert_eq!(loc(Some("has space"), "/", 443), None);
        assert_eq!(loc(Some("user@evil.example"), "/", 443), None);
        // The whole authority is validated, not just the part before the first colon. Splitting
        // on ':' alone would reduce this to "attacker.example" and redirect, silently repairing
        // a malformed header instead of refusing it — and parsing a Host differently from the
        // hop in front of us is how host-confusion bugs start.
        assert_eq!(
            loc(Some("attacker.example:443@victim.example"), "/", 443),
            None
        );
        assert_eq!(loc(Some("host.example:80:81"), "/", 443), None);
        assert_eq!(loc(Some("host.example:"), "/", 443), None);
        assert_eq!(loc(Some("host.example:notaport"), "/", 443), None);
        assert_eq!(loc(Some("[::1]:junk"), "/", 443), None);
        assert_eq!(loc(Some(".leading-dot"), "/", 443), None);
        assert_eq!(loc(Some(&"a".repeat(254)), "/", 443), None);
    }

    #[test]
    fn allow_list_pins_the_redirect_target() {
        let allowed = RedirectHosts::new(&["app.example.com".to_string()], Default::default());
        assert!(redirect_location(Some("app.example.com"), "/", 443, &allowed).is_some());
        // Syntactically fine, but not a name we serve — so we do not lend our domain to it.
        assert_eq!(
            redirect_location(Some("attacker.example"), "/", 443, &allowed),
            None
        );
        // Host matching is case-insensitive, per RFC 3986.
        assert!(redirect_location(Some("APP.Example.com:80"), "/", 443, &allowed).is_some());
    }

    #[test]
    fn without_redirect_hosts_the_names_this_edge_serves_are_redirected() {
        let served =
            crate::hosts::AllowedHosts::parse(&["app.example.com".into(), "*.example.org".into()])
                .unwrap();
        let fallback = RedirectHosts::new(&[], served.clone());
        assert!(redirect_location(Some("app.example.com"), "/", 443, &fallback).is_some());
        assert!(redirect_location(Some("a.example.org:80"), "/", 443, &fallback).is_some());
        assert_eq!(
            redirect_location(Some("attacker.example"), "/", 443, &fallback),
            None
        );
        // `tls.redirect_hosts`, when set, is the list.
        let listed = RedirectHosts::new(&["other.example.com".into()], served);
        assert_eq!(
            redirect_location(Some("app.example.com"), "/", 443, &listed),
            None
        );
        assert!(redirect_location(Some("other.example.com"), "/", 443, &listed).is_some());
    }

    #[tokio::test]
    async fn redirect_router_answers_end_to_end() {
        use axum::body::Body;
        use tower::ServiceExt;

        let app = redirect_router(
            8443,
            StatusCode::PERMANENT_REDIRECT,
            RedirectHosts::default(),
            None,
        );

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/submit?a=1")
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // 308 rather than 301/302 so the POST is replayed as a POST over TLS.
        assert_eq!(res.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            res.headers().get("location").unwrap(),
            "https://localhost:8443/submit?a=1"
        );

        // The ACME challenge path must not be redirected: HTTP-01 validation reads it in
        // plaintext, and bouncing it to the port whose certificate is being issued would
        // deadlock the order.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/acme-challenge/tok")
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert!(res.headers().get("location").is_none());

        // No Host at all (HTTP/1.0) gets a 400, not a redirect to nowhere.
        let res = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // An HTTP/2 request names its host in the authority, with no Host header: redirected.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("http://localhost/x")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            res.headers().get("location").unwrap(),
            "https://localhost:8443/x"
        );
    }

    #[tokio::test]
    async fn the_redirect_refuses_an_authority_and_host_that_differ_even_when_allowed() {
        use axum::body::Body;
        use tower::ServiceExt;
        // Both names allowed: the mismatch is still a 400, never a redirect to either.
        let app = redirect_router(
            8443,
            StatusCode::PERMANENT_REDIRECT,
            RedirectHosts::new(
                &["app.test".into(), "other.test".into()],
                Default::default(),
            ),
            None,
        );
        let res = app
            .oneshot(
                Request::builder()
                    .uri("http://other.test/x")
                    .header("host", "app.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(res.headers().get("location").is_none());
    }

    #[tokio::test]
    async fn redirect_listener_answers_a_renewal_challenge_and_nothing_else() {
        use axum::body::Body;
        use tower::ServiceExt;

        // A renewal runs while this listener holds :80, so the order publishes its tokens here.
        let challenges = crate::acme::ChallengeMap::default();
        challenges
            .write()
            .unwrap()
            .insert("tok123".to_string(), "tok123.thumbprint".to_string());
        let app = redirect_router(
            443,
            StatusCode::PERMANENT_REDIRECT,
            RedirectHosts::default(),
            Some(challenges.clone()),
        );
        let get = |uri: &'static str| {
            app.clone().oneshot(
                Request::builder()
                    .uri(uri)
                    .header("host", "example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
        };

        let res = get("/.well-known/acme-challenge/tok123").await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"tok123.thumbprint");

        // Unknown tokens are still 404 and never redirected.
        let res = get("/.well-known/acme-challenge/other").await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert!(res.headers().get("location").is_none());

        // Once the order finishes and clears its tokens, the same path is 404 again.
        challenges.write().unwrap().clear();
        let res = get("/.well-known/acme-challenge/tok123").await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Everything else still redirects.
        let res = get("/page").await.unwrap();
        assert_eq!(res.status(), StatusCode::PERMANENT_REDIRECT);
    }

    #[test]
    fn redirect_status_accepts_only_navigational_redirects() {
        for ok in [301, 302, 303, 307, 308] {
            assert!(parse_redirect_status(ok).is_ok(), "{ok} should be accepted");
        }
        // Startup calls this before binding, so these must be errors, not a task that dies.
        for bad in [200, 404, 0] {
            assert!(
                parse_redirect_status(bad).is_err(),
                "{bad} should be rejected"
            );
        }
        // 3xx, but not navigation: 304 is a cache validator, 305/306 are deprecated, and 300
        // needs a body to choose from. Answering any of them with a `Location` leaves the client
        // on plaintext, so `is_redirection()` is the wrong test.
        for not_navigational in [300, 304, 305, 306] {
            assert!(
                parse_redirect_status(not_navigational).is_err(),
                "{not_navigational} is 3xx but does not navigate; it must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn serve_redirect_rejects_a_non_3xx_status() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (_tx, rx) = watch::channel(false);
        // A typo'd `redirect_status = 200` must fail loudly at startup rather than answering
        // every plaintext request with an empty 200 that looks like the app.
        assert!(serve_redirect(
            listener,
            443,
            200,
            RedirectHosts::default(),
            None,
            crate::serve::ServeOpts::default(),
            rx
        )
        .await
        .is_err());
    }
}
