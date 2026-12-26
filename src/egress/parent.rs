//! A parent proxy (`egress.parent`, I4): eggrd decides, then the parent carries.
//!
//! Every step of `docs/EGRESS-MODE.md` §3 runs as without a parent: `sources`, the credentials,
//! the caller's list, a slot under `max_tunnels`, and, with `public_only`, the name resolved and
//! every address checked. Only the dial changes: eggrd connects to the parent instead of the
//! destination, and hands it the destination **by name**, as the client gave it, so the parent can
//! apply its own policy by name. eggrd's own check stays: a name that resolves to a private address
//! here is refused here, before the parent hears of it. Without `public_only` nothing would use
//! the answer, so the name is not resolved at all; the parent resolves it.
//!
//! - **`CONNECT`**: `CONNECT host:port HTTP/1.1` and `Host` with the client's authority, and
//!   eggrd's own `Proxy-Authorization` (from the URL's userinfo), never the client's: that header
//!   is hop-by-hop, and the client's credentials are eggrd's. The parent's answer head is read whole,
//!   at most [`MAX_HEAD`] bytes and within `connect_timeout`, informational `1xx` heads before it
//!   set aside (inside the same bound); a `2xx` opens the tunnel (bytes the parent sent after its
//!   head are kept for the client), a `101` is a failure (`parent-unreachable`), and any other
//!   status is a refusal, `parent-refused`.
//! - **Absolute-form `http://`**: the request goes to the parent as absolute-form, re-serialised by
//!   hyper on a connection of its own (one request, never reused), hop-by-hop headers removed and
//!   eggrd's `Proxy-Authorization` added. A `407` from the parent is `parent-refused`; any other
//!   answer is passed on, since it cannot be told from the origin's.
//! - **TLS**: an `https://` parent is verified with `[outbound]`'s trust (the public roots, and
//!   `extra_ca_path` beside them) and is shown `[outbound]`'s client certificate, through
//!   `outbound.rs`'s helpers, on the process's crypto provider.
//! - **Failure**: a parent that cannot be resolved, connected to, or does not finish TLS or answer
//!   in time is `502` with reason `parent-unreachable`, logged with the parent's URL redacted. So
//!   is a forwarded request the parent took the connection for and then failed: a handshake or a
//!   send that fails, or a close before any answer. It is not retried: the parent may have the
//!   request already.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{bail, Context as _, Result};
use axum::http::HeaderValue;
use base64::Engine;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant as Deadline;
use tokio_rustls::TlsConnector;

use super::tunnel::{connect_any, resolve};
use super::Resolver;
use crate::config::{OutboundCfg, OutboundDefaultsCfg};
use crate::outbound::{redact_proxy, Settings};

/// The most a parent's answer to `CONNECT` may hold before its blank line.
pub const MAX_HEAD: usize = 16 * 1024;

/// The reason of a `502` when the parent cannot be reached, in `X-Eggrd-Egress` and the record.
pub const UNREACHABLE_REASON: &str = "parent-unreachable";

/// A connection eggrd opened, to a destination or a parent, in the clear or in TLS.
pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// A boxed [`Io`].
pub(crate) type Stream = Box<dyn Io>;

/// `egress.parent`, compiled.
pub struct Parent {
    /// The host to dial: a name, or an IP literal without brackets.
    host: String,
    port: u16,
    /// The URL with its credentials replaced, for logs and errors.
    shown: String,
    /// `Basic <user:password>`, from the URL's userinfo.
    authorization: Option<HeaderValue>,
    /// For an `https://` parent.
    tls: Option<(TlsConnector, ServerName<'static>)>,
    /// When "the parent could not be reached" was last logged at `warn`: at most once per
    /// [`UNREACHABLE_WARN_EVERY`], the rest at `debug` (the metric counts every one).
    warned_at: std::sync::Mutex<Option<std::time::Instant>>,
}

/// How often a parent that cannot be reached is logged at `warn`.
const UNREACHABLE_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

impl fmt::Debug for Parent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parent")
            .field("url", &self.shown)
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

/// What the parent said to a `CONNECT`.
#[derive(Debug)]
pub(crate) enum Refused {
    /// It answered with this status, not a `2xx`: `parent-refused`.
    Status(u16),
    /// It could not be talked to: `parent-unreachable`.
    Failed(String),
}

impl Parent {
    /// `egress.parent`, checked: `None` when empty or `"none"`. An `http://` or `https://` URL
    /// with a host and nothing after it (a path of `/` at most), its credentials percent-decoded
    /// into a `Proxy-Authorization`. Errors name the URL redacted.
    pub(crate) fn parse(raw: &str) -> Result<Option<reqwest::Url>> {
        let raw = raw.trim();
        if raw.is_empty() || raw == "none" {
            return Ok(None);
        }
        let url = crate::outbound::proxy_url(raw, &["http", "https"]).context("egress.parent")?;
        let shown = redact_proxy(raw);
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            bail!(
                "egress.parent = {shown:?}: a parent proxy is scheme://[user:password@]host:port, \
                 with no path or query"
            );
        }
        authorization(&url).with_context(|| format!("egress.parent = {shown:?}"))?;
        Ok(Some(url))
    }

    /// The parent at `url` (from [`Parent::parse`]), its TLS from `[outbound]` when it is
    /// `https://`: the CA files and the client certificate are loaded here.
    pub(crate) fn build(url: &reqwest::Url, outbound: &OutboundDefaultsCfg) -> Result<Parent> {
        // The path is empty or `/` ([`Parent::parse`]); the URL parser writes `/` either way.
        let shown = redact_proxy(url.as_str().trim_end_matches('/'));
        let host = url
            .host_str()
            .with_context(|| format!("egress.parent = {shown:?} has no host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = url
            .port_or_known_default()
            .with_context(|| format!("egress.parent = {shown:?} has no port"))?;
        let tls = match url.scheme() {
            "https" => {
                Some(tls(outbound, &host).with_context(|| format!("egress.parent = {shown:?}"))?)
            }
            _ => None,
        };
        let authorization = authorization(url)?;
        let parent = Parent {
            host,
            port,
            shown,
            authorization,
            tls,
            warned_at: std::sync::Mutex::new(None),
        };
        // Legitimate (a corporate proxy often is plain HTTP), so said, not refused.
        if parent.credentials_in_clear() {
            tracing::warn!(
                parent = %parent.shown,
                "egress.parent is http:// with credentials on a non-loopback host: \
                 Proxy-Authorization crosses the network in the clear on every connection"
            );
        }
        Ok(parent)
    }

    /// Whether eggrd's credentials for this parent cross the network in the clear: an `http://`
    /// parent, with a userinfo, on a host that is not loopback. Warned about at load and by
    /// `doctor`.
    pub fn credentials_in_clear(&self) -> bool {
        self.tls.is_none() && self.authorization.is_some() && !is_loopback_host(&self.host)
    }

    /// The URL, its credentials replaced.
    pub fn shown(&self) -> &str {
        &self.shown
    }

    /// Whether "the parent could not be reached" should be logged at `warn` now: the first time,
    /// then at most once per [`UNREACHABLE_WARN_EVERY`], so a parent that is down does not log a
    /// warning per request.
    pub(crate) fn warn_unreachable_now(&self) -> bool {
        let now = std::time::Instant::now();
        let mut at = self.warned_at.lock().unwrap_or_else(|e| e.into_inner());
        match *at {
            Some(last) if now.duration_since(last) < UNREACHABLE_WARN_EVERY => false,
            _ => {
                *at = Some(now);
                true
            }
        }
    }

    /// Whether `listen` is this parent: its port, on the address it binds (or loopback, when it
    /// binds loopback or every address). Chaining to oneself would loop.
    pub(crate) fn is(&self, listen: SocketAddr) -> bool {
        let ip: IpAddr = if self.host.eq_ignore_ascii_case("localhost") {
            IpAddr::from([127, 0, 0, 1])
        } else {
            match self.host.parse() {
                Ok(ip) => ip,
                Err(_) => return false,
            }
        };
        let on = listen.ip();
        self.port == listen.port()
            && (ip == on || (ip.is_loopback() && (on.is_loopback() || on.is_unspecified())))
    }

    /// Connect to the parent (its name resolved by `resolver`, absolute first, as a destination's
    /// is; no `public_only` check: it is the operator's), and finish TLS with it when it is
    /// `https://`, all by `deadline`. The connection and the address connected to, or why not.
    pub(crate) async fn dial(
        &self,
        resolver: &dyn Resolver,
        deadline: Deadline,
    ) -> Result<(Stream, SocketAddr), String> {
        let mut addrs = match self.host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, self.port)],
            Err(_) => resolve(resolver, &self.host, self.port, deadline).await?,
        };
        addrs.sort_by_key(|a| !a.is_ipv4());
        let (tcp, addr) = connect_any(&addrs, deadline).await?;
        let Some((connector, name)) = &self.tls else {
            return Ok((Box::new(tcp), addr));
        };
        match tokio::time::timeout_at(deadline, connector.connect(name.clone(), tcp)).await {
            Ok(Ok(tls)) => Ok((Box::new(tls), addr)),
            Ok(Err(e)) => Err(format!("TLS with the parent at {addr}: {e}")),
            Err(_) => Err(format!("TLS with the parent at {addr} timed out")),
        }
    }

    /// `Proxy-Authorization` for the parent, when its URL carries credentials.
    pub(crate) fn authorization(&self) -> Option<&HeaderValue> {
        self.authorization.as_ref()
    }

    /// Ask the parent, on `stream`, for a tunnel to `authority` (the client's, already checked),
    /// and read its answer head by `deadline`. On a `2xx`, the bytes it sent after the head,
    /// which belong to the tunnel.
    ///
    /// Informational heads (`100 Continue`, `103 Early Hints`) before the final answer are read
    /// and set aside, under the same `deadline` and the same [`MAX_HEAD`] for all the heads
    /// together. A `101 Switching Protocols` is no answer to `CONNECT` (RFC 9110 §15.2.2: a server
    /// switches only on an `Upgrade` it was sent): a failure, `parent-unreachable`, as any answer
    /// that is not HTTP is.
    pub(crate) async fn open<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        authority: &str,
        deadline: Deadline,
    ) -> Result<Vec<u8>, Refused> {
        let mut head = Vec::with_capacity(256);
        head.extend_from_slice(b"CONNECT ");
        head.extend_from_slice(authority.as_bytes());
        head.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        head.extend_from_slice(authority.as_bytes());
        head.extend_from_slice(b"\r\n");
        if let Some(auth) = &self.authorization {
            head.extend_from_slice(b"Proxy-Authorization: ");
            head.extend_from_slice(auth.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        let sent = async {
            stream.write_all(&head).await?;
            stream.flush().await
        };
        match tokio::time::timeout_at(deadline, sent).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(Refused::Failed(format!("sending CONNECT: {e}"))),
            Err(_) => return Err(Refused::Failed("sending CONNECT timed out".into())),
        }
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 4096];
        // The bytes of the informational heads already set aside, counted against `MAX_HEAD`.
        let mut informational = 0usize;
        loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                // Every head, the final one included, within `MAX_HEAD` all together; the bytes
                // after the head (the tunnel's, or the next head's) are not counted here.
                if informational + end + 4 > MAX_HEAD {
                    return Err(Refused::Failed(format!(
                        "the parent's answer heads are longer than {MAX_HEAD} bytes"
                    )));
                }
                let rest = buf.split_off(end + 4);
                let status = status(&buf).ok_or_else(|| {
                    Refused::Failed("the parent's answer is not an HTTP/1.x status line".into())
                })?;
                match status {
                    101 => {
                        return Err(Refused::Failed(
                            "the parent answered CONNECT with 101 Switching Protocols".into(),
                        ))
                    }
                    100..=199 => {
                        // Not the answer yet: what follows it may be the rest of it, or more.
                        informational += buf.len();
                        buf = rest;
                        continue;
                    }
                    200..=299 => return Ok(rest),
                    _ => return Err(Refused::Status(status)),
                }
            }
            if informational + buf.len() > MAX_HEAD {
                return Err(Refused::Failed(format!(
                    "the parent's answer head is longer than {MAX_HEAD} bytes"
                )));
            }
            let n = match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    return Err(Refused::Failed(
                        "the parent closed the connection before answering".into(),
                    ))
                }
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(Refused::Failed(format!("reading the answer: {e}"))),
                Err(_) => return Err(Refused::Failed("the parent did not answer in time".into())),
            };
            buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// The status of an answer head: `HTTP/1.0` or `HTTP/1.1`, a space, three digits, then a space
/// or the end of the line.
fn status(head: &[u8]) -> Option<u16> {
    let line = &head[..head.windows(2).position(|w| w == b"\r\n")?];
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let (code, after) = rest.split_at_checked(3)?;
    if !code.iter().all(u8::is_ascii_digit) || !(after.is_empty() || after[0] == b' ') {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

/// Whether the parent's host is a loopback address, or `localhost`.
fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `Basic <user:password>` from the URL's userinfo, percent-decoded; `None` without one.
fn authorization(url: &reqwest::Url) -> Result<Option<HeaderValue>> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(None);
    }
    let user = percent_decode(url.username()).context("the user name")?;
    let password = percent_decode(url.password().unwrap_or("")).context("the password")?;
    if user.contains(&b':') {
        bail!("the user name has a ':', which Basic credentials cannot carry");
    }
    let mut token = user;
    token.push(b':');
    token.extend_from_slice(&password);
    let encoded = base64::engine::general_purpose::STANDARD.encode(token);
    let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))
        .context("the credentials are not a header value")?;
    value.set_sensitive(true);
    Ok(Some(value))
}

/// `%XX` sequences decoded; any other byte as it is.
fn percent_decode(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .context("a % not followed by two hex digits")?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Whether `cfg` builds a parent that takes `[outbound]`'s TLS ([`tls`]): the egress listener is
/// on and its `parent` is `https://`. `doctor` and the startup log count it among `[outbound]`'s
/// users ([`crate::outbound::inheritors`]), and `doctor` lints the certificate it presents.
pub(crate) fn takes_outbound(cfg: &crate::config::Config) -> bool {
    cfg.egress.enabled
        && matches!(Parent::parse(&cfg.egress.parent), Ok(Some(url)) if url.scheme() == "https")
}

/// The settings an `https://` parent's TLS is built from: `[outbound]`'s, as a section with no
/// keys of its own inherits them. Only its trust and its client certificate are used: the parent
/// is dialled directly, so `[outbound]`'s `proxy` never applies to it.
pub(crate) fn outbound_settings(outbound: &OutboundDefaultsCfg) -> OutboundCfg {
    OutboundCfg {
        defaults: outbound.clone(),
        ..Default::default()
    }
}

/// The TLS client for an `https://` parent at `host`: `[outbound]`'s trust (the public roots, and
/// `extra_ca_path` beside them) and its client certificate, as any outbound client inheriting them
/// has, on the process's provider.
fn tls(outbound: &OutboundDefaultsCfg, host: &str) -> Result<(TlsConnector, ServerName<'static>)> {
    let cfg = outbound_settings(outbound);
    let settings = Settings::of(&cfg, "https://");
    let roots = settings.trust.roots("egress.parent")?;
    let identity = match settings.identity {
        Some((cert, key, from)) => crate::outbound::identity(cert, key, "egress.parent")
            .with_context(|| from.key("egress.parent", "client_cert_path"))?,
        None => None,
    };
    let config = crate::outbound::client_config(roots, identity, crate::tls::default_provider())?;
    let name = ServerName::try_from(host.to_string())
        .with_context(|| format!("{host} is not a TLS server name"))?;
    Ok((TlsConnector::from(std::sync::Arc::new(config)), name))
}

/// A connection with bytes already read from it put back in front: what the parent sent after its
/// answer head, read with the head.
pub(crate) struct Rewound {
    prefix: Vec<u8>,
    pos: usize,
    inner: Stream,
}

impl Rewound {
    pub(crate) fn new(prefix: Vec<u8>, inner: Stream) -> Rewound {
        Rewound {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for Rewound {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Rewound {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parent(raw: &str) -> Parent {
        Parent::build(
            &Parent::parse(raw).unwrap().unwrap(),
            &OutboundDefaultsCfg::default(),
        )
        .unwrap()
    }

    #[test]
    fn an_unreachable_parent_is_warned_about_once_per_window() {
        let p = parent("http://proxy.corp.example:3128");
        assert!(p.warn_unreachable_now(), "the first failure warns");
        assert!(
            !p.warn_unreachable_now(),
            "a repeat inside the window does not"
        );
        *p.warned_at.lock().unwrap() = Some(
            std::time::Instant::now()
                - UNREACHABLE_WARN_EVERY
                - std::time::Duration::from_millis(1),
        );
        assert!(p.warn_unreachable_now(), "after the window it warns again");
    }

    #[test]
    fn loopback_hosts_are_told_apart() {
        for h in ["localhost", "LOCALHOST", "127.0.0.1", "::1"] {
            assert!(is_loopback_host(h), "{h}");
        }
        for h in ["proxy.corp.example", "10.0.0.1", "0.0.0.0"] {
            assert!(!is_loopback_host(h), "{h}");
        }
    }

    #[test]
    fn a_parent_url_is_http_or_https_a_host_and_nothing_after_it() {
        assert!(Parent::parse("").unwrap().is_none());
        assert!(Parent::parse(" none ").unwrap().is_none());
        let p = parent("http://proxy.corp:3128");
        assert_eq!((p.host.as_str(), p.port), ("proxy.corp", 3128));
        assert!(p.authorization.is_none() && p.tls.is_none());
        assert_eq!(parent("http://proxy.corp").port, 80);
        let p = parent("https://[2001:db8::1]");
        assert_eq!((p.host.as_str(), p.port), ("2001:db8::1", 443));
        assert!(p.tls.is_some());
        for bad in [
            "proxy.corp:3128",
            "socks5://proxy.corp:1080",
            "ftp://proxy.corp",
            "http://proxy.corp:3128/path",
            "http://proxy.corp:3128/?q=1",
            "http://u:p%zz@proxy.corp:3128",
            "http://",
        ] {
            assert!(Parent::parse(bad).is_err(), "{bad}");
        }
        // The password is in no error.
        for bad in [
            "socks5://u:hunter2@proxy.corp:1080",
            "http://u:hunter2@proxy.corp:3128/path",
            "u:hunter2@proxy.corp:3128",
        ] {
            let e = format!("{:#}", Parent::parse(bad).unwrap_err());
            assert!(!e.contains("hunter2") && e.contains("egress.parent"), "{e}");
        }
    }

    #[test]
    fn the_userinfo_becomes_basic_credentials_and_is_never_shown() {
        let p = parent("http://agent%40corp:p%3Ass%20w@proxy.corp:3128");
        let auth = p.authorization().unwrap();
        assert!(auth.is_sensitive());
        let token = auth.to_str().unwrap().strip_prefix("Basic ").unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(token)
            .unwrap();
        assert_eq!(decoded, b"agent@corp:p:ss w");
        assert!(!p.shown().contains("p%3Ass") && !format!("{p:?}").contains("p%3Ass"));
        // A user alone is a user with an empty password.
        let p = parent("http://agent@proxy.corp:3128");
        assert!(p.authorization().is_some());
        // A ':' in the user name cannot be carried.
        assert!(Parent::parse("http://a%3Ab:pw@proxy.corp:3128").is_err());
    }

    #[test]
    fn an_answer_status_is_read_from_its_status_line_only() {
        assert_eq!(
            status(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(status(b"HTTP/1.0 407\r\n\r\n"), Some(407));
        for bad in [
            &b"HTTP/2 200\r\n\r\n"[..],
            b"HTTP/1.1 20\r\n\r\n",
            b"HTTP/1.1 2000 x\r\n\r\n",
            b"SSH-2.0-OpenSSH\r\n\r\n",
            b"HTTP/1.1 200",
        ] {
            assert_eq!(status(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_parent_on_the_listener_itself_is_recognised() {
        let listen = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(parent("http://127.0.0.1:3128").is(listen("127.0.0.1:3128")));
        assert!(parent("http://localhost:3128").is(listen("0.0.0.0:3128")));
        assert!(parent("http://[::1]:3128").is(listen("[::]:3128")));
        assert!(!parent("http://127.0.0.1:3129").is(listen("127.0.0.1:3128")));
        assert!(!parent("http://proxy.corp:3128").is(listen("0.0.0.0:3128")));
        assert!(!parent("http://10.0.0.8:3128").is(listen("10.0.0.7:3128")));
    }

    #[tokio::test]
    async fn the_connect_carries_our_credentials_and_keeps_what_followed_the_answer() {
        let p = parent("http://eggrd:s3cret@proxy.corp:3128");
        let (mut ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let deadline = Deadline::now() + std::time::Duration::from_secs(5);
        let parent_side = tokio::spawn(async move {
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                theirs.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            theirs
                .write_all(
                    b"HTTP/1.1 200 Connection established\r\nVia: 1.1 corp\r\n\r\nSSH-2.0-x\r\n",
                )
                .await
                .unwrap();
            String::from_utf8(head).unwrap()
        });
        let rest = p.open(&mut ours, "Example.COM:22", deadline).await.unwrap();
        let head = parent_side.await.unwrap();
        assert!(head.starts_with("CONNECT Example.COM:22 HTTP/1.1\r\nHost: Example.COM:22\r\n"));
        assert!(
            head.contains("Proxy-Authorization: Basic ZWdncmQ6czNjcmV0\r\n"),
            "{head}"
        );
        // Whatever the server said first is not lost.
        let mut s = Rewound::new(rest, Box::new(ours));
        let mut got = [0u8; 11];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"SSH-2.0-x\r\n");
    }

    #[tokio::test]
    async fn a_refusal_a_silence_and_an_endless_head_are_each_told_apart() {
        async fn answer(bytes: Vec<u8>) -> Result<Vec<u8>, Refused> {
            let (mut ours, mut theirs) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let mut sink = [0u8; 1024];
                let _ = theirs.read(&mut sink).await;
                let _ = theirs.write_all(&bytes).await;
                // Held open, so silence is a timeout and not a close.
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            });
            let deadline = Deadline::now() + std::time::Duration::from_millis(300);
            parent("http://proxy.corp:3128")
                .open(&mut ours, "example.com:443", deadline)
                .await
        }
        assert!(matches!(
            answer(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".to_vec()).await,
            Err(Refused::Status(407))
        ));
        assert!(matches!(
            answer(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec()).await,
            Err(Refused::Status(403))
        ));
        assert!(matches!(answer(Vec::new()).await, Err(Refused::Failed(_))));
        let mut endless = b"HTTP/1.1 200 OK\r\n".to_vec();
        endless.extend(std::iter::repeat_n(b'x', MAX_HEAD + 10));
        match answer(endless).await {
            Err(Refused::Failed(why)) => assert!(why.contains("longer"), "{why}"),
            other => panic!("{other:?}"),
        }
        // A 101 is no answer to CONNECT: a failure, not a refusal and not a tunnel.
        match answer(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n".to_vec()).await {
            Err(Refused::Failed(why)) => assert!(why.contains("101"), "{why}"),
            other => panic!("{other:?}"),
        }
        // Informational heads before a refusal: still the refusal.
        assert!(matches!(
            answer(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 407 No\r\n\r\n".to_vec()).await,
            Err(Refused::Status(407))
        ));
        // Informational heads count against the one bound, all together: many small ones that
        // never end in a final answer are cut there, not read for ever.
        let mut many = Vec::new();
        while many.len() <= MAX_HEAD {
            many.extend_from_slice(
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
            );
        }
        match answer(many).await {
            Err(Refused::Failed(why)) => assert!(why.contains("longer"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// `103 Early Hints` and then the `200`, with the first tunnel bytes, all in one write: the
    /// informational head is set aside, the `200` opens the tunnel, and the bytes after it are
    /// the tunnel's.
    #[tokio::test]
    async fn informational_heads_before_the_answer_are_set_aside() {
        let p = parent("http://proxy.corp:3128");
        let (mut ours, mut theirs) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut sink = [0u8; 1024];
            let _ = theirs.read(&mut sink).await;
            theirs
                .write_all(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n\
                      HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-x\r\n",
                )
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        let deadline = Deadline::now() + std::time::Duration::from_secs(5);
        let rest = p.open(&mut ours, "example.com:22", deadline).await.unwrap();
        assert_eq!(rest, b"SSH-2.0-x\r\n");
    }

    /// A `103` padded to `total - 19` bytes, then `HTTP/1.1 200 OK\r\n\r\n` (19 bytes) and tunnel
    /// bytes, in one write: every head together is `total` bytes. What `open` returned, and our
    /// side of the connection, for the tunnel bytes it did not read yet.
    async fn heads_totalling(total: usize) -> (Result<Vec<u8>, Refused>, tokio::io::DuplexStream) {
        let last = b"HTTP/1.1 200 OK\r\n\r\n";
        let prefix = b"HTTP/1.1 103 Early Hints\r\nX-Pad: ";
        let pad = total - last.len() - prefix.len() - 4;
        let mut answer = prefix.to_vec();
        answer.extend(std::iter::repeat_n(b'a', pad));
        answer.extend_from_slice(b"\r\n\r\n");
        answer.extend_from_slice(last);
        answer.extend_from_slice(b"tunnel bytes");
        let p = parent("http://proxy.corp:3128");
        let (mut ours, mut theirs) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut sink = [0u8; 1024];
            let _ = theirs.read(&mut sink).await;
            theirs.write_all(&answer).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        let deadline = Deadline::now() + std::time::Duration::from_secs(5);
        let opened = p.open(&mut ours, "example.com:22", deadline).await;
        (opened, ours)
    }

    #[tokio::test]
    async fn the_final_head_counts_against_the_cap_with_the_informational_ones() {
        // Exactly at the cap: the tunnel opens, its bytes kept (not counted against the cap).
        // `open` reads in chunks, so the final head may end a read without the tunnel bytes:
        // what it returned and what is read after it are the tunnel bytes, together.
        let (opened, mut ours) = heads_totalling(MAX_HEAD).await;
        let mut tunnel = opened.expect("exactly at the cap opens");
        let mut more = vec![0u8; b"tunnel bytes".len().saturating_sub(tunnel.len())];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ours.read_exact(&mut more),
        )
        .await
        .expect("the tunnel bytes arrive")
        .unwrap();
        tunnel.extend_from_slice(&more);
        assert_eq!(tunnel, b"tunnel bytes");
        // One byte over, the final `200` arriving in the same read: refused, no tunnel.
        match heads_totalling(MAX_HEAD + 1).await.0 {
            Err(Refused::Failed(why)) => assert!(why.contains("longer than"), "{why}"),
            other => panic!("over the cap opened or refused wrongly: {other:?}"),
        }
    }

    #[test]
    fn credentials_in_the_clear_are_told_apart() {
        assert!(parent("http://u:pw@proxy.corp:3128").credentials_in_clear());
        assert!(parent("http://u@10.0.0.1:3128").credentials_in_clear());
        assert!(!parent("http://proxy.corp:3128").credentials_in_clear());
        assert!(!parent("http://u:pw@127.0.0.1:3128").credentials_in_clear());
        assert!(!parent("http://u:pw@localhost:3128").credentials_in_clear());
        assert!(!parent("https://u:pw@proxy.corp:3128").credentials_in_clear());
    }
}
