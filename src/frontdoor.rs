//! The front-door check: what one visitor sees of a site, graded (`edgeguard check <url>`).
//!
//! `doctor` reads a config and says what it will do. This module looks at a running site from the
//! outside and says what it actually does: the certificate it presents, whether plain HTTP
//! redirects, which response headers arrive, how its cookies are marked, and whether it hands
//! credentials to any origin that asks. It needs no config and works on any URL, behind eggrd or
//! not, so it is also the first thing to run on a site eggrd is not in front of yet.
//!
//! # Passive by construction
//!
//! A check makes the requests one browser visit would: a `GET` of the URL over HTTPS (following its
//! redirects, at most [`Options::max_redirects`]), a `GET` of the same path over plain HTTP, and a
//! `GET` of the final URL carrying an `Origin` header, as a cross-origin `fetch` does. Nothing else:
//! no path guessing, no payloads, no authentication, nothing a site's own visitors do not send.
//! Response bodies are never read.
//!
//! A URL's query can carry a token, so it is sent only over HTTPS whose certificate verified:
//! the plain-HTTP request and a request to a server whose certificate a browser would refuse go
//! out with the path alone. Reports show URLs without their query.
//!
//! # Where it connects
//!
//! Every host, including each redirect hop, goes through [`Resolve`], which returns the one address
//! to connect to, and the connection goes to that address and no other. The CLI uses
//! [`SystemResolver`] (with `--public-only`, it refuses any address that is not publicly
//! routable). A service that runs checks for URLs other people name passes its own resolver, so
//! its egress rules decide, hop by hop, and a name cannot be re-resolved to an internal address
//! between the check and the connect.
//!
//! # IDs
//!
//! Each check has a stable ID, `EG-EXT-NNN`, that is never reused or renumbered, and names the
//! hardening item (`EG-HARD-NNN`, `docs/security/HARDENING-CHECKLIST.md`) that fixes it. Results
//! carry both, so a report line, an alert and a ticket can all cite the same thing.
//!
//! The grading is pure ([`evaluate`], [`score`]) over what was seen ([`Observed`]), so it is tested
//! without a network; [`check`] is the part that goes and looks.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use reqwest::Url;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::certstore::CertInfo;

/// The version of [`Report`]'s JSON shape. Bumped on any change a consumer would notice.
pub const REPORT_VERSION: u32 = 1;

/// A certificate this close to expiry fails [`EXT_CERT_EXPIRY`].
pub const EXPIRY_WARN_DAYS: i64 = 14;

/// The shortest HSTS `max-age` that passes [`EXT_HSTS`]: 180 days.
pub const HSTS_MIN_AGE: u64 = 180 * 86_400;

/// The `Origin` the CORS probe sends. `.invalid` is reserved (RFC 6761): no site can own it, so a
/// response that names it was reflecting whatever arrived.
pub const PROBE_ORIGIN: &str = "https://eggrd-check.invalid";

// ---------------------------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------------------------

/// How much a failure matters. Ordered: `Info < Low < Medium < High`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    /// Parse a `--fail-on` value. `never` is `Ok(None)`.
    pub fn parse_threshold(s: &str) -> Result<Option<Severity>, String> {
        Ok(Some(match s.trim().to_ascii_lowercase().as_str() {
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            "info" => Severity::Info,
            "never" | "none" => return Ok(None),
            other => {
                return Err(format!(
                    "expected high, medium, low, info or never, got {other:?}"
                ))
            }
        }))
    }

    /// Points a failure at this severity takes off the score.
    fn penalty(self) -> u32 {
        match self {
            Severity::High => 25,
            Severity::Medium => 10,
            Severity::Low => 4,
            Severity::Info => 0,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// The outcome of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    /// The check does not apply to this response (a CSP check on a JSON API, a cookie check with no
    /// cookies).
    NotApplicable,
    /// The check could not be decided: what it needed was not seen (HTTPS did not answer, a probe
    /// timed out). Never counted as a pass or a failure.
    Unknown,
}

/// A check's definition: its ID, what it asserts, how much a failure matters by default, and the
/// hardening item that fixes it.
#[derive(Clone, Copy, Debug)]
pub struct Check {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub hardening: &'static str,
}

macro_rules! check {
    ($name:ident, $id:literal, $sev:ident, $hard:literal, $title:literal) => {
        pub const $name: Check = Check {
            id: $id,
            title: $title,
            severity: Severity::$sev,
            hardening: $hard,
        };
    };
}

check!(
    EXT_HTTPS,
    "EG-EXT-001",
    High,
    "EG-HARD-020",
    "HTTPS answers"
);
check!(
    EXT_CERT_TRUST,
    "EG-EXT-002",
    High,
    "EG-HARD-020",
    "The certificate is publicly trusted and names this host"
);
check!(
    EXT_CERT_EXPIRY,
    "EG-EXT-003",
    Medium,
    "EG-HARD-022",
    "The certificate is not close to expiry"
);
check!(
    EXT_TLS13,
    "EG-EXT-004",
    Info,
    "EG-HARD-026",
    "TLS 1.3 is negotiated"
);
check!(
    EXT_REDIRECT,
    "EG-EXT-010",
    Medium,
    "EG-HARD-021",
    "Plain HTTP redirects to HTTPS"
);
check!(
    EXT_NO_DOWNGRADE,
    "EG-EXT-011",
    High,
    "EG-HARD-021",
    "HTTPS never redirects to plain HTTP"
);
check!(
    EXT_HSTS,
    "EG-EXT-020",
    Medium,
    "EG-HARD-141",
    "HSTS is on, for at least 180 days"
);
check!(
    EXT_CSP,
    "EG-EXT-021",
    High,
    "EG-HARD-140",
    "A Content-Security-Policy is enforced"
);
check!(
    EXT_CSP_INLINE,
    "EG-EXT-022",
    Low,
    "EG-HARD-140",
    "The CSP blocks inline script"
);
check!(
    EXT_FRAMING,
    "EG-EXT-023",
    Low,
    "EG-HARD-142",
    "Other sites cannot frame the page"
);
check!(
    EXT_NOSNIFF,
    "EG-EXT-024",
    Low,
    "EG-HARD-142",
    "MIME sniffing is off"
);
check!(
    EXT_REFERRER,
    "EG-EXT-025",
    Low,
    "EG-HARD-142",
    "The Referrer-Policy does not leak full URLs"
);
check!(
    EXT_PERMISSIONS,
    "EG-EXT-026",
    Info,
    "EG-HARD-142",
    "A Permissions-Policy is set"
);
check!(
    EXT_BANNERS,
    "EG-EXT-030",
    Low,
    "EG-HARD-143",
    "No version banners"
);
check!(
    EXT_COOKIE_SECURE,
    "EG-EXT-031",
    Medium,
    "EG-HARD-144",
    "Cookies are Secure"
);
check!(
    EXT_COOKIE_HTTPONLY,
    "EG-EXT-032",
    Low,
    "EG-HARD-144",
    "Cookies are HttpOnly"
);
check!(
    EXT_CORS,
    "EG-EXT-040",
    Medium,
    "EG-HARD-145",
    "CORS does not trust every origin"
);

/// Every check, in report order.
pub const CHECKS: &[Check] = &[
    EXT_HTTPS,
    EXT_CERT_TRUST,
    EXT_CERT_EXPIRY,
    EXT_TLS13,
    EXT_REDIRECT,
    EXT_NO_DOWNGRADE,
    EXT_HSTS,
    EXT_CSP,
    EXT_CSP_INLINE,
    EXT_FRAMING,
    EXT_NOSNIFF,
    EXT_REFERRER,
    EXT_PERMISSIONS,
    EXT_BANNERS,
    EXT_COOKIE_SECURE,
    EXT_COOKIE_HTTPONLY,
    EXT_CORS,
];

/// One check's result. `severity` is the severity of *this* outcome, which can differ from the
/// check's default (an expired certificate is `high`; one expiring in ten days is `medium`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    /// What was seen, in a sentence. Names cookie and header names, never their values.
    pub detail: String,
    /// The hardening item that fixes a failure.
    pub hardening: String,
}

impl CheckResult {
    fn new(check: Check, status: Status, detail: impl Into<String>) -> Self {
        CheckResult {
            id: check.id.into(),
            title: check.title.into(),
            severity: check.severity,
            status,
            detail: detail.into(),
            hardening: check.hardening.into(),
        }
    }

    fn pass(check: Check, detail: impl Into<String>) -> Self {
        Self::new(check, Status::Pass, detail)
    }

    fn fail(check: Check, detail: impl Into<String>) -> Self {
        Self::new(check, Status::Fail, detail)
    }

    fn fail_at(check: Check, severity: Severity, detail: impl Into<String>) -> Self {
        CheckResult {
            severity,
            ..Self::new(check, Status::Fail, detail)
        }
    }

    fn na(check: Check, detail: impl Into<String>) -> Self {
        Self::new(check, Status::NotApplicable, detail)
    }

    fn unknown(check: Check, detail: impl Into<String>) -> Self {
        Self::new(check, Status::Unknown, detail)
    }
}

// ---------------------------------------------------------------------------------------------
// What was seen
// ---------------------------------------------------------------------------------------------

/// The TLS handshakes of the HTTPS visit. The version and `not_before` are the first hop's; the
/// verdict and `not_after` are the worst over every hop, since a visitor goes through all of them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFacts {
    /// `"TLS 1.3"` or `"TLS 1.2"`. The check offers nothing older.
    pub version: String,
    /// Why a certificate on the way would be refused by a browser that trusts the public web
    /// PKI (naming the redirect when it is not the first hop's); `None` when every one would be
    /// accepted.
    pub verify_error: Option<String>,
    /// Validity, unix seconds: the first hop's start, and the soonest expiry of any hop. `None`
    /// when it could not be read.
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    /// Issuer and subject are the same name.
    pub self_issued: Option<bool>,
}

/// The HTTPS visit: the handshake, then the response the redirect chain ended on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsSeen {
    pub tls: TlsFacts,
    /// The address the first hop connected to.
    pub address: SocketAddr,
    /// The URL whose response is graded (the last hop), without its query.
    pub final_url: String,
    pub status: u16,
    /// The graded response's headers, names lowercase, in arrival order.
    pub headers: Vec<(String, String)>,
    /// `Set-Cookie` values from every HTTPS hop, in order.
    pub set_cookies: Vec<String>,
    /// A hop that redirected to `http://`: where it pointed, without its query.
    pub downgrade: Option<String>,
}

/// The plain-HTTP visit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlainSeen {
    /// Not attempted, and why.
    Skipped(String),
    /// Nothing listens: the connection was refused.
    Closed,
    /// It answered.
    Answered {
        status: u16,
        location: Option<String>,
    },
    /// It could not be decided (a timeout, a reset).
    Error(String),
}

/// The CORS probe: the final URL fetched with `Origin: PROBE_ORIGIN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorsSeen {
    pub allow_origin: Option<String>,
    pub allow_credentials: bool,
}

/// Everything [`evaluate`] grades.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub https: Result<HttpsSeen, String>,
    pub plain: PlainSeen,
    /// `None` when HTTPS did not answer, so there was nothing to probe.
    pub cors: Option<Result<CorsSeen, String>>,
}

// ---------------------------------------------------------------------------------------------
// Grading
// ---------------------------------------------------------------------------------------------

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn headers_all<'a>(
    headers: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Does the response look like a page a browser renders? A missing `Content-Type` counts as yes:
/// a browser sniffs it, so the page-only checks still matter.
fn is_html(headers: &[(String, String)]) -> bool {
    match header(headers, "content-type") {
        None => true,
        Some(ct) => {
            let ct = ct.trim().to_ascii_lowercase();
            ct.starts_with("text/html") || ct.starts_with("application/xhtml+xml")
        }
    }
}

/// A CSP's directives: name (lowercase) → sources.
fn csp_directives(policy: &str) -> Vec<(String, Vec<String>)> {
    policy
        .split(';')
        .filter_map(|d| {
            let mut parts = d.split_whitespace();
            let name = parts.next()?.to_ascii_lowercase();
            Some((name, parts.map(str::to_string).collect()))
        })
        .collect()
}

/// Does this CSP let an inline `<script>` run? The directive that governs a script element is
/// `script-src-elem`, else `script-src`, else `default-src` (CSP3). A nonce, a hash or
/// `'strict-dynamic'` makes a browser ignore `'unsafe-inline'`; with none of them,
/// `'unsafe-inline'` (or no governing directive at all) allows it.
fn csp_allows_inline_script(policy: &str) -> bool {
    let directives = csp_directives(policy);
    let sources = ["script-src-elem", "script-src", "default-src"]
        .iter()
        .find_map(|want| directives.iter().find(|(n, _)| n == want));
    let Some((_, sources)) = sources else {
        return true;
    };
    let lower: Vec<String> = sources.iter().map(|s| s.to_ascii_lowercase()).collect();
    let neutralised = lower.iter().any(|s| {
        s.starts_with("'nonce-")
            || s.starts_with("'sha256-")
            || s.starts_with("'sha384-")
            || s.starts_with("'sha512-")
            || s == "'strict-dynamic'"
    });
    !neutralised && lower.iter().any(|s| s == "'unsafe-inline'")
}

/// Does a `frame-ancestors` source list keep other sites out? `'none'`, `'self'` and named hosts
/// do (an empty list is `'none'`). `*`, a bare scheme (`https:`) and a wildcard host with or
/// without a scheme or port (`https://*`, `https://*:*`) let any site frame the page.
fn ancestors_restrict(sources: &[String]) -> bool {
    !sources.iter().any(|s| {
        let s = s.to_ascii_lowercase();
        let bare_scheme = s.ends_with(':') && !s.contains('/') && !s.contains('.');
        let host = s.split_once("://").map_or(s.as_str(), |(_, rest)| rest);
        let host = host.split([':', '/']).next().unwrap_or("");
        bare_scheme || host == "*"
    })
}

/// The policies in a set of `Content-Security-Policy` header values. One header can carry several,
/// separated by commas, and a browser enforces each of them (CSP3).
fn csp_policies<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    values
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect()
}

/// The Referrer-Policy tokens a browser knows; any other is ignored when the header is parsed.
const REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

/// A cookie's name and the attributes that matter here. The value is never kept.
struct CookieFlags {
    name: String,
    secure: bool,
    http_only: bool,
}

fn cookie_flags(set_cookie: &str) -> CookieFlags {
    let mut parts = set_cookie.split(';');
    let name = parts
        .next()
        .and_then(|nv| nv.split('=').next())
        .unwrap_or("")
        .trim()
        .to_string();
    let attrs: Vec<String> = parts
        .map(|a| {
            a.split('=')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .collect();
    CookieFlags {
        name,
        secure: attrs.iter().any(|a| a == "secure"),
        http_only: attrs.iter().any(|a| a == "httponly"),
    }
}

/// Names, deduplicated in first-seen order, joined for a detail line.
fn name_list(names: impl Iterator<Item = String>) -> String {
    let mut seen: Vec<String> = Vec::new();
    for n in names {
        let n = if n.is_empty() {
            "(unnamed)".to_string()
        } else {
            n
        };
        if !seen.contains(&n) {
            seen.push(n);
        }
    }
    seen.join(", ")
}

/// A version number in a banner: `nginx/1.18.0`, `Apache/2.4.41 (Ubuntu)`, `PHP/8.1`.
fn has_version(banner: &str) -> bool {
    banner
        .split(|c: char| c == '/' || c.is_whitespace())
        .skip(1)
        .any(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))
}

/// Grade what was seen. `now` is unix seconds, for certificate expiry.
pub fn evaluate(obs: &Observed, now: i64) -> Vec<CheckResult> {
    let mut out = Vec::with_capacity(CHECKS.len());

    // --- TLS ----------------------------------------------------------------------------------
    let https = match &obs.https {
        Ok(h) => {
            out.push(CheckResult::pass(
                EXT_HTTPS,
                format!(
                    "{} answered {} over {}",
                    h.final_url, h.status, h.tls.version
                ),
            ));
            Some(h)
        }
        Err(e) => {
            out.push(CheckResult::fail(EXT_HTTPS, e.clone()));
            None
        }
    };

    match https {
        None => {
            for c in [EXT_CERT_TRUST, EXT_CERT_EXPIRY, EXT_TLS13] {
                out.push(CheckResult::unknown(c, "HTTPS did not answer"));
            }
        }
        Some(h) => {
            out.push(match &h.tls.verify_error {
                None => CheckResult::pass(EXT_CERT_TRUST, "a browser would accept it"),
                Some(e) => CheckResult::fail(EXT_CERT_TRUST, e.clone()),
            });
            out.push(match h.tls.not_after {
                None => CheckResult::unknown(EXT_CERT_EXPIRY, "the certificate could not be read"),
                Some(not_after) => {
                    let days = (not_after - now).div_euclid(86_400);
                    if not_after <= now {
                        CheckResult::fail_at(
                            EXT_CERT_EXPIRY,
                            Severity::High,
                            format!("expired {} day(s) ago", -days),
                        )
                    } else if days < EXPIRY_WARN_DAYS {
                        CheckResult::fail(
                            EXT_CERT_EXPIRY,
                            format!(
                                "expires in {days} day(s); renewal should have happened by now"
                            ),
                        )
                    } else {
                        CheckResult::pass(EXT_CERT_EXPIRY, format!("expires in {days} days"))
                    }
                }
            });
            out.push(if h.tls.version == "TLS 1.3" {
                CheckResult::pass(EXT_TLS13, "TLS 1.3")
            } else {
                CheckResult::fail(
                    EXT_TLS13,
                    format!("{} was negotiated when TLS 1.3 was offered", h.tls.version),
                )
            });
        }
    }

    // --- Redirects ----------------------------------------------------------------------------
    out.push(match &obs.plain {
        PlainSeen::Skipped(why) => CheckResult::na(EXT_REDIRECT, why.clone()),
        PlainSeen::Closed => CheckResult::pass(
            EXT_REDIRECT,
            "nothing listens on plain HTTP, so nothing is served without TLS (a visitor who types \
             the bare name gets no redirect either)",
        ),
        PlainSeen::Error(e) => CheckResult::unknown(EXT_REDIRECT, e.clone()),
        PlainSeen::Answered { status, location } => {
            let redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
            match (redirect, location) {
                (true, Some(loc)) if loc.to_ascii_lowercase().starts_with("https://") => {
                    CheckResult::pass(EXT_REDIRECT, format!("{status} to {loc}"))
                }
                (true, Some(loc)) => CheckResult::fail(
                    EXT_REDIRECT,
                    format!("{status} to {loc}, which is not HTTPS"),
                ),
                (true, None) => {
                    CheckResult::fail(EXT_REDIRECT, format!("{status} with no Location"))
                }
                (false, _) => CheckResult::fail(
                    EXT_REDIRECT,
                    format!("plain HTTP answered {status} instead of redirecting"),
                ),
            }
        }
    });

    match https {
        None => out.push(CheckResult::unknown(
            EXT_NO_DOWNGRADE,
            "HTTPS did not answer",
        )),
        Some(h) => out.push(match &h.downgrade {
            None => CheckResult::pass(EXT_NO_DOWNGRADE, "every redirect stayed on HTTPS"),
            Some(to) => CheckResult::fail(EXT_NO_DOWNGRADE, format!("redirected to {to}")),
        }),
    }

    // --- Response headers ---------------------------------------------------------------------
    let Some(h) = https else {
        for c in &CHECKS[out.len()..] {
            out.push(CheckResult::unknown(*c, "HTTPS did not answer"));
        }
        return out;
    };
    let hd = &h.headers;
    let html = is_html(hd);
    let not_html =
        |c: Check| CheckResult::na(c, "the response is not a page (Content-Type is not HTML)");

    out.push(match header(hd, "strict-transport-security") {
        None => CheckResult::fail(EXT_HSTS, "no Strict-Transport-Security header"),
        Some(v) => {
            let age = v.split(';').find_map(|d| {
                let (k, val) = d.split_once('=')?;
                (k.trim().eq_ignore_ascii_case("max-age"))
                    .then(|| val.trim().trim_matches('"').parse::<u64>().ok())
                    .flatten()
            });
            match age {
                Some(a) if a >= HSTS_MIN_AGE => CheckResult::pass(EXT_HSTS, format!("max-age={a}")),
                Some(a) => CheckResult::fail(
                    EXT_HSTS,
                    format!("max-age={a}, under {HSTS_MIN_AGE} (180 days)"),
                ),
                None => CheckResult::fail(EXT_HSTS, "the header has no readable max-age"),
            }
        }
    });

    let enforced: Vec<&str> = csp_policies(headers_all(hd, "content-security-policy"));
    let report_only = header(hd, "content-security-policy-report-only").is_some();
    out.push(if !html {
        not_html(EXT_CSP)
    } else if !enforced.is_empty() {
        CheckResult::pass(EXT_CSP, "Content-Security-Policy is present")
    } else if report_only {
        CheckResult::fail_at(
            EXT_CSP,
            Severity::Medium,
            "only Content-Security-Policy-Report-Only: violations are reported, not blocked",
        )
    } else {
        CheckResult::fail(EXT_CSP, "no Content-Security-Policy header")
    });

    out.push(if !html {
        not_html(EXT_CSP_INLINE)
    } else if enforced.is_empty() {
        CheckResult::na(EXT_CSP_INLINE, "no CSP is enforced (see EG-EXT-021)")
    } else if enforced.iter().all(|p| csp_allows_inline_script(p)) {
        CheckResult::fail(
            EXT_CSP_INLINE,
            "script-src (or default-src) allows 'unsafe-inline' with no nonce or hash",
        )
    } else {
        CheckResult::pass(EXT_CSP_INLINE, "inline script is blocked")
    });

    out.push(if !html {
        not_html(EXT_FRAMING)
    } else {
        // An enforced `frame-ancestors` decides on its own: a browser that sees one ignores
        // X-Frame-Options. Framing is allowed only if every such policy allows it.
        let ancestors: Vec<Vec<String>> = enforced
            .iter()
            .filter_map(|p| {
                csp_directives(p)
                    .into_iter()
                    .find(|(n, _)| n == "frame-ancestors")
                    .map(|(_, s)| s)
            })
            .collect();
        let xfo = header(hd, "x-frame-options").map(|v| v.trim().to_ascii_uppercase());
        match xfo.as_deref() {
            _ if !ancestors.is_empty() => match ancestors.iter().find(|s| ancestors_restrict(s)) {
                Some(s) => CheckResult::pass(
                    EXT_FRAMING,
                    format!("CSP frame-ancestors {}", s.join(" ")),
                ),
                None => CheckResult::fail(
                    EXT_FRAMING,
                    format!(
                        "CSP frame-ancestors {} lets any site frame the page, and a browser \
                         ignores X-Frame-Options when frame-ancestors is present",
                        ancestors[0].join(" ")
                    ),
                ),
            },
            Some(v @ ("DENY" | "SAMEORIGIN")) => {
                CheckResult::pass(EXT_FRAMING, format!("X-Frame-Options: {v}"))
            }
            Some(other) => CheckResult::fail(
                EXT_FRAMING,
                format!("X-Frame-Options: {other} is not DENY or SAMEORIGIN, and no CSP frame-ancestors"),
            ),
            None => CheckResult::fail(
                EXT_FRAMING,
                "neither X-Frame-Options nor CSP frame-ancestors",
            ),
        }
    });

    out.push(match header(hd, "x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => {
            CheckResult::pass(EXT_NOSNIFF, "X-Content-Type-Options: nosniff")
        }
        Some(v) => CheckResult::fail(EXT_NOSNIFF, format!("X-Content-Type-Options: {v}")),
        None => CheckResult::fail(EXT_NOSNIFF, "no X-Content-Type-Options header"),
    });

    out.push(match header(hd, "referrer-policy") {
        None => CheckResult::fail_at(
            EXT_REFERRER,
            Severity::Info,
            "no Referrer-Policy header; current browsers default to strict-origin-when-cross-origin",
        ),
        Some(v) => {
            // A comma-separated list is a fallback chain: unknown tokens are ignored and the
            // last one the browser knows wins.
            let last = v
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .rfind(|t| REFERRER_POLICIES.contains(&t.as_str()))
                .unwrap_or_default();
            if last.is_empty() {
                CheckResult::fail_at(
                    EXT_REFERRER,
                    Severity::Info,
                    format!(
                        "Referrer-Policy: {} names no policy a browser knows, so the default \
                         (strict-origin-when-cross-origin) applies",
                        v.trim()
                    ),
                )
            } else if last == "unsafe-url" || last == "no-referrer-when-downgrade" {
                CheckResult::fail(
                    EXT_REFERRER,
                    format!("Referrer-Policy: {last} sends the full URL to other sites"),
                )
            } else {
                CheckResult::pass(EXT_REFERRER, format!("Referrer-Policy: {last}"))
            }
        }
    });

    out.push(match header(hd, "permissions-policy") {
        Some(_) => CheckResult::pass(EXT_PERMISSIONS, "Permissions-Policy is present"),
        None => CheckResult::fail(EXT_PERMISSIONS, "no Permissions-Policy header"),
    });

    let mut banners = Vec::new();
    if let Some(server) = header(hd, "server") {
        if has_version(server) {
            banners.push(format!("Server: {server}"));
        }
    }
    for name in ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"] {
        if let Some(v) = header(hd, name) {
            banners.push(format!("{name}: {v}"));
        }
    }
    out.push(if banners.is_empty() {
        CheckResult::pass(EXT_BANNERS, "no software versions in the response headers")
    } else {
        CheckResult::fail(EXT_BANNERS, banners.join("; "))
    });

    let cookies: Vec<CookieFlags> = h.set_cookies.iter().map(|c| cookie_flags(c)).collect();
    if cookies.is_empty() {
        out.push(CheckResult::na(EXT_COOKIE_SECURE, "no cookies were set"));
        out.push(CheckResult::na(EXT_COOKIE_HTTPONLY, "no cookies were set"));
    } else {
        let insecure: Vec<&CookieFlags> = cookies.iter().filter(|c| !c.secure).collect();
        out.push(if insecure.is_empty() {
            CheckResult::pass(
                EXT_COOKIE_SECURE,
                format!("{} cookie(s), all Secure", cookies.len()),
            )
        } else {
            CheckResult::fail(
                EXT_COOKIE_SECURE,
                format!(
                    "not Secure: {}",
                    name_list(insecure.iter().map(|c| c.name.clone()))
                ),
            )
        });
        let readable: Vec<&CookieFlags> = cookies.iter().filter(|c| !c.http_only).collect();
        out.push(if readable.is_empty() {
            CheckResult::pass(
                EXT_COOKIE_HTTPONLY,
                format!("{} cookie(s), all HttpOnly", cookies.len()),
            )
        } else {
            CheckResult::fail(
                EXT_COOKIE_HTTPONLY,
                format!(
                    "readable by page script: {} (name the ones the page must read as exceptions)",
                    name_list(readable.iter().map(|c| c.name.clone()))
                ),
            )
        });
    }

    out.push(match &obs.cors {
        None => CheckResult::unknown(EXT_CORS, "HTTPS did not answer"),
        Some(Err(e)) => CheckResult::unknown(EXT_CORS, e.clone()),
        Some(Ok(c)) => {
            let reflected = c
                .allow_origin
                .as_deref()
                .is_some_and(|o| o.trim().eq_ignore_ascii_case(PROBE_ORIGIN));
            match (reflected, c.allow_credentials) {
                (true, true) => CheckResult::fail(
                    EXT_CORS,
                    "it echoes any Origin back with Access-Control-Allow-Credentials: true, so \
                     any site can read responses made with a visitor's cookies",
                ),
                (true, false) => CheckResult::fail_at(
                    EXT_CORS,
                    Severity::Low,
                    "it echoes any Origin back in Access-Control-Allow-Origin",
                ),
                (false, _) => CheckResult::pass(
                    EXT_CORS,
                    match &c.allow_origin {
                        None => "no Access-Control-Allow-Origin for an unknown origin".to_string(),
                        Some(o) => format!("Access-Control-Allow-Origin: {o}"),
                    },
                ),
            }
        }
    });

    out
}

/// The score (0–100) and letter grade for a set of results.
///
/// Each failure takes off points by severity (high 25, medium 10, low 4, info 0); `unknown` and
/// `not_applicable` take off nothing. A site whose HTTPS does not answer, or whose certificate a
/// browser would refuse, is an `F` whatever else it does: no visitor gets as far as the headers.
pub fn score(results: &[CheckResult]) -> (u32, char) {
    let lost: u32 = results
        .iter()
        .filter(|r| r.status == Status::Fail)
        .map(|r| r.severity.penalty())
        .sum();
    let score = 100u32.saturating_sub(lost);
    let blocked = results
        .iter()
        .any(|r| r.status == Status::Fail && (r.id == EXT_HTTPS.id || r.id == EXT_CERT_TRUST.id));
    let grade = if blocked {
        'F'
    } else {
        match score {
            90.. => 'A',
            80..=89 => 'B',
            65..=79 => 'C',
            50..=64 => 'D',
            _ => 'F',
        }
    };
    (score, grade)
}

// ---------------------------------------------------------------------------------------------
// The report
// ---------------------------------------------------------------------------------------------

/// A finished check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub version: u32,
    /// The URL as checked (normalised, without credentials or fragment).
    pub target: String,
    /// The URL whose response was graded, when HTTPS answered.
    pub final_url: Option<String>,
    /// The address HTTPS connected to.
    pub address: Option<String>,
    pub tls: Option<TlsFacts>,
    /// When the check ran, unix seconds.
    pub checked_at: i64,
    pub score: u32,
    pub grade: String,
    pub results: Vec<CheckResult>,
}

impl Report {
    /// Assemble a report from what was seen.
    pub fn from_observed(target: &Url, obs: &Observed, now: i64) -> Report {
        let results = evaluate(obs, now);
        let (score, grade) = score(&results);
        let https = obs.https.as_ref().ok();
        Report {
            version: REPORT_VERSION,
            target: shown(target),
            final_url: https.map(|h| h.final_url.clone()),
            address: https.map(|h| h.address.to_string()),
            tls: https.map(|h| h.tls.clone()),
            checked_at: now,
            score,
            grade: grade.to_string(),
            results,
        }
    }

    /// The most severe failure, if any failed.
    pub fn worst_failure(&self) -> Option<Severity> {
        self.results
            .iter()
            .filter(|r| r.status == Status::Fail)
            .map(|r| r.severity)
            .max()
    }

    /// Whether any failure is at or above `threshold`.
    pub fn fails_at(&self, threshold: Severity) -> bool {
        self.worst_failure().is_some_and(|w| w >= threshold)
    }

    /// The report for a terminal.
    pub fn render_text(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        let _ = writeln!(s, "edgeguard check {}", self.target);
        if let Some(addr) = &self.address {
            let _ = write!(s, "  address  {addr}");
            if let Some(tls) = &self.tls {
                let _ = write!(s, "   {}", tls.version);
                if let Some(not_after) = tls.not_after {
                    let days = (not_after - self.checked_at).div_euclid(86_400);
                    if days >= 0 {
                        let _ = write!(s, "   certificate expires in {days} days");
                    } else {
                        let _ = write!(s, "   certificate expired {} days ago", -days);
                    }
                }
            }
            s.push('\n');
        }
        let _ = writeln!(s, "  grade    {} ({}/100)\n", self.grade, self.score);
        for r in &self.results {
            let glyph = match r.status {
                Status::Pass => "✓",
                Status::Fail => "✗",
                Status::NotApplicable => "–",
                Status::Unknown => "?",
            };
            let _ = write!(s, "  {glyph} {}  {}", r.id, r.title);
            if r.status == Status::Fail {
                let _ = write!(s, "  [{}]", r.severity);
            }
            s.push('\n');
            if r.status != Status::Pass {
                let _ = writeln!(s, "      {}", r.detail);
            }
            if r.status == Status::Fail {
                let _ = writeln!(
                    s,
                    "      fix: {} (docs/security/HARDENING-CHECKLIST.md)",
                    r.hardening
                );
            }
        }
        let fails = self
            .results
            .iter()
            .filter(|r| r.status == Status::Fail)
            .count();
        let unknown = self
            .results
            .iter()
            .filter(|r| r.status == Status::Unknown)
            .count();
        let _ = writeln!(
            s,
            "\n{} check(s), {fails} failed, {unknown} undecided. Passive: one visit's requests, \
             no path guessing, no payloads.",
            self.results.len()
        );
        s
    }
}

// ---------------------------------------------------------------------------------------------
// Where to connect
// ---------------------------------------------------------------------------------------------

/// A boxed future, for [`Resolve`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Decides the one address a host is reached at, or refuses it. The error is shown to whoever
/// asked for the check, as the reason HTTPS (or plain HTTP) did not answer.
pub trait Resolve: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16)
        -> BoxFuture<'a, Result<SocketAddr, String>>;
}

/// The system resolver, optionally refusing addresses that are not publicly routable.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver {
    /// Refuse a host when any address it resolves to is not public (see [`is_public_addr`]).
    /// A name that resolves to one public and one private address is refused: which one a
    /// connection lands on is not ours to choose.
    pub public_only: bool,
}

impl Resolve for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<SocketAddr, String>> {
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
                Ok(ip) => vec![SocketAddr::new(ip, port)],
                Err(_) => tokio::net::lookup_host((host, port))
                    .await
                    .map_err(|e| format!("could not resolve {host}: {e}"))?
                    .collect(),
            };
            if addrs.is_empty() {
                return Err(format!("{host} has no addresses"));
            }
            if self.public_only {
                if let Some(bad) = addrs.iter().find(|a| !is_public_addr(a.ip())) {
                    return Err(format!(
                        "refused: {host} resolves to {}, which is not a public address",
                        bad.ip()
                    ));
                }
            }
            // IPv4 first: plenty of networks that run a check have no IPv6 route out.
            Ok(*addrs.iter().find(|a| a.is_ipv4()).unwrap_or(&addrs[0]))
        })
    }
}

/// A globally routable unicast address: not private, loopback, link-local (which includes the
/// cloud metadata address 169.254.169.254), carrier-grade NAT, documentation, benchmarking,
/// reserved, multicast or unspecified. IPv4-mapped and NAT64 IPv6 addresses are judged by the
/// IPv4 address they carry.
pub fn is_public_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            // 64:ff9b::/96, NAT64: the last 32 bits are an IPv4 address.
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                let o = v6.octets();
                return is_public_v4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            // 2002::/16, 6to4: bits 16–47 are an IPv4 address.
            if s[0] == 0x2002 {
                let o = v6.octets();
                return is_public_v4(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                // 2001:db8::/32, documentation.
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || v6 == Ipv6Addr::UNSPECIFIED)
        }
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        // 0.0.0.0/8, "this network".
        || o[0] == 0
        // 100.64.0.0/10, carrier-grade NAT, where a cloud's internal fabric often sits.
        || (o[0] == 100 && (64..128).contains(&o[1]))
        // 192.0.0.0/24, IETF protocol assignments.
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15, benchmarking.
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4, reserved.
        || o[0] >= 240)
}

// ---------------------------------------------------------------------------------------------
// Going and looking
// ---------------------------------------------------------------------------------------------

/// How a check runs.
#[derive(Clone)]
pub struct Options {
    pub resolver: Arc<dyn Resolve>,
    /// CAs trusted in addition to the public web PKI (an internal CA, a test CA).
    pub extra_roots: Vec<CertificateDer<'static>>,
    /// Each network step (resolve, connect, handshake, response) gets this long.
    pub timeout: Duration,
    /// The port plain HTTP is checked on. `None`: port 80, and only when the HTTPS URL is on the
    /// default port; a site on a custom HTTPS port has no plain port we could assume.
    pub http_port: Option<u16>,
    pub max_redirects: usize,
    pub user_agent: String,
}

impl Options {
    pub fn new(resolver: Arc<dyn Resolve>) -> Self {
        Options {
            resolver,
            extra_roots: Vec::new(),
            timeout: Duration::from_secs(10),
            http_port: None,
            max_redirects: 5,
            user_agent: format!(
                "eggrd-check/{} (+https://eggrd.dev/docs/cli.html)",
                env!("CARGO_PKG_VERSION")
            ),
        }
    }
}

/// Parse what someone typed into the URL to check: a bare name means `https://`, only `http` and
/// `https` are accepted, and a URL carrying credentials is refused rather than sent on.
pub fn parse_target(input: &str) -> Result<Url, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("no URL to check".into());
    }
    let with_scheme = if input.contains("://") {
        input.to_string()
    } else {
        format!("https://{input}")
    };
    let mut url = Url::parse(&with_scheme).map_err(|e| format!("not a URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "only http and https URLs can be checked, not {}",
            url.scheme()
        ));
    }
    if url.host().is_none() {
        return Err("the URL has no host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the URL carries credentials; a check sends none, so remove them".into());
    }
    url.set_fragment(None);
    Ok(url)
}

/// The URL without its query, for showing in a result: a query can carry a token.
fn shown(url: &Url) -> String {
    let mut u = url.clone();
    u.set_query(None);
    u.set_fragment(None);
    u.to_string()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Run the check against `target` (see [`parse_target`]). An `Err` means the input was not
/// checkable at all; a site that does not answer is a report with failures, not an error.
pub async fn check(target: &str, opts: &Options) -> Result<Report, String> {
    let url = parse_target(target)?;
    let obs = observe(&url, opts).await;
    Ok(Report::from_observed(&url, &obs, now_unix()))
}

/// Make the visit's requests and record what came back.
pub async fn observe(url: &Url, opts: &Options) -> Observed {
    let roots = Arc::new(root_store(&opts.extra_roots));

    // Where plain HTTP is checked, and where HTTPS starts.
    let (plain_url, mut https_url): (Result<Url, String>, Url) = if url.scheme() == "https" {
        let plain = match (url.port(), opts.http_port) {
            (_, Some(p)) => with_scheme_port(url, "http", Some(p)),
            (None, None) => with_scheme_port(url, "http", None),
            (Some(p), None) => Err(format!(
                "HTTPS is on port {p}, so the plain-HTTP port is not known (pass --http-port)"
            )),
        };
        (plain, url.clone())
    } else {
        let plain = match opts.http_port {
            Some(p) => with_scheme_port(url, "http", Some(p)),
            None => Ok(url.clone()),
        };
        let https = with_scheme_port(url, "https", None).unwrap_or_else(|_| url.clone());
        (plain, https)
    };

    let plain = match plain_url {
        Err(why) => PlainSeen::Skipped(why),
        Ok(p) => {
            let (seen, target) = fetch_plain(&p, opts).await;
            // Started from an `http://` URL: follow its redirect into HTTPS when it stays on the
            // same host, so the HTTPS half checks the port (and the resource) the site named.
            if url.scheme() == "http" {
                if let Some(next) = target {
                    if next.scheme() == "https" && next.host_str() == url.host_str() {
                        https_url = next;
                    }
                }
            }
            seen
        }
    };

    // The probe goes to the URL the visit ended on, query and all: `HttpsSeen::final_url` drops
    // the query for display, so it is not the URL to fetch.
    let (https, cors) = match fetch_https_chain(&https_url, opts, &roots).await {
        Ok((seen, final_url)) => {
            let cors = fetch(&final_url, opts, &roots, Some(PROBE_ORIGIN))
                .await
                .map(|ex| CorsSeen {
                    allow_origin: header(&ex.headers, "access-control-allow-origin")
                        .map(str::to_string),
                    allow_credentials: header(&ex.headers, "access-control-allow-credentials")
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true")),
                })
                .map_err(|e| format!("the CORS probe failed: {e}"));
            (Ok(seen), Some(cors))
        }
        Err(e) => (Err(e), None),
    };

    Observed { https, plain, cors }
}

fn with_scheme_port(url: &Url, scheme: &str, port: Option<u16>) -> Result<Url, String> {
    let mut u = url.clone();
    u.set_scheme(scheme)
        .map_err(|_| format!("cannot switch {url} to {scheme}"))?;
    u.set_port(port)
        .map_err(|_| format!("cannot set a port on {url}"))?;
    Ok(u)
}

/// The CA certificates in a PEM file, for [`Options::extra_roots`].
pub fn load_extra_roots(path: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    crate::tls::load_certs(path)
}

fn root_store(extra: &[CertificateDer<'static>]) -> RootCertStore {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra {
        // A CA the caller named that rustls cannot use is skipped: the check then reports the
        // site's certificate as untrusted, which is what a browser would say too.
        let _ = roots.add(der.clone());
    }
    roots
}

/// One response's head.
struct Exchange {
    status: u16,
    headers: Vec<(String, String)>,
    tls: Option<TlsFacts>,
    addr: SocketAddr,
}

/// The plain-HTTP visit, and where its redirect points in full (query included), for following
/// it. [`PlainSeen`] carries the location without its query, for showing.
async fn fetch_plain(url: &Url, opts: &Options) -> (PlainSeen, Option<Url>) {
    match fetch(url, opts, &Arc::new(RootCertStore::empty()), None).await {
        Ok(ex) => {
            let raw = header(&ex.headers, "location");
            let target = raw.and_then(|l| url.join(l).ok());
            let location = match (&target, raw) {
                (Some(u), _) => Some(shown(u)),
                (None, Some(l)) => Some(l.to_string()),
                (None, None) => None,
            };
            (
                PlainSeen::Answered {
                    status: ex.status,
                    location,
                },
                target,
            )
        }
        Err(FetchError::Refused) => (PlainSeen::Closed, None),
        Err(e) => (PlainSeen::Error(e.to_string()), None),
    }
}

/// Follow the HTTPS redirect chain from `start`. Returns what was seen and the URL the chain
/// ended on, with its query.
async fn fetch_https_chain(
    start: &Url,
    opts: &Options,
    roots: &Arc<RootCertStore>,
) -> Result<(HttpsSeen, Url), String> {
    let mut url = start.clone();
    let mut set_cookies = Vec::new();
    // The first hop's handshake is what the report shows; trust and expiry are the worst of
    // every hop, since a visitor has to get through all of them.
    let mut first: Option<(TlsFacts, SocketAddr)> = None;
    let mut worst_error: Option<String> = None;
    let mut soonest_expiry: Option<i64> = None;
    let mut hops = 0;
    loop {
        let ex = fetch(&url, opts, roots, None).await.map_err(|e| {
            if hops == 0 {
                e.to_string()
            } else {
                format!("following the redirect to {}: {e}", shown(&url))
            }
        })?;
        let facts = ex.tls.clone().unwrap_or_default();
        if worst_error.is_none() {
            worst_error = facts.verify_error.as_ref().map(|e| {
                if hops == 0 {
                    e.clone()
                } else {
                    format!("after the redirect to {}: {e}", shown(&url))
                }
            });
        }
        if let Some(t) = facts.not_after {
            soonest_expiry = Some(soonest_expiry.map_or(t, |s| s.min(t)));
        }
        if first.is_none() {
            first = Some((facts, ex.addr));
        }
        set_cookies.extend(headers_all(&ex.headers, "set-cookie").map(str::to_string));

        // Every redirect is looked at, so a redirect to plain HTTP counts even when the hop
        // limit stops the chain; the limit only decides whether another HTTPS hop is followed.
        let next = matches!(ex.status, 301 | 302 | 303 | 307 | 308)
            .then(|| header(&ex.headers, "location"))
            .flatten()
            .and_then(|loc| url.join(loc).ok());
        let mut downgrade = None;
        match next {
            Some(n) if n.scheme() == "https" && hops < opts.max_redirects => {
                url = n;
                hops += 1;
                continue;
            }
            Some(n) if n.scheme() == "http" => downgrade = Some(shown(&n)),
            _ => {}
        }
        let (mut tls, address) = first.expect("set on the first hop");
        tls.verify_error = worst_error;
        tls.not_after = soonest_expiry;
        let seen = HttpsSeen {
            tls,
            address,
            final_url: shown(&url),
            status: ex.status,
            headers: ex.headers,
            set_cookies,
            downgrade,
        };
        return Ok((seen, url));
    }
}

#[derive(Debug)]
enum FetchError {
    /// The connection was refused: nothing listens.
    Refused,
    Other(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Refused => f.write_str("connection refused"),
            FetchError::Other(s) => f.write_str(s),
        }
    }
}

async fn step<T, E: fmt::Display>(
    opts: &Options,
    what: &str,
    fut: impl Future<Output = Result<T, E>>,
) -> Result<T, FetchError> {
    match tokio::time::timeout(opts.timeout, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(FetchError::Other(format!("{what}: {e}"))),
        Err(_) => Err(FetchError::Other(format!(
            "{what}: no answer within {}s",
            opts.timeout.as_secs()
        ))),
    }
}

/// One `GET` of `url`, over TLS when it is `https`. Headers only; the body is never read.
async fn fetch(
    url: &Url,
    opts: &Options,
    roots: &Arc<RootCertStore>,
    origin: Option<&str>,
) -> Result<Exchange, FetchError> {
    // `host_str` wraps an IPv6 literal in brackets, which neither the resolver nor rustls takes.
    let host = url
        .host_str()
        .ok_or_else(|| FetchError::Other("no host".into()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| FetchError::Other("no port".into()))?;
    let addr = match tokio::time::timeout(opts.timeout, opts.resolver.resolve(&host, port)).await {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => return Err(FetchError::Other(e)),
        Err(_) => return Err(FetchError::Other(format!("resolving {host}: timed out"))),
    };

    let tcp = match tokio::time::timeout(opts.timeout, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            return Err(FetchError::Refused)
        }
        Ok(Err(e)) => return Err(FetchError::Other(format!("connecting to {addr}: {e}"))),
        Err(_) => {
            return Err(FetchError::Other(format!(
                "connecting to {addr}: no answer within {}s",
                opts.timeout.as_secs()
            )))
        }
    };

    if url.scheme() == "https" {
        let verdict = Arc::new(Recording::new(Arc::clone(roots))?);
        let mut config = ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| FetchError::Other(format!("TLS setup: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verdict) as Arc<dyn ServerCertVerifier>)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::try_from(host.clone())
            .map_err(|e| FetchError::Other(format!("{host} is not a TLS server name: {e}")))?;
        let tls = step(
            opts,
            "TLS handshake",
            tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp),
        )
        .await?;
        let facts = {
            let (_, conn) = tls.get_ref();
            let version = match conn.protocol_version() {
                Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_string(),
                Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_string(),
                Some(other) => format!("{other:?}"),
                None => "unknown".to_string(),
            };
            let info = conn
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(|der| CertInfo::from_der(der).ok());
            TlsFacts {
                version,
                verify_error: verdict.take(),
                not_before: info.as_ref().map(|i| i.not_before),
                not_after: info.as_ref().map(|i| i.not_after),
                self_issued: info.as_ref().map(|i| i.self_issued),
            }
        };
        // The query goes only to a server whose certificate verified: one that did not may be
        // anyone on the path, and a query can carry a token.
        let req = request(url, &host, opts, origin, facts.verify_error.is_none())?;
        let (status, headers) = exchange(tls, req, opts).await?;
        Ok(Exchange {
            status,
            headers,
            tls: Some(facts),
            addr,
        })
    } else {
        // Never over plain HTTP: the redirect check needs the path, not the query.
        let req = request(url, &host, opts, origin, false)?;
        let (status, headers) = exchange(tcp, req, opts).await?;
        Ok(Exchange {
            status,
            headers,
            tls: None,
            addr,
        })
    }
}

/// The `GET` for `url`, with its query only when `with_query`.
fn request(
    url: &Url,
    host: &str,
    opts: &Options,
    origin: Option<&str>,
    with_query: bool,
) -> Result<hyper::Request<Empty<Bytes>>, FetchError> {
    let host_header = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or(host)),
        None => url.host_str().unwrap_or(host).to_string(),
    };
    let mut path = url.path().to_string();
    if with_query {
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }
    }
    let mut req = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host_header)
        .header("user-agent", &opts.user_agent)
        .header("accept", "text/html,application/xhtml+xml,*/*;q=0.8")
        .header("connection", "close");
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    req.body(Empty::<Bytes>::new())
        .map_err(|e| FetchError::Other(format!("building the request: {e}")))
}

/// Send `req` over `stream` as HTTP/1.1 and return the response head.
async fn exchange<S>(
    stream: S,
    req: hyper::Request<Empty<Bytes>>,
    opts: &Options,
) -> Result<(u16, Vec<(String, String)>), FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = step(
        opts,
        "HTTP handshake",
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream)),
    )
    .await?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = step(opts, "waiting for the response", sender.send_request(req)).await;
    driver.abort();
    let resp = resp?;
    let headers = resp
        .headers()
        .iter()
        .map(|(n, v)| {
            (
                n.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    Ok((resp.status().as_u16(), headers))
}

/// A certificate verifier that records what the public web PKI would say, then lets the handshake
/// finish either way, so a site with a bad certificate is still graded on the rest. The handshake
/// signatures are still checked: this relaxes trust in the certificate, not the cryptography.
///
/// Nothing sensitive crosses a connection made this way: the check sends no credentials and reads
/// only response headers.
#[derive(Debug)]
struct Recording {
    inner: Arc<WebPkiServerVerifier>,
    verdict: Mutex<Option<String>>,
}

impl Recording {
    fn new(roots: Arc<RootCertStore>) -> Result<Self, FetchError> {
        let inner =
            WebPkiServerVerifier::builder_with_provider(roots, Arc::new(crate::tls::provider()))
                .build()
                .map_err(|e| FetchError::Other(format!("TLS setup: {e}")))?;
        Ok(Recording {
            inner,
            verdict: Mutex::new(None),
        })
    }

    fn take(&self) -> Option<String> {
        self.verdict.lock().map(|mut v| v.take()).unwrap_or(None)
    }
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(e) = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            if let Ok(mut v) = self.verdict.lock() {
                *v = Some(describe_cert_error(&e));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn describe_cert_error(e: &rustls::Error) -> String {
    match e {
        rustls::Error::InvalidCertificate(ce) => match ce {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                "the certificate has expired".into()
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "the certificate is not valid yet (check the server's clock)".into()
            }
            CertificateError::UnknownIssuer => {
                "no publicly trusted CA issued it (self-signed, a private CA, or a missing \
                 intermediate certificate)"
                    .into()
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "the certificate does not name this host".into()
            }
            CertificateError::Revoked => "the certificate has been revoked".into(),
            CertificateError::BadSignature => "the certificate's signature does not verify".into(),
            other => format!("the certificate was refused: {other:?}"),
        },
        other => format!("the certificate was refused: {other}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Tests: the grading, without a network
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_ascii_lowercase(), v.to_string()))
            .collect()
    }

    /// What an eggrd edge on its defaults serves.
    fn hardened() -> Observed {
        Observed {
            https: Ok(HttpsSeen {
                tls: TlsFacts {
                    version: "TLS 1.3".into(),
                    verify_error: None,
                    not_before: Some(NOW - 10 * 86_400),
                    not_after: Some(NOW + 60 * 86_400),
                    self_issued: Some(false),
                },
                address: "203.0.113.10:443".parse().unwrap(),
                final_url: "https://app.example.com/".into(),
                status: 200,
                headers: hdrs(&[
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Strict-Transport-Security", crate::proxy::HSTS_VALUE),
                    (
                        "Content-Security-Policy",
                        "default-src 'self'; frame-ancestors 'none'",
                    ),
                    ("X-Frame-Options", "DENY"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "strict-origin-when-cross-origin"),
                    ("Permissions-Policy", "camera=(), microphone=()"),
                    ("Server", "eggrd"),
                ]),
                set_cookies: vec!["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax".into()],
                downgrade: None,
            }),
            plain: PlainSeen::Answered {
                status: 308,
                location: Some("https://app.example.com/".into()),
            },
            cors: Some(Ok(CorsSeen {
                allow_origin: None,
                allow_credentials: false,
            })),
        }
    }

    fn with_headers(f: impl FnOnce(&mut Vec<(String, String)>)) -> Observed {
        let mut obs = hardened();
        if let Ok(h) = obs.https.as_mut() {
            f(&mut h.headers);
        }
        obs
    }

    fn result(results: &[CheckResult], check: Check) -> &CheckResult {
        results
            .iter()
            .find(|r| r.id == check.id)
            .unwrap_or_else(|| panic!("{} missing", check.id))
    }

    #[test]
    fn every_check_reports_once_in_order() {
        for obs in [
            hardened(),
            Observed {
                https: Err("down".into()),
                plain: PlainSeen::Closed,
                cors: None,
            },
        ] {
            let got: Vec<String> = evaluate(&obs, NOW).into_iter().map(|r| r.id).collect();
            let want: Vec<String> = CHECKS.iter().map(|c| c.id.to_string()).collect();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn ids_are_unique_and_cite_a_hardening_item() {
        let mut ids: Vec<&str> = CHECKS.iter().map(|c| c.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), CHECKS.len(), "duplicate check id");
        for c in CHECKS {
            assert!(c.id.starts_with("EG-EXT-") && c.id.len() == 10, "{}", c.id);
            assert!(c.hardening.starts_with("EG-HARD-"), "{}", c.id);
        }
    }

    #[test]
    fn each_hardening_item_cited_exists_in_the_checklist() {
        let checklist = include_str!("../docs/security/checklist.yaml");
        for c in CHECKS {
            assert!(
                checklist.contains(&format!("id: {}", c.hardening)),
                "{} cites {}, which docs/security/checklist.yaml does not have",
                c.id,
                c.hardening
            );
        }
    }

    #[test]
    fn an_edge_on_eggrd_defaults_gets_an_a_with_nothing_failed() {
        let results = evaluate(&hardened(), NOW);
        let failed: Vec<&CheckResult> = results
            .iter()
            .filter(|r| r.status == Status::Fail)
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
        assert_eq!(score(&results), (100, 'A'));
    }

    #[test]
    fn https_down_is_an_f_with_the_rest_undecided() {
        let obs = Observed {
            https: Err("connecting to 203.0.113.10:443: connection refused".into()),
            plain: PlainSeen::Answered {
                status: 200,
                location: None,
            },
            cors: None,
        };
        let results = evaluate(&obs, NOW);
        assert_eq!(result(&results, EXT_HTTPS).status, Status::Fail);
        assert_eq!(result(&results, EXT_HSTS).status, Status::Unknown);
        assert_eq!(result(&results, EXT_CORS).status, Status::Unknown);
        assert_eq!(result(&results, EXT_REDIRECT).status, Status::Fail);
        assert_eq!(score(&results).1, 'F');
    }

    #[test]
    fn an_untrusted_certificate_is_an_f_however_good_the_headers() {
        let mut obs = hardened();
        obs.https.as_mut().unwrap().tls.verify_error = Some("self-signed".into());
        let results = evaluate(&obs, NOW);
        assert_eq!(result(&results, EXT_CERT_TRUST).status, Status::Fail);
        assert_eq!(score(&results).1, 'F');
    }

    #[test]
    fn certificate_expiry_is_medium_when_close_and_high_when_past() {
        let mut obs = hardened();
        obs.https.as_mut().unwrap().tls.not_after = Some(NOW + 5 * 86_400);
        let r = evaluate(&obs, NOW);
        let r = result(&r, EXT_CERT_EXPIRY);
        assert_eq!((r.status, r.severity), (Status::Fail, Severity::Medium));

        obs.https.as_mut().unwrap().tls.not_after = Some(NOW - 86_400);
        let r = evaluate(&obs, NOW);
        let r = result(&r, EXT_CERT_EXPIRY);
        assert_eq!((r.status, r.severity), (Status::Fail, Severity::High));
    }

    #[test]
    fn plain_http_must_redirect_to_https() {
        for (plain, want) in [
            (
                PlainSeen::Answered {
                    status: 301,
                    location: Some("https://app.example.com/".into()),
                },
                Status::Pass,
            ),
            (
                PlainSeen::Answered {
                    status: 302,
                    location: Some("http://app.example.com/login".into()),
                },
                Status::Fail,
            ),
            (
                PlainSeen::Answered {
                    status: 200,
                    location: None,
                },
                Status::Fail,
            ),
            (PlainSeen::Closed, Status::Pass),
            (
                PlainSeen::Skipped("custom port".into()),
                Status::NotApplicable,
            ),
            (PlainSeen::Error("timed out".into()), Status::Unknown),
        ] {
            let mut obs = hardened();
            obs.plain = plain.clone();
            let r = evaluate(&obs, NOW);
            assert_eq!(result(&r, EXT_REDIRECT).status, want, "{plain:?}");
        }
    }

    #[test]
    fn a_redirect_back_to_plain_http_is_high() {
        let mut obs = hardened();
        obs.https.as_mut().unwrap().downgrade = Some("http://app.example.com/".into());
        let r = evaluate(&obs, NOW);
        let r = result(&r, EXT_NO_DOWNGRADE);
        assert_eq!((r.status, r.severity), (Status::Fail, Severity::High));
    }

    #[test]
    fn hsts_needs_180_days() {
        let short = with_headers(|h| {
            h.retain(|(n, _)| n != "strict-transport-security");
            h.push(("strict-transport-security".into(), "max-age=3600".into()));
        });
        assert_eq!(
            result(&evaluate(&short, NOW), EXT_HSTS).status,
            Status::Fail
        );
        let missing = with_headers(|h| h.retain(|(n, _)| n != "strict-transport-security"));
        assert_eq!(
            result(&evaluate(&missing, NOW), EXT_HSTS).status,
            Status::Fail
        );
    }

    #[test]
    fn csp_report_only_is_a_medium_failure_and_none_is_high() {
        let ro = with_headers(|h| {
            for (n, _) in h.iter_mut() {
                if n == "content-security-policy" {
                    *n = "content-security-policy-report-only".into();
                }
            }
        });
        let r = evaluate(&ro, NOW);
        let r = result(&r, EXT_CSP);
        assert_eq!((r.status, r.severity), (Status::Fail, Severity::Medium));

        let none = with_headers(|h| h.retain(|(n, _)| n != "content-security-policy"));
        let r = evaluate(&none, NOW);
        let csp = result(&r, EXT_CSP);
        assert_eq!((csp.status, csp.severity), (Status::Fail, Severity::High));
        // Framing still passes on X-Frame-Options alone.
        assert_eq!(result(&r, EXT_FRAMING).status, Status::Pass);
    }

    #[test]
    fn page_only_checks_do_not_apply_to_an_api() {
        let api = with_headers(|h| {
            h.retain(|(n, _)| {
                n != "content-security-policy" && n != "x-frame-options" && n != "content-type"
            });
            h.push(("content-type".into(), "application/json".into()));
        });
        let r = evaluate(&api, NOW);
        for c in [EXT_CSP, EXT_CSP_INLINE, EXT_FRAMING] {
            assert_eq!(result(&r, c).status, Status::NotApplicable, "{}", c.id);
        }
    }

    #[test]
    fn inline_script_is_allowed_only_without_a_nonce_or_hash() {
        assert!(csp_allows_inline_script(
            "default-src 'self' 'unsafe-inline'"
        ));
        assert!(csp_allows_inline_script("img-src 'self'"));
        assert!(!csp_allows_inline_script("default-src 'self'"));
        assert!(!csp_allows_inline_script(
            "script-src 'self' 'unsafe-inline' 'nonce-abc123'"
        ));
        assert!(!csp_allows_inline_script(
            "default-src 'unsafe-inline'; script-src 'self'"
        ));
        assert!(!csp_allows_inline_script(
            "script-src 'unsafe-inline' 'strict-dynamic' 'sha256-xyz='"
        ));
    }

    #[test]
    fn a_strict_second_csp_blocks_inline_script_even_if_the_first_allows_it() {
        let obs = with_headers(|h| {
            h.retain(|(n, _)| n != "content-security-policy");
            h.push((
                "content-security-policy".into(),
                "default-src * 'unsafe-inline'".into(),
            ));
            h.push(("content-security-policy".into(), "script-src 'self'".into()));
        });
        assert_eq!(
            result(&evaluate(&obs, NOW), EXT_CSP_INLINE).status,
            Status::Pass
        );
    }

    #[test]
    fn version_banners_fail_and_bare_product_names_pass() {
        assert!(has_version("nginx/1.18.0"));
        assert!(has_version("Apache/2.4.41 (Ubuntu)"));
        assert!(!has_version("nginx"));
        assert!(!has_version("cloudflare"));
        let obs = with_headers(|h| {
            h.retain(|(n, _)| n != "server");
            h.push(("server".into(), "nginx/1.18.0".into()));
            h.push(("x-powered-by".into(), "Express".into()));
        });
        let r = evaluate(&obs, NOW);
        let r = result(&r, EXT_BANNERS);
        assert_eq!(r.status, Status::Fail);
        assert!(r.detail.contains("nginx/1.18.0") && r.detail.contains("Express"));
    }

    #[test]
    fn cookie_findings_name_cookies_and_never_print_values() {
        let mut obs = hardened();
        obs.https.as_mut().unwrap().set_cookies = vec![
            "session=SECRETVALUE123; Path=/".into(),
            "theme=dark; Secure".into(),
            "session=SECRETVALUE456; Path=/".into(),
        ];
        let r = evaluate(&obs, NOW);
        let secure = result(&r, EXT_COOKIE_SECURE);
        assert_eq!(secure.status, Status::Fail);
        assert_eq!(secure.detail, "not Secure: session");
        let http_only = result(&r, EXT_COOKIE_HTTPONLY);
        assert_eq!(http_only.status, Status::Fail);
        assert!(http_only.detail.contains("session, theme"));
        for res in &r {
            assert!(!res.detail.contains("SECRETVALUE"), "{res:?}");
        }
    }

    #[test]
    fn cors_reflecting_any_origin_with_credentials_is_medium() {
        let mut obs = hardened();
        obs.cors = Some(Ok(CorsSeen {
            allow_origin: Some(PROBE_ORIGIN.into()),
            allow_credentials: true,
        }));
        let r = evaluate(&obs, NOW);
        let c = result(&r, EXT_CORS);
        assert_eq!((c.status, c.severity), (Status::Fail, Severity::Medium));

        obs.cors = Some(Ok(CorsSeen {
            allow_origin: Some(PROBE_ORIGIN.into()),
            allow_credentials: false,
        }));
        let r = evaluate(&obs, NOW);
        let c = result(&r, EXT_CORS);
        assert_eq!((c.status, c.severity), (Status::Fail, Severity::Low));

        obs.cors = Some(Ok(CorsSeen {
            allow_origin: Some("*".into()),
            allow_credentials: false,
        }));
        assert_eq!(result(&evaluate(&obs, NOW), EXT_CORS).status, Status::Pass);
    }

    #[test]
    fn referrer_policy_absent_is_info_and_leaky_is_low() {
        let none = with_headers(|h| h.retain(|(n, _)| n != "referrer-policy"));
        let r = evaluate(&none, NOW);
        let c = result(&r, EXT_REFERRER);
        assert_eq!((c.status, c.severity), (Status::Fail, Severity::Info));
        assert_eq!(score(&r).0, 100, "an info failure costs nothing");

        let leaky = with_headers(|h| {
            h.retain(|(n, _)| n != "referrer-policy");
            h.push(("referrer-policy".into(), "no-referrer, unsafe-url".into()));
        });
        let r = evaluate(&leaky, NOW);
        let c = result(&r, EXT_REFERRER);
        assert_eq!((c.status, c.severity), (Status::Fail, Severity::Low));
    }

    #[test]
    fn grades_follow_the_score() {
        let mk = |sevs: &[Severity]| -> Vec<CheckResult> {
            sevs.iter()
                .map(|s| CheckResult::fail_at(EXT_BANNERS, *s, "x"))
                .collect()
        };
        assert_eq!(score(&mk(&[])), (100, 'A'));
        assert_eq!(score(&mk(&[Severity::Medium])), (90, 'A'));
        assert_eq!(score(&mk(&[Severity::Medium, Severity::Low])), (86, 'B'));
        assert_eq!(score(&mk(&[Severity::High])), (75, 'C'));
        assert_eq!(
            score(&mk(&[Severity::High, Severity::Medium, Severity::Low])),
            (61, 'D')
        );
        assert_eq!(score(&mk(&[Severity::High; 3])), (25, 'F'));
    }

    #[test]
    fn targets_are_normalised_and_credentials_refused() {
        assert_eq!(
            parse_target("example.com").unwrap().as_str(),
            "https://example.com/"
        );
        assert_eq!(
            parse_target("http://example.com/a#frag").unwrap().as_str(),
            "http://example.com/a"
        );
        assert!(parse_target("ftp://example.com").is_err());
        assert!(parse_target("https://user:pw@example.com").is_err());
        assert!(parse_target("").is_err());
    }

    #[test]
    fn public_addresses_exclude_everything_internal() {
        for ip in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.1.2.3",
            "192.0.0.8",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:db8::1",
            "ff02::1",
        ] {
            assert!(
                !is_public_addr(ip.parse().unwrap()),
                "{ip} counted as public"
            );
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            assert!(
                is_public_addr(ip.parse().unwrap()),
                "{ip} counted as internal"
            );
        }
    }

    #[test]
    fn script_src_elem_governs_inline_script_over_script_src() {
        assert!(csp_allows_inline_script(
            "script-src 'none'; script-src-elem 'unsafe-inline'"
        ));
        assert!(!csp_allows_inline_script(
            "script-src 'unsafe-inline'; script-src-elem 'self'"
        ));
    }

    #[test]
    fn frame_ancestors_is_judged_by_its_sources_and_overrides_x_frame_options() {
        let with = |ancestors: &str, xfo: Option<&str>| {
            let obs = with_headers(|h| {
                h.retain(|(n, _)| n != "content-security-policy" && n != "x-frame-options");
                h.push((
                    "content-security-policy".into(),
                    format!("default-src 'self'; frame-ancestors {ancestors}"),
                ));
                if let Some(x) = xfo {
                    h.push(("x-frame-options".into(), x.into()));
                }
            });
            result(&evaluate(&obs, NOW), EXT_FRAMING).status
        };
        assert_eq!(with("*", Some("DENY")), Status::Fail, "* wins over DENY");
        assert_eq!(with("https:", None), Status::Fail, "any https site");
        assert_eq!(with("'self'", None), Status::Pass);
        assert_eq!(with("'none'", None), Status::Pass);
        assert_eq!(with("https://partner.example", None), Status::Pass);
        assert_eq!(with("*.example.com", None), Status::Pass);
        assert_eq!(
            with("https://*", Some("DENY")),
            Status::Fail,
            "any https host"
        );
        assert_eq!(
            with("https://*:*", None),
            Status::Fail,
            "any host, any port"
        );
        assert_eq!(with("https://*.example.com", None), Status::Pass);
    }

    #[test]
    fn one_header_can_carry_several_policies() {
        // Two policies in one header: the second lets any site frame the page, and overrides the
        // DENY.
        let obs = with_headers(|h| {
            h.retain(|(n, _)| n != "content-security-policy");
            h.push((
                "content-security-policy".into(),
                "default-src 'self', frame-ancestors *".into(),
            ));
        });
        let r = evaluate(&obs, NOW);
        assert_eq!(result(&r, EXT_FRAMING).status, Status::Fail);
        // Inline script runs only if every policy allows it: here the first blocks it.
        let obs = with_headers(|h| {
            h.retain(|(n, _)| n != "content-security-policy");
            h.push((
                "content-security-policy".into(),
                "script-src 'self', script-src 'unsafe-inline'".into(),
            ));
        });
        assert_eq!(
            result(&evaluate(&obs, NOW), EXT_CSP_INLINE).status,
            Status::Pass
        );
    }

    #[test]
    fn unknown_referrer_tokens_are_ignored() {
        let with = |v: &str| {
            let obs = with_headers(|h| {
                h.retain(|(n, _)| n != "referrer-policy");
                h.push(("referrer-policy".into(), v.into()));
            });
            let r = evaluate(&obs, NOW);
            let c = result(&r, EXT_REFERRER);
            (c.status, c.severity)
        };
        assert_eq!(
            with("unsafe-url, invalid"),
            (Status::Fail, Severity::Low),
            "the unknown token does not override unsafe-url"
        );
        assert_eq!(with("no-referrer, invalid"), (Status::Pass, Severity::Low));
        assert_eq!(with("invalid"), (Status::Fail, Severity::Info));
    }

    #[test]
    fn the_report_never_shows_the_target_query() {
        let url = parse_target("https://app.example.com/reset?token=S3CRET").unwrap();
        let report = Report::from_observed(&url, &hardened(), NOW);
        assert_eq!(report.target, "https://app.example.com/reset");
        assert!(!serde_json::to_string(&report).unwrap().contains("S3CRET"));
        assert!(!report.render_text().contains("S3CRET"));
    }

    #[test]
    fn the_text_report_lists_failures_with_their_fix() {
        let mut obs = hardened();
        obs.https
            .as_mut()
            .unwrap()
            .headers
            .retain(|(n, _)| n != "strict-transport-security");
        let url = parse_target("https://app.example.com/").unwrap();
        let report = Report::from_observed(&url, &obs, NOW);
        let text = report.render_text();
        assert!(text.contains("✗ EG-EXT-020"), "{text}");
        assert!(text.contains("fix: EG-HARD-141"), "{text}");
        assert!(text.contains("grade    A (90/100)"), "{text}");
        assert!(report.fails_at(Severity::Medium));
        assert!(!report.fails_at(Severity::High));
    }
}
