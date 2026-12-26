//! Access-log sanitisation — keeping credentials out of the request line.
//!
//! The access log records `path?query` for every request. That is the single most useful field in
//! it and the easiest place to leak a secret: password-reset links, magic-login links, presigned
//! URLs, `?api_key=…`, `?email=…` and OAuth `?code=…` all travel in the query string, and an access
//! log is the most-copied artifact a service produces — scraped, shipped to a SIEM, retained for
//! months, and readable by people who were never meant to hold the credential.
//!
//! A proxy that advertises DLP should not be the component that writes them to disk. So the request
//! target is sanitised before it reaches the log line, on two independent signals:
//!
//!   * **By name** — a parameter whose key is a known credential/PII name ([`SENSITIVE_KEYS`], plus
//!     whatever the operator adds). Catches the common cases exactly.
//!   * **By shape** — a value that looks like a credential regardless of what it is called: a JWT,
//!     or a long high-entropy token. Catches `?t=eyJhbGciOi…`, which a name list never will.
//!
//! Neither is complete on its own and the pair is not complete either; `Drop` is there for
//! deployments that would rather lose the debugging value than reason about it. What is *not*
//! sanitised is the path itself — `/reset/<token>` is indistinguishable from `/users/<id>` without
//! knowing the application's routes, and guessing would mangle ordinary paths. Applications that put
//! secrets in path segments need `Drop` plus care.

use serde::{Deserialize, Serialize};

/// How the access log records who made a request (`log.principal`): the authenticated principal,
/// and the client certificate's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalLogMode {
    /// As authenticated: `apikey:<name>` (`apikey:<id>`, a hash of the key, for an unnamed key;
    /// never the key), the Basic username, the
    /// JWT `sub`, the certificate's name. The default: an access log that cannot say who called is
    /// half an access log, and these are identifiers, not credentials.
    #[default]
    Full,
    /// `sha256:<first 16 hex>` of it. Lines from one caller still correlate, but the log does not
    /// carry the name. Pseudonymous, not anonymous: anyone holding a list of candidate names can
    /// hash them and match.
    Hash,
    /// Not recorded.
    Off,
}

impl PrincipalLogMode {
    /// `name` as this mode records it.
    pub fn apply(self, name: &str) -> Option<String> {
        match self {
            PrincipalLogMode::Full => Some(name.to_string()),
            PrincipalLogMode::Hash => {
                let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, name.as_bytes());
                let hex: String = digest.as_ref()[..8]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                Some(format!("sha256:{hex}"))
            }
            PrincipalLogMode::Off => None,
        }
    }
}

/// How the egress listener writes its access line on stdout (`egress.log_format`, I5). Only the
/// egress listener's records: the reverse proxy's requests have no Squid equivalent (no cache, no
/// hierarchy, a route rather than a URL fetched for a client), so they stay JSON. The record
/// shipped by `[log.ship]` is the JSON record in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressLogFormat {
    /// The JSON line, as every other listener writes. The default.
    #[default]
    Json,
    /// Squid's native `access.log` line ([`squid_line`]) instead of the JSON one, so a parser
    /// written for Squid's log reads eggrd's unchanged.
    Squid,
    /// Both lines, the JSON one first: for a migration, while both parsers run.
    Both,
}

/// One of the stdout lines an egress record can be written as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressLine {
    /// The JSON line.
    Json,
    /// Squid's native line ([`squid_line`]).
    Squid,
}

impl EgressLogFormat {
    /// The lines one record is written as, in the order they are written: with `both`, the JSON
    /// line first, then Squid's.
    pub fn lines(self) -> &'static [EgressLine] {
        match self {
            EgressLogFormat::Json => &[EgressLine::Json],
            EgressLogFormat::Squid => &[EgressLine::Squid],
            EgressLogFormat::Both => &[EgressLine::Json, EgressLine::Squid],
        }
    }
}

/// What Squid's line says that the record does not: how the destination was reached, and the
/// response's type.
#[derive(Debug, Clone, Copy, Default)]
pub struct SquidHop<'a> {
    /// Connected through `egress.parent`: the hierarchy is `FIRSTUP_PARENT/<parent address>`.
    pub via_parent: bool,
    /// The forwarded response's `Content-Type`; `-` without one.
    pub content_type: Option<&'a str>,
}

/// One egress record as Squid's native `access.log` line (`logformat squid`):
///
/// ```text
/// %ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %ru %[un %Sh/%<a %mt
/// 1765280000.123    250 10.0.0.7 TCP_TUNNEL/200 5120 CONNECT example.com:443 - HIER_DIRECT/93.184.215.14 -
/// ```
///
/// Time the record was written, in seconds and milliseconds since the epoch; elapsed
/// milliseconds (the record's `duration_ms`, right-aligned in six columns); the client; the
/// result code and status; the bytes sent to the client (a tunnel's bytes down, a forwarded
/// response's body; `0` for an answer eggrd gave itself, where Squid would count its error page);
/// the method; the URL (`host:port` for a `CONNECT`, the `http://` URL with nothing after a `?`,
/// as Squid's `strip_query_terms` writes it, or the listener's own path, cut the same way); the
/// user, `-` without one;
/// the hierarchy and the address reached; the response's type.
///
/// Result codes, as Squid writes them: `TCP_TUNNEL` for a `CONNECT` that was decided (`/200`
/// when it opened, the error status when the destination or the parent failed it); `TCP_MISS`
/// for a forwarded `http://` request, with the origin's status; `TCP_DENIED/403` for a refusal
/// and `TCP_DENIED/407` for missing credentials; `NONE_NONE` for what the listener answered
/// without deciding a destination (a malformed request, `405`, the health check, the PAC file,
/// `max_tunnels`, the managed-mode stops). Hierarchy: `HIER_DIRECT/<address>` when eggrd connected
/// to the destination, `FIRSTUP_PARENT/<address>` through `egress.parent`, `HIER_NONE/-`
/// otherwise.
pub fn squid_line(
    r: &crate::logship::AccessRecord,
    hop: SquidHop<'_>,
    at: std::time::SystemTime,
) -> String {
    let since = at.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let egress = r.egress.as_ref();
    let reason = egress.and_then(|e| e.reason.as_deref());
    let address = egress.and_then(|e| e.address.as_deref());
    let connect = r.method == "CONNECT";
    let forwarded = !connect && r.target.starts_with("http://");
    let decided = matches!(
        r.outcome.as_str(),
        "ok" | "upstream_error" | "upstream_timeout"
    );
    let code = match r.outcome.as_str() {
        "egress_denied" | "unauthorized" => "TCP_DENIED",
        _ if decided && connect => "TCP_TUNNEL",
        _ if decided && forwarded => "TCP_MISS",
        _ => "NONE_NONE",
    };
    // An address in the record is the one connected to, except for a `private-address` refusal,
    // where it is the one refused: no hierarchy then, nor for anything else refused or stopped.
    let reached = matches!(r.outcome.as_str(), "ok" | "upstream_timeout")
        && reason.is_none()
        && (connect || forwarded);
    let hierarchy = match address.filter(|_| reached) {
        Some(addr) => {
            let ip = addr
                .parse::<std::net::SocketAddr>()
                .map(|a| a.ip().to_string())
                .unwrap_or_else(|_| addr.to_string());
            let tag = if hop.via_parent {
                "FIRSTUP_PARENT"
            } else {
                "HIER_DIRECT"
            };
            format!("{tag}/{ip}")
        }
        None => "HIER_NONE/-".to_string(),
    };
    let url = match egress.and_then(|e| e.destination.as_deref()) {
        Some(dest) if connect => dest,
        // Without its query, as Squid's `strip_query_terms` (on by default) writes it: everything
        // after the first `?`, the `?` kept. The query can carry a credential. The record's
        // target has none today (`egress::tunnel::Record::new` drops it); this does not rely on it.
        _ => r
            .target
            .find('?')
            .map_or(r.target.as_str(), |q| &r.target[..=q]),
    };
    let user = r.principal.as_deref().unwrap_or("-");
    format!(
        "{}.{:03} {:>6} {} {code}/{:03} {} {} {} {} {hierarchy} {}",
        since.as_secs(),
        since.subsec_millis(),
        r.duration_ms,
        squid_field(&r.client_ip, true),
        r.status,
        r.bytes_out.unwrap_or(0),
        squid_field(&r.method, false),
        // A URL's `%XX` escapes are its own: kept, as Squid writes `%ru`.
        squid_field(url, true),
        squid_field(user, false),
        squid_field(hop.content_type.unwrap_or("-"), false),
    )
}

/// A field of Squid's line, as one token: a byte that would split it or start another line (a
/// space, a control character) and a byte that is not ASCII are `%XX`, as Squid's `[` modifier
/// writes them, and so is `%` itself unless `keep_percent` (a URL's escapes). Empty is `-`.
fn squid_field(s: &str, keep_percent: bool) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let plain = |b: u8| b.is_ascii_graphic() && (keep_percent || b != b'%');
    if s.is_empty() {
        return Cow::Borrowed("-");
    }
    if s.bytes().all(plain) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for b in s.bytes() {
        if plain(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Cow::Owned(out)
}

/// Longest `User-Agent` the access log keeps, in bytes. The header is the client's to write, so it
/// is bounded rather than copied whole into every record.
pub const USER_AGENT_MAX: usize = 256;

/// A `User-Agent` value as the access log records it: at most [`USER_AGENT_MAX`] bytes, cut on a
/// character boundary, with bytes that are not UTF-8 replaced.
pub fn user_agent(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    if text.len() <= USER_AGENT_MAX {
        return text.into_owned();
    }
    let mut end = USER_AGENT_MAX;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// What to do with the query string in the access log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryLogMode {
    /// Redact values that are sensitive by name or by shape; keep the rest. The default: an access
    /// log stays useful for debugging without carrying credentials.
    #[default]
    Redact,
    /// Log the path only. The query is replaced by `?<dropped>` when one was present, so the log
    /// still shows that parameters existed.
    Drop,
    /// Log the target verbatim. Opt-in, for a deployment that has decided its logs are as sensitive
    /// as its traffic and is protecting them accordingly.
    Full,
}

/// Query-parameter names treated as credentials or personal data.
///
/// Matched case-insensitively as a **substring**, so `api_key`, `X-Api-Key` and `apikey_v2` all hit
/// on `key`. Substring matching over-redacts (`monkey=1` is caught by `key`); in an access log that
/// is the right direction to be wrong in.
pub const SENSITIVE_KEYS: &[&str] = &[
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "credential",
    "session",
    "sig",
    "signature",
    "code",
    "state",
    "nonce",
    "assertion",
    "email",
    "phone",
    "ssn",
];

/// The replacement written in place of a redacted value. Fixed, not derived from the value, so the
/// log leaks neither the secret nor its length.
const REDACTED: &str = "<redacted>";

/// Percent- and plus-decode a query component, for **classification only**.
///
/// Query components arrive encoded, and both signals below match on the decoded meaning:
/// `?%74%6f%6b%65%6e=secret` is `?token=secret` to every recipient, but matches no entry in
/// [`SENSITIVE_KEYS`] as written. A JWT with its dots encoded as `%2E` slips past the shape check
/// the same way. Classifying on the raw text alone therefore redacts exactly the credentials that
/// were not obfuscated.
///
/// Returns borrowed when there is nothing to decode, which is the overwhelming majority of
/// components. Invalid UTF-8 in the decoded bytes is replaced rather than rejected — this feeds a
/// substring match, and a lossy character cannot make a sensitive name look innocuous.
fn decode_component(s: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    if !s.contains('%') && !s.contains('+') {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    // A stray `%` that is not an escape: keep it literally.
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// Whether a parameter name is sensitive, given the operator's additions.
///
/// Checked against the raw text **and** its decoded form: either tripping is enough. Encoding is a
/// way to hide a name from a substring match, and in a log the right direction to be wrong in is
/// redacting too much.
fn key_is_sensitive(key: &str, extra: &[String]) -> bool {
    raw_key_is_sensitive(key, extra) || raw_key_is_sensitive(&decode_component(key), extra)
}

fn raw_key_is_sensitive(key: &str, extra: &[String]) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|k| lower.contains(k))
        || extra
            .iter()
            .any(|k| !k.is_empty() && lower.contains(&k.to_ascii_lowercase()))
}

/// Whether a value *looks* like a credential whatever it is called.
///
/// Two shapes, both chosen to be cheap and to have a low false-positive rate on ordinary query
/// values (page numbers, slugs, dates, sort keys):
///   * a JWT — three base64url segments separated by dots, with a plausible header segment;
///   * a long unbroken run of token alphabet — 24+ chars of base64url/hex with no separators. Real
///     query values that long are usually opaque identifiers, and redacting those costs little.
fn value_looks_like_a_credential(value: &str) -> bool {
    raw_value_looks_like_a_credential(value)
        || raw_value_looks_like_a_credential(&decode_component(value))
}

fn raw_value_looks_like_a_credential(value: &str) -> bool {
    if looks_like_jwt(value) {
        return true;
    }
    value.len() >= 24
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        // A long value with no digits is far more likely to be a slug or a sentence than a token.
        && value.bytes().any(|b| b.is_ascii_digit())
}

fn looks_like_jwt(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    // `eyJ` is base64url for `{"`, which every JWT header starts with.
    h.starts_with("eyJ")
        && h.len() >= 8
        && !p.is_empty()
        && !s.is_empty()
        && [h, p, s].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Sanitise a request target (`/path?a=1&b=2`) for the access log.
///
/// Returns the path unchanged when there is no query string, so the common case allocates nothing
/// beyond the borrow it is handed.
pub fn sanitize_target<'a>(
    target: &'a str,
    mode: QueryLogMode,
    extra_keys: &[String],
) -> std::borrow::Cow<'a, str> {
    use std::borrow::Cow;
    if mode == QueryLogMode::Full {
        return Cow::Borrowed(target);
    }
    let Some((path, query)) = target.split_once('?') else {
        return Cow::Borrowed(target);
    };
    if mode == QueryLogMode::Drop {
        return Cow::Owned(format!("{path}?<dropped>"));
    }
    let mut out = String::with_capacity(target.len());
    out.push_str(path);
    out.push('?');
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            // A bare flag (`?debug`) carries no value to leak.
            None => out.push_str(pair),
            Some((k, v)) => {
                out.push_str(k);
                out.push('=');
                if v.is_empty() {
                    continue;
                }
                if key_is_sensitive(k, extra_keys) || value_looks_like_a_credential(v) {
                    out.push_str(REDACTED);
                } else {
                    out.push_str(v);
                }
            }
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_principal_is_recorded_whole_hashed_or_not_at_all() {
        assert_eq!(
            PrincipalLogMode::Full.apply("alice@example.com").as_deref(),
            Some("alice@example.com")
        );
        let hashed = PrincipalLogMode::Hash.apply("alice@example.com").unwrap();
        assert!(hashed.starts_with("sha256:") && hashed.len() == "sha256:".len() + 16);
        assert!(!hashed.contains("alice"));
        // Stable, so one caller's lines still correlate; distinct for distinct callers.
        assert_eq!(
            PrincipalLogMode::Hash.apply("alice@example.com").unwrap(),
            hashed
        );
        assert_ne!(
            PrincipalLogMode::Hash.apply("bob@example.com").unwrap(),
            hashed
        );
        assert_eq!(PrincipalLogMode::Off.apply("alice@example.com"), None);
    }

    #[test]
    fn a_long_user_agent_is_cut_on_a_character_boundary() {
        assert_eq!(user_agent(b"curl/8.5.0"), "curl/8.5.0");
        let long = "é".repeat(200); // 400 bytes, two per character
        let cut = user_agent(long.as_bytes());
        assert!(cut.len() <= USER_AGENT_MAX && cut.len() >= USER_AGENT_MAX - 1);
        assert!(
            cut.chars().all(|c| c == 'é'),
            "no half character at the end"
        );
        // Not UTF-8: kept, with the bad bytes replaced rather than the field dropped.
        assert_eq!(user_agent(b"bot\xff/1"), "bot\u{fffd}/1");
    }

    fn red(target: &str) -> String {
        sanitize_target(target, QueryLogMode::Redact, &[]).into_owned()
    }

    #[test]
    fn a_target_without_a_query_is_untouched_and_unallocated() {
        let out = sanitize_target("/a/b/c", QueryLogMode::Redact, &[]);
        assert_eq!(out, "/a/b/c");
        assert!(matches!(out, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn sensitive_names_are_redacted_and_ordinary_ones_kept() {
        assert_eq!(red("/x?page=2&sort=name"), "/x?page=2&sort=name");
        assert_eq!(red("/x?api_key=abc123"), "/x?api_key=<redacted>");
        assert_eq!(red("/x?token=abc"), "/x?token=<redacted>");
        assert_eq!(red("/x?email=a@b.com"), "/x?email=<redacted>");
        assert_eq!(
            red("/x?code=xyz&state=q"),
            "/x?code=<redacted>&state=<redacted>"
        );
        // Mixed: the useful half of the line survives.
        assert_eq!(
            red("/search?q=rust&session=deadbeef&page=3"),
            "/search?q=rust&session=<redacted>&page=3"
        );
    }

    #[test]
    fn name_matching_is_case_insensitive_and_substring() {
        assert_eq!(red("/x?X-Api-Key=v"), "/x?X-Api-Key=<redacted>");
        assert_eq!(red("/x?refreshToken=v"), "/x?refreshToken=<redacted>");
        assert_eq!(red("/x?ACCESS_TOKEN=v"), "/x?ACCESS_TOKEN=<redacted>");
    }

    #[test]
    fn a_jwt_is_redacted_whatever_the_parameter_is_called() {
        // The case a name list cannot catch, and the reason shape matching exists.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-_123";
        assert_eq!(red(&format!("/x?t={jwt}")), "/x?t=<redacted>");
    }

    #[test]
    fn a_long_opaque_value_is_redacted_but_ordinary_values_are_not() {
        assert_eq!(red("/x?ref=aB3dE5fG7hJ9kL1mN3pQ5rS7"), "/x?ref=<redacted>");
        // Prose, slugs, dates and ids stay readable — the point of not simply dropping everything.
        assert_eq!(
            red("/x?q=how-do-i-configure-the-proxy"),
            "/x?q=how-do-i-configure-the-proxy"
        );
        assert_eq!(
            red("/x?from=2026-01-01&to=2026-02-01"),
            "/x?from=2026-01-01&to=2026-02-01"
        );
        assert_eq!(red("/x?id=12345"), "/x?id=12345");
    }

    #[test]
    fn redaction_reveals_neither_the_value_nor_its_length() {
        let short = red("/x?token=a");
        let long = red(&format!("/x?token={}", "a".repeat(500)));
        assert_eq!(short, long);
    }

    #[test]
    fn empty_values_and_bare_flags_are_preserved() {
        assert_eq!(red("/x?debug"), "/x?debug");
        assert_eq!(red("/x?token="), "/x?token=");
        assert_eq!(red("/x?a=1&debug&b=2"), "/x?a=1&debug&b=2");
    }

    #[test]
    fn operator_supplied_names_are_honoured() {
        let extra = vec!["accountnumber".to_string()];
        assert_eq!(
            sanitize_target("/x?accountNumber=99", QueryLogMode::Redact, &extra),
            "/x?accountNumber=<redacted>"
        );
        // An empty entry must not match everything.
        let empty = vec![String::new()];
        assert_eq!(
            sanitize_target("/x?page=2", QueryLogMode::Redact, &empty),
            "/x?page=2"
        );
    }

    #[test]
    fn drop_keeps_the_path_and_the_fact_that_parameters_existed() {
        assert_eq!(
            sanitize_target("/x?token=a&b=2", QueryLogMode::Drop, &[]),
            "/x?<dropped>"
        );
        assert_eq!(sanitize_target("/x", QueryLogMode::Drop, &[]), "/x");
    }

    #[test]
    fn full_is_verbatim() {
        assert_eq!(
            sanitize_target("/x?token=supersecret", QueryLogMode::Full, &[]),
            "/x?token=supersecret"
        );
    }

    /// The reference config is what an operator copies; a `[log]` section it documents but the
    /// code cannot parse fails at boot, after deploy.
    #[test]
    fn the_shipped_reference_config_parses_the_log_section() {
        let cfg: crate::config::Config = toml::from_str(include_str!("../edgeguard.toml"))
            .expect("edgeguard.toml must deserialize into Config");
        assert_eq!(cfg.log.query, QueryLogMode::Redact);
        assert!(cfg.log.redact_params.is_empty());
    }

    #[test]
    fn the_default_mode_redacts() {
        // A safe default is the whole point: an operator who never reads this config still does not
        // ship credentials to their SIEM.
        assert_eq!(QueryLogMode::default(), QueryLogMode::Redact);
    }
}

#[cfg(test)]
mod squid_tests {
    use super::*;
    use crate::logship::{AccessRecord, EgressRecord};
    use std::time::{Duration, UNIX_EPOCH};

    /// An egress record, as `egress::tunnel::Record` writes it.
    fn record(method: &str, target: &str, status: u16, outcome: &str) -> AccessRecord {
        AccessRecord {
            schema: 2,
            ts: String::new(),
            request_id: "r".into(),
            method: method.into(),
            target: target.into(),
            client_ip: "10.0.0.7".into(),
            status,
            outcome: outcome.into(),
            latency_ms: 3,
            duration_ms: 250,
            edge_id: String::new(),
            route: "egress".into(),
            principal: None,
            user_agent: None,
            upstream: None,
            upstream_ms: None,
            bytes_in: None,
            bytes_out: None,
            tls_version: None,
            tls_group: None,
            client_cert: None,
            egress: Some(EgressRecord {
                destination: None,
                address: None,
                reason: None,
                end: None,
            }),
            proxy: None,
        }
    }

    fn at() -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_millis(1_765_280_000_123)
    }

    #[test]
    fn a_tunnel_is_tcp_tunnel_200_direct_to_the_address_connected_to() {
        let mut r = record("CONNECT", "example.com:443", 200, "ok");
        r.bytes_in = Some(900);
        r.bytes_out = Some(5120);
        r.principal = Some("agent-research".into());
        let e = r.egress.as_mut().unwrap();
        e.destination = Some("example.com:443".into());
        e.address = Some("93.184.215.14:443".into());
        e.end = Some("closed".into());
        assert_eq!(
            squid_line(&r, SquidHop::default(), at()),
            "1765280000.123    250 10.0.0.7 TCP_TUNNEL/200 5120 CONNECT example.com:443 \
             agent-research HIER_DIRECT/93.184.215.14 -"
        );
        // Through a parent: the parent's address, as Squid names its first parent.
        assert!(squid_line(
            &r,
            SquidHop {
                via_parent: true,
                content_type: None
            },
            at()
        )
        .contains(" FIRSTUP_PARENT/93.184.215.14 "));
        // An IPv6 address, without its brackets and port.
        r.egress.as_mut().unwrap().address = Some("[2001:db8::1]:443".into());
        assert!(squid_line(&r, SquidHop::default(), at()).contains(" HIER_DIRECT/2001:db8::1 "));
    }

    #[test]
    fn a_refusal_is_tcp_denied_403_with_no_hierarchy() {
        let mut r = record("CONNECT", "internal.example:443", 403, "egress_denied");
        let e = r.egress.as_mut().unwrap();
        e.destination = Some("internal.example:443".into());
        // A private-address refusal records the address refused; it was never connected to.
        e.address = Some("10.1.2.3:443".into());
        e.reason = Some("private-address".into());
        assert_eq!(
            squid_line(&r, SquidHop::default(), at()),
            "1765280000.123    250 10.0.0.7 TCP_DENIED/403 0 CONNECT internal.example:443 - \
             HIER_NONE/- -"
        );
        let mut r = record("GET", "http://example.com/", 407, "unauthorized");
        r.egress.as_mut().unwrap().reason = Some("auth".into());
        assert!(squid_line(&r, SquidHop::default(), at()).contains(" TCP_DENIED/407 0 GET "));
    }

    #[test]
    fn a_forwarded_request_is_tcp_miss_with_the_origins_status_and_type() {
        let mut r = record("GET", "http://example.com/a%20b", 404, "ok");
        r.bytes_out = Some(42);
        let e = r.egress.as_mut().unwrap();
        e.destination = Some("example.com".into());
        e.address = Some("93.184.215.14:80".into());
        assert_eq!(
            squid_line(
                &r,
                SquidHop {
                    via_parent: false,
                    content_type: Some("text/html; charset=utf-8"),
                },
                at()
            ),
            "1765280000.123    250 10.0.0.7 TCP_MISS/404 42 GET http://example.com/a%20b - \
             HIER_DIRECT/93.184.215.14 text/html;%20charset=utf-8"
        );
        // Not reached (the origin could not be connected to): no hierarchy.
        let mut r = record("GET", "http://example.com/", 502, "upstream_error");
        r.egress.as_mut().unwrap().destination = Some("example.com".into());
        assert!(squid_line(&r, SquidHop::default(), at())
            .contains(" TCP_MISS/502 0 GET http://example.com/ - HIER_NONE/- -"));
    }

    #[test]
    fn a_query_is_cut_as_strip_query_terms_cuts_it() {
        let mut r = record("GET", "http://example.com/a?token=secret&b=1", 200, "ok");
        r.egress.as_mut().unwrap().destination = Some("example.com".into());
        let line = squid_line(&r, SquidHop::default(), at());
        assert!(!line.contains("secret"), "{line}");
        assert!(!line.contains("b=1"), "{line}");
        // Squid keeps the `?` itself.
        assert!(line.contains(" GET http://example.com/a? - "), "{line}");
        // A path the listener answered itself, too.
        let r = record("GET", "/proxy.pac?token=secret", 200, "ok");
        let line = squid_line(&r, SquidHop::default(), at());
        assert!(!line.contains("secret"), "{line}");
    }

    #[test]
    fn both_writes_the_json_line_first() {
        assert_eq!(EgressLogFormat::Json.lines(), [EgressLine::Json]);
        assert_eq!(EgressLogFormat::Squid.lines(), [EgressLine::Squid]);
        assert_eq!(
            EgressLogFormat::Both.lines(),
            [EgressLine::Json, EgressLine::Squid]
        );
    }

    #[test]
    fn what_the_listener_answers_itself_is_none_none() {
        let r = record("GET", "/proxy.pac", 200, "ok");
        assert!(squid_line(&r, SquidHop::default(), at())
            .contains(" NONE_NONE/200 0 GET /proxy.pac - HIER_NONE/- -"));
        let r = record("CONNECT", "example.com:443", 503, "rate_limited");
        assert!(squid_line(&r, SquidHop::default(), at()).contains(" NONE_NONE/503 "));
    }

    #[test]
    fn every_field_is_one_token_and_the_line_is_one_line() {
        let mut r = record("CONNECT", "example.com:443", 200, "ok");
        r.principal = Some("ann marie\n%".into());
        let line = squid_line(&r, SquidHop::default(), at());
        assert!(line.contains(" ann%20marie%0A%25 "), "{line}");
        assert!(!line.contains('\n'));
        assert_eq!(line.split(' ').filter(|f| !f.is_empty()).count(), 10);
        // A long tunnel pushes the elapsed column wider rather than being cut.
        r.duration_ms = 12_345_678;
        assert!(squid_line(&r, SquidHop::default(), at()).starts_with("1765280000.123 12345678 "));
    }
}

#[cfg(test)]
mod encoding_tests {
    use super::*;

    fn red(target: &str) -> String {
        sanitize_target(target, QueryLogMode::Redact, &[]).into_owned()
    }

    #[test]
    fn a_percent_encoded_name_does_not_slip_past_the_name_list() {
        // `%74%6f%6b%65%6e` is `token`. Classifying on the raw text alone would redact the
        // credentials nobody bothered to obfuscate and log the ones they did.
        assert_eq!(
            red("/x?%74%6f%6b%65%6e=secret"),
            "/x?%74%6f%6b%65%6e=<redacted>"
        );
        assert_eq!(red("/x?api%5Fkey=secret"), "/x?api%5Fkey=<redacted>");
        // Mixed case in the escape is still an escape.
        assert_eq!(
            red("/x?%50%61%73%73%77%6F%72%64=hunter2"),
            "/x?%50%61%73%73%77%6F%72%64=<redacted>"
        );
    }

    #[test]
    fn a_percent_encoded_jwt_is_still_caught_by_shape() {
        // `%2E` is `.`, so the three-segment shape only appears after decoding.
        let jwt = "eyJhbGciOiJIUzI1NiJ9%2EeyJzdWIiOiIxIn0%2Eabc-_123";
        assert_eq!(red(&format!("/x?t={jwt}")), "/x?t=<redacted>");
    }

    #[test]
    fn plus_is_treated_as_a_space_when_classifying() {
        // Form encoding: `access+token` is `access token`, which still contains "token".
        assert_eq!(red("/x?access+token=v"), "/x?access+token=<redacted>");
    }

    #[test]
    fn decoding_does_not_make_ordinary_values_look_sensitive() {
        // The redaction must still leave a usable log behind.
        assert_eq!(
            red("/x?q=hello%20world&page=2"),
            "/x?q=hello%20world&page=2"
        );
        assert_eq!(red("/x?name=Jos%C3%A9"), "/x?name=Jos%C3%A9");
    }

    #[test]
    fn a_stray_percent_is_not_an_escape_and_does_not_panic() {
        // Malformed input reaches this from the network; it must degrade, not crash.
        for t in ["/x?q=100%", "/x?q=%zz", "/x?%=1", "/x?q=%2", "/x?%GG%=v"] {
            let _ = red(t);
        }
        assert_eq!(decode_component("100%"), "100%");
        assert_eq!(decode_component("%zz"), "%zz");
    }

    #[test]
    fn the_output_keeps_the_original_encoding() {
        // Only classification decodes. Rewriting the logged text would change what the request
        // actually said, which is the one thing an access log is for.
        assert_eq!(red("/x?q=a%20b"), "/x?q=a%20b");
    }
}
