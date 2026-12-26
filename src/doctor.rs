//! Config linting for `edgeguard doctor`.
//!
//! `Config::load` + `build_runtime` already prove the config *parses* and *compiles* (bad
//! rate/size/regex/auth values fail there). The linter adds the advisory layer on top: the
//! foot-guns a drop-in-front-of-your-app operator actually hits — the shipped placeholder
//! credential still in place, auth turned off on a public port, secrets committed to the file,
//! an over-permissive CORS policy. It is intentionally pure (`&Config` in, findings out) so the
//! CLI can format it and tests can assert on it.

use argon2::PasswordHash;

use crate::config::Config;

/// Severity of a [`Finding`]. `Error` means "this will not work / is unsafe as written" and
/// makes `edgeguard doctor` exit non-zero; `Warn`/`Info` are advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Error,
    Warn,
    Info,
}

impl Level {
    /// A short glyph for the CLI report.
    pub fn glyph(self) -> &'static str {
        match self {
            Level::Error => "✗",
            Level::Warn => "⚠",
            Level::Info => "ℹ",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
        }
    }
}

/// One linter result: a severity and a human-readable message (with remediation where useful).
#[derive(Debug, Clone)]
pub struct Finding {
    pub level: Level,
    pub message: String,
}

impl Finding {
    fn error(msg: impl Into<String>) -> Finding {
        Finding {
            level: Level::Error,
            message: msg.into(),
        }
    }
    fn warn(msg: impl Into<String>) -> Finding {
        Finding {
            level: Level::Warn,
            message: msg.into(),
        }
    }
    fn info(msg: impl Into<String>) -> Finding {
        Finding {
            level: Level::Info,
            message: msg.into(),
        }
    }
}

/// Lint a resolved [`Config`] for common deployment foot-guns. Findings are ordered roughly by
/// the pipeline (listener → auth → rate limit → TLS → CORS → secrets → managed mode).
pub fn lint(cfg: &Config) -> Vec<Finding> {
    let mut f = Vec::new();
    lint_listener(cfg, &mut f);
    lint_upstream_tls(cfg, &mut f);
    lint_pools(cfg, &mut f);
    lint_auth(cfg, &mut f);
    lint_api_key_names(cfg, &mut f);
    lint_ratelimit(cfg, &mut f);
    lint_tls(cfg, &mut f);
    lint_client_auth(cfg, &mut f);
    lint_cert_expiry(cfg, &mut f);
    lint_trusted_header(cfg, &mut f);
    lint_client_cert_expiry(cfg, &mut f);
    lint_cors(cfg, &mut f);
    lint_unknown_keys(cfg, &mut f);
    lint_forwarded(cfg, &mut f);
    lint_allowed_hosts(cfg, &mut f);
    lint_egress(cfg, &mut f);
    lint_proxy_protocol(cfg, &mut f);
    lint_secrets(cfg, &mut f);
    lint_ops_endpoints(cfg, &mut f);
    lint_control_plane(cfg, &mut f);
    lint_outbound(cfg, &mut f);
    f
}

/// `[egress]`: a forward proxy that anyone can reach is an open proxy, the first thing a scanner
/// looks for. Shipped with egress mode itself (`docs/EGRESS-MODE.md` §5), never after it.
fn lint_egress(cfg: &Config, f: &mut Vec<Finding>) {
    let e = &cfg.egress;
    if !e.enabled {
        return;
    }
    // A config that does not build is `build_runtime`'s error, reported as the startup error.
    let Ok(Some(policy)) = crate::egress::Policy::build(cfg) else {
        return;
    };
    let everything = |s: &String| crate::access::Cidr::parse(s).is_ok_and(|c| c.is_everything());
    let auth = policy.auth.is_some();
    let loopback = policy.listen.ip().is_loopback();
    // Who may connect is `sources` alone (empty: loopback only); `auth = "basic"` then asks
    // those it admits who they are, and never widens it. A non-loopback `listen` without
    // `sources` is a proxy no workload elsewhere can use; one with every address in `sources`
    // and no `auth` is an open proxy; with `auth`, the credentials are the only gate.
    if !loopback {
        if e.sources.is_empty() {
            f.push(Finding::error(format!(
                "egress.listen = {:?} is reachable from other hosts, but egress.sources is \
                 empty, so only loopback clients are admitted (reason `source`), with \
                 egress.auth or without. List the workloads' ranges in egress.sources, or \
                 listen on 127.0.0.1.",
                e.listen
            )));
        } else if let Some(all) = e.sources.iter().find(|s| everything(s)) {
            if auth {
                f.push(Finding::warn(format!(
                    "egress.sources lists {all:?}: with egress.listen = {:?}, anyone who can \
                     reach the port may try credentials, which are then the only gate and \
                     cross the network in the clear (the listener is plain HTTP). List the \
                     workloads' ranges instead.",
                    e.listen
                )));
            } else {
                f.push(Finding::error(format!(
                    "egress.sources lists {all:?} and egress.auth = \"none\": with \
                     egress.listen = {:?}, this is an open proxy that anyone who can reach the \
                     port may use to connect out from this network. List the workloads' ranges \
                     instead, and set egress.auth = \"basic\" if every address must be able to \
                     ask.",
                    e.listen
                )));
            }
        }
    } else if let Some(all) = e.sources.iter().find(|s| everything(s)) {
        f.push(Finding::warn(format!(
            "egress.sources lists {all:?}: every client address. Harmless on a loopback listen, \
             an open proxy the day egress.listen changes."
        )));
    }
    if auth {
        let open = e.sources.iter().any(everything);
        lint_egress_auth(cfg, loopback || open, f);
    }
    lint_egress_list("egress.allow", &policy.dest, f);
    for p in &e.principal {
        if let Some(list) = policy.principals.get(&p.name) {
            lint_egress_list(&format!("egress.principal {:?} allow", p.name), list, f);
        }
    }
    if !e.public_only {
        f.push(Finding::warn(
            "egress.public_only = false: a listed name that resolves to a private, loopback or \
             link-local address (169.254.169.254, the cloud metadata service, included) is \
             connected to. Keep it true and list internal ranges as cidr entries.",
        ));
    }
    if let Some(parent) = policy.parent.as_ref().filter(|p| p.credentials_in_clear()) {
        f.push(Finding::warn(format!(
            "egress.parent = {:?} is http:// with credentials on a host that is not loopback: \
             its Proxy-Authorization crosses the network in the clear on every connection, \
             readable by anyone on the path. Use an https:// parent, or a link that is \
             protected (a private network, a VPN).",
            parent.shown()
        )));
    }
}

/// What one destination list opens: every name or address, and addresses that are not public.
/// `what` names the list: `egress.allow`, or a principal's.
fn lint_egress_list(what: &str, list: &crate::egress::DestList, f: &mut Vec<Finding>) {
    let wide = list.everything();
    if !wide.is_empty() {
        f.push(Finding::warn(format!(
            "{what} lists {}: every {}. Egress mode then only keeps workloads off the ports not \
             listed (and, with public_only, off internal addresses); list the destinations they \
             need instead.",
            wide.join(", "),
            if wide.iter().all(|w| w == "*") {
                "host name"
            } else {
                "destination"
            }
        )));
    }
    let private = list.private_ranges();
    if !private.is_empty() {
        let metadata = "169.254.169.254".parse::<std::net::IpAddr>().ok();
        let opens_metadata = private.iter().any(|r| {
            crate::access::Cidr::parse(r)
                .ok()
                .zip(metadata)
                .is_some_and(|(c, ip)| c.contains(ip))
        });
        let msg = format!(
            "{what} lists {}, which {} not public: workloads may connect to those internal \
             addresses, and to any name that resolves into them, even with public_only.{}",
            private.join(", "),
            if private.len() == 1 { "is" } else { "are" },
            if opens_metadata {
                " That includes the cloud metadata address 169.254.169.254, which hands out \
                 the instance's credentials."
            } else {
                ""
            }
        );
        f.push(if opens_metadata {
            Finding::warn(msg)
        } else {
            Finding::info(msg)
        });
    }
}

/// `egress.auth = "basic"`: who can sign in, and what a principal list names. `said_clear`: the
/// network warning was given already (or the listener is on loopback).
fn lint_egress_auth(cfg: &Config, said_clear: bool, f: &mut Vec<Finding>) {
    let users = &cfg.auth.users;
    let keys = &cfg.auth.api_keys;
    let key_user = crate::egress::who::KEY_USER;
    if users.keys().all(|u| u == key_user) && keys.is_empty() {
        f.push(Finding::warn(
            "egress.auth = \"basic\", but [auth] has no users and no api_keys: every egress \
             request is answered 407.",
        ));
    }
    if users.contains_key(key_user) {
        f.push(Finding::warn(format!(
            "auth.users has a user named {key_user:?}: on the egress listener that name takes an \
             API key as its password and is never checked as a user."
        )));
    }
    // The users' values, as `auth.mode = "basic"` has them checked; said once when it does.
    if cfg.auth.mode != "basic" {
        lint_user_values(cfg, "the egress listener's users", f);
    }
    // Each key's principal: `apikey:<name>`, or a bare key's `apikey:<id>`.
    let key_principals: Vec<String> = keys
        .iter()
        .filter(|k| !k.key.trim().is_empty())
        .map(crate::config::ApiKey::principal)
        .collect();
    let principals = &cfg.egress.principal;
    // A user's entry that names no user. An `apikey:<x>` entry that names no key never gets here:
    // loading refuses it (`egress::who::check_key_lists`), and `doctor` reports that as the
    // config's build error.
    for p in principals {
        let name = p.name.as_str();
        if name.starts_with("apikey:")
            || (name != key_user && users.contains_key(name))
            || key_principals.iter().any(|k| k == name)
        {
            continue;
        }
        f.push(Finding::warn(format!(
            "egress.principal {name:?} is neither a user in auth.users nor an API key's principal \
             (apikey:<name>, or a bare key's apikey:<id>): its list applies to no one."
        )));
    }
    if !principals.is_empty() {
        let unlisted: Vec<&str> = key_principals
            .iter()
            .filter(|k| principals.iter().all(|p| &p.name != *k))
            .map(String::as_str)
            .collect();
        if !unlisted.is_empty() {
            f.push(Finding::warn(format!(
                "auth.api_keys has keys with no egress.principal entry ({}): they get \
                 egress.allow, while other callers have lists of their own. A bare key that \
                 replaces a listed one has a new apikey:<id>: name the keys, or add its entry in \
                 the same change that adds the key, before removing the old one.",
                unlisted.join(", ")
            )));
        }
        if cfg.log.principal != crate::accesslog::PrincipalLogMode::Full {
            f.push(Finding::warn(format!(
                "egress.principal names callers by their principal as they sign in (a user's \
                 name, a key's apikey:<name> or a bare key's apikey:<id>), but log.principal = \
                 {:?} records them otherwise: take the names from auth.users and auth.api_keys, \
                 or from a key's principal as log.principal = \"full\" would record it, not from \
                 the access log.",
                format!("{:?}", cfg.log.principal).to_lowercase()
            )));
        }
    }
    if !said_clear {
        f.push(Finding::info(
            "egress.auth = \"basic\": the listener is plain HTTP, so Proxy-Authorization crosses \
             the network between a workload and eggrd in the clear. Keep that network trusted, \
             and egress.sources to the workloads' ranges.",
        ));
    }
}

/// Each `auth.users` value: a hash that does not parse (the shipped placeholder) is an error, a
/// plaintext password a warning. `whose` says whose users they are in the message.
fn lint_user_values(cfg: &Config, whose: &str, f: &mut Vec<Finding>) {
    for (user, value) in &cfg.auth.users {
        if value.starts_with("$argon2") {
            // A real PHC string parses; the shipped placeholder ($argon2id$REPLACE_ME$…)
            // does not, and would reject every login.
            if PasswordHash::new(value).is_err() {
                f.push(Finding::error(format!(
                    "auth.users[\"{user}\"] ({whose}) is not a valid argon2 hash (the shipped \
                     placeholder?): it can never sign in. Run `edgeguard --hash` and paste the \
                     result."
                )));
            }
        } else {
            f.push(Finding::warn(format!(
                "auth.users[\"{user}\"] ({whose}) is a plaintext password (dev convenience). \
                 Replace it with an argon2 hash (`edgeguard --hash`) before exposing anything."
            )));
        }
    }
}

/// Where API keys are used (`auth.mode = "apikey"`, or the egress listener's user `key`): each key
/// with no name. Its `apikey:<id>` comes from the key, so rotating the key changes the consumer
/// id in usage reports and metrics, and the principal an `[[egress.principal]]` list names.
fn lint_api_key_names(cfg: &Config, f: &mut Vec<Finding>) {
    let used = cfg.auth.mode == "apikey" || (cfg.egress.enabled && cfg.egress.auth == "basic");
    if !used {
        return;
    }
    for (i, k) in cfg.auth.api_keys.iter().enumerate() {
        if k.name.is_some() || k.key.trim().is_empty() {
            continue;
        }
        f.push(Finding::warn(format!(
            "auth.api_keys[{i}] has no name, so it is known as apikey:{}, an id derived from the \
             key: when the key is rotated, its consumer id in usage reports and metrics and its \
             egress.principal name change with it. Name it: {{ name = \"...\", key = \"...\" }} \
             in auth.api_keys, or name=key in EDGEGUARD_NAMED_API_KEYS.",
            k.derived_id()
        )));
    }
}

fn lint_auth(cfg: &Config, f: &mut Vec<Finding>) {
    match cfg.auth.mode.as_str() {
        "none" => f.push(Finding::warn(
            "auth.mode = \"none\": every request is forwarded unauthenticated. Set a gate \
             (basic/apikey/jwt) before exposing this.",
        )),
        "basic" => {
            if cfg.auth.users.is_empty() {
                f.push(Finding::error(
                    "auth.mode = \"basic\" but auth.users is empty: no one can authenticate.",
                ));
            }
            lint_user_values(cfg, "auth.mode = \"basic\"", f);
        }
        "apikey" => {
            if cfg.auth.api_keys.is_empty() {
                f.push(Finding::error(
                    "auth.mode = \"apikey\" but no api_keys are set (config, EDGEGUARD_API_KEYS \
                     or EDGEGUARD_NAMED_API_KEYS): no request can authenticate.",
                ));
            }
        }
        "jwt" => {
            let j = &cfg.auth.jwt;
            if j.secret.is_empty() && j.public_key_pem.is_empty() && j.jwks_url.is_empty() {
                f.push(Finding::error(
                    "auth.mode = \"jwt\" but none of auth.jwt.secret / public_key_pem / jwks_url \
                     is set: tokens cannot be verified.",
                ));
            }
        }
        _ => {} // unknown modes are already rejected by build_runtime
    }
    if cfg.auth.mode != "jwt" && !cfg.auth.jwt.require.is_empty() {
        f.push(Finding::warn(format!(
            "auth.jwt.require is set but auth.mode = {:?}: only a verified JWT's claims are \
             checked, so nothing is required. Set auth.mode = \"jwt\", or remove it.",
            cfg.auth.mode
        )));
    }
}

fn lint_ratelimit(cfg: &Config, f: &mut Vec<Finding>) {
    let rl = &cfg.ratelimit;
    if !rl.enabled {
        f.push(Finding::warn(
            "ratelimit.enabled = false: no rate limiting. A public front door usually wants a \
             per-IP cap to blunt abuse/brute-force.",
        ));
        return;
    }
    if rl.store == "redis" && rl.redis_url.trim().is_empty() {
        f.push(Finding::error(
            "ratelimit.store = \"redis\" but redis_url is empty (set it or EDGEGUARD_REDIS_URL).",
        ));
    }
}

/// `[tls.acme]` settings that would fail an order: an ACME client that cannot be built (a CA
/// bundle, certificate or proxy that will not load, a directory that is not https://), an unknown
/// challenge, a wildcard over HTTP-01 (the CA cannot validate it), and a DNS-01 provider that
/// cannot be built — no provider, no zone, or its token's environment variable unset. Checked against this process's
/// environment, so run `doctor` where the proxy runs.
fn lint_acme_challenge(cfg: &Config, f: &mut Vec<Finding>) {
    let acme = &cfg.tls.acme;
    if !acme.enabled {
        return;
    }
    if let Err(e) = crate::acme::http_client(acme) {
        f.push(Finding::error(format!(
            "{e:#}: EdgeGuard will refuse to start"
        )));
    }
    let dns01 = match acme.challenge.as_str() {
        "http-01" | "" => false,
        "dns-01" => true,
        other => {
            f.push(Finding::error(format!(
                "tls.acme.challenge = {other:?} is not supported; use \"http-01\" or \"dns-01\""
            )));
            return;
        }
    };
    for d in acme.domains.iter().filter(|d| d.trim().starts_with("*.")) {
        if !dns01 {
            f.push(Finding::error(format!(
                "{d} is a wildcard; the CA only validates wildcards over DNS. Set \
                 tls.acme.challenge = \"dns-01\" and configure [tls.acme.dns]."
            )));
        }
    }
    if dns01 {
        if let Err(e) = crate::acme_dns::DnsProvider::from_cfg(&acme.dns) {
            f.push(Finding::error(format!("{e:#}")));
        }
        if acme.dns.provider == "challtestsrv" {
            f.push(Finding::warn(
                "tls.acme.dns.provider = \"challtestsrv\" is Pebble's test DNS server; it cannot \
                 publish records a real CA will see.",
            ));
        }
    }
}

fn lint_tls(cfg: &Config, f: &mut Vec<Finding>) {
    lint_acme_challenge(cfg, f);
    if !cfg.tls.enabled {
        f.push(Finding::info(
            "tls.enabled = false: EdgeGuard serves plain HTTP. Fine when your platform terminates \
             TLS in front of it; on a VPS/front-proxy, enable [tls] (or [tls.acme]) so traffic \
             isn't unencrypted. `tls.self_signed = true` gets you an encrypted port immediately \
             without obtaining a certificate first.",
        ));
        // HSTS over plaintext is not merely useless, it is a trap: nothing sets it (browsers
        // ignore the header on an http:// response), so the config reads as protected while
        // every request is still in the clear.
        if cfg.headers.hsts {
            f.push(Finding::warn(
                "headers.hsts = true but tls.enabled = false: browsers ignore \
                 Strict-Transport-Security on a plain-HTTP response, so this setting is doing \
                 nothing. Terminate TLS here, or make sure the proxy in front of you sets HSTS.",
            ));
        }
        return;
    }

    if cfg.tls.post_quantum == "off" {
        f.push(Finding::info(
            "tls.post_quantum = \"off\": the listener accepts classical key exchange only \
             (X25519, P-256, P-384), so a client's traffic recorded today could be decrypted \
             later by a quantum computer. Remove the line (\"prefer\") unless a client fails \
             with it.",
        ));
    }

    if cfg.tls.self_signed {
        f.push(Finding::warn(
            "tls.self_signed = true: the certificate proves no identity, so browsers show an \
             interstitial and strict clients refuse the connection. Correct for localhost, a \
             private network or staging; for a public domain switch to [tls.acme].",
        ));
        if cfg.tls.self_signed_days > 825 {
            f.push(Finding::warn(
                "tls.self_signed_days is over 825: some clients reject certificates with a \
                 lifetime that long outright. Keep it short and re-issue instead.",
            ));
        }
    }

    if !cfg.tls.self_signed
        && !cfg.tls.acme.enabled
        && (cfg.tls.cert_path.is_empty() || cfg.tls.key_path.is_empty())
    {
        f.push(Finding::error(
            "tls.enabled = true but there is no certificate to serve: set cert_path/key_path, \
             or enable tls.acme (public domain) or tls.self_signed (local/internal). EdgeGuard \
             will refuse to start as configured.",
        ));
    }

    if cfg.tls.self_signed && (cfg.tls.cert_path.is_empty() || cfg.tls.key_path.is_empty()) {
        f.push(Finding::error(
            "tls.self_signed = true needs tls.cert_path and tls.key_path — they are where the \
             generated certificate is written, not only where an existing one is read from.",
        ));
    }

    match cfg.tls.redirect_port {
        // The whole point of the redirect listener is to catch the browser's first, bare-hostname
        // request. Silence here is the single most common way TLS is enabled and still bypassed.
        0 => f.push(Finding::info(
            "tls.redirect_port = 0: nothing is listening on plain HTTP, so a visitor who types \
             the bare hostname gets a connection error rather than being sent to HTTPS. Set \
             tls.redirect_port = 80 to upgrade them instead.",
        )),
        p if p == cfg.server.port => f.push(Finding::error(format!(
            "tls.redirect_port = {p} is the same as server.port: the redirect listener and the \
             TLS listener cannot share a port, and EdgeGuard will fail to bind."
        ))),
        p if p == cfg.server.admin_port => f.push(Finding::error(format!(
            "tls.redirect_port = {p} is the same as server.admin_port: the two listeners cannot \
             share a port."
        ))),
        p => {
            if !(300..400).contains(&cfg.tls.redirect_status) {
                f.push(Finding::error(format!(
                    "tls.redirect_status = {} is not a 3xx redirect status.",
                    cfg.tls.redirect_status
                )));
            }
            if cfg.tls.redirect_hosts.is_empty() && cfg.server.allowed_hosts.is_empty() {
                f.push(Finding::info(
                    "tls.redirect_hosts is empty: the redirect listener reflects whatever Host \
                     header it is sent. That is the usual behaviour, but listing the hostnames \
                     you actually serve stops a forged Host from producing a redirect that \
                     appears to come from your domain.",
                ));
            }
            // Behind a Service or balancer, the port the world reaches is usually not ours.
            if cfg.tls.redirect_to_port == 0 && cfg.server.port != 443 {
                f.push(Finding::info(format!(
                    "tls.redirect_port = {p} sends visitors to https://<host>:{port}/. Behind a \
                     Service or load balancer that the world reaches on 443, set \
                     tls.redirect_to_port = 443 so they are sent to https://<host>/ instead.",
                    port = cfg.server.port
                )));
            }
            if p == 80 && cfg.tls.acme.enabled {
                f.push(Finding::info(
                    "tls.redirect_port = 80 with ACME enabled: EdgeGuard orders the certificate \
                     first and starts the redirect listener afterwards, so the two do not \
                     contend for :80. The redirect listener answers 404 (not a redirect) on \
                     /.well-known/acme-challenge/ so a future renewal is not broken by it.",
                ));
            }
        }
    }
}

/// The certificate on disk, judged against when it expires and whether anything here renews it.
///
/// Reads the file, so it is the one lint that is not purely config — but "TLS is configured
/// correctly and the certificate expires on Thursday" is exactly what an operator runs `doctor`
/// to find out. A missing or unreadable file is not reported here: self-signed and ACME create it
/// at startup, and a file-sourced pair that cannot load already fails `edgeguard` on boot.
fn lint_cert_expiry(cfg: &Config, f: &mut Vec<Finding>) {
    if !cfg.tls.enabled || cfg.tls.cert_path.is_empty() {
        return;
    }
    let Ok(certs) = crate::tls::load_certs(&cfg.tls.cert_path) else {
        return;
    };
    let Ok(info) = crate::certstore::CertInfo::from_der(&certs[0]) else {
        return;
    };
    let plan = crate::certstore::RenewPlan::from_cfg(&cfg.tls);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    f.extend(cert_expiry_findings(&cfg.tls.cert_path, &info, plan, now));
    // Extra `[[tls.certs]]` pairs: host patterns that would fail startup, and expiry. Nothing here
    // renews them, so they get the "nothing renews it" thresholds.
    for c in &cfg.tls.certs {
        if c.hosts.is_empty() {
            f.push(Finding::error(format!(
                "[[tls.certs]] {}: `hosts` is empty; list the names this certificate is served for",
                c.cert_path
            )));
        }
        for h in &c.hosts {
            if let Err(e) = crate::certstore::parse_sni_host(h) {
                f.push(Finding::error(format!("{e:#}")));
            }
        }
        let Ok(certs) = crate::tls::load_certs(&c.cert_path) else {
            f.push(Finding::error(format!(
                "[[tls.certs]] {}: the certificate cannot be read; the proxy will not start",
                c.cert_path
            )));
            continue;
        };
        if let Ok(info) = crate::certstore::CertInfo::from_der(&certs[0]) {
            f.extend(cert_expiry_findings(
                &c.cert_path,
                &info,
                crate::certstore::RenewPlan::None,
                now,
            ));
        }
    }
    if cfg.tls.acme.enabled && !cfg.tls.acme.renew {
        f.push(Finding::warn(
            "tls.acme.renew = false: the ACME certificate is issued once and never renewed, so it \
             expires in at most 90 days. Leave renew on unless something else renews it.",
        ));
    }
}

/// Every client certificate the config presents, by where it is configured, for the expiry lint.
/// Only sections that would use theirs: an enabled collector, a JWKS URL (in managed mode, one
/// the policy may push), managed mode, an `https://` egress parent. One taken from `[outbound]`
/// is reported as `outbound`'s.
fn client_cert_paths(cfg: &Config) -> Vec<(&'static str, &str)> {
    let mut out: Vec<(&'static str, &str)> = vec![("upstream_tls", &cfg.upstream_tls.cert_path)];
    out.extend(
        cfg.upstream_tls
            .targets
            .iter()
            .map(|t| ("[[upstream_tls.targets]]", t.cert_path.as_str())),
    );
    let enabled = cfg.outbound_clients().into_iter().filter(|c| c.enabled);
    let clients = enabled.map(|c| (c.section, c.outbound, c.url));
    // In managed mode, the JWKS client a pushed policy can turn on presents this file's.
    let pushed = cfg
        .pushed_jwks_outbound()
        .map(|outbound| ("auth.jwt", outbound, "https://"));
    for (section, outbound, url) in clients.chain(pushed) {
        if let Some((cert, _, origin)) = crate::outbound::Settings::of(outbound, url).identity {
            let what = match origin {
                crate::outbound::Origin::Section => section,
                crate::outbound::Origin::Outbound => "outbound",
            };
            out.push((what, cert));
        }
    }
    // An `https://` egress parent has no keys of its own: it presents `[outbound]`'s.
    if crate::egress::parent::takes_outbound(cfg) {
        out.push(("outbound", cfg.outbound.client_cert_path.as_str()));
    }
    out.retain(|(_, path)| !path.is_empty());
    out
}

/// Client certificates the edge presents, the CAs it checks client certificates against, and the
/// CRLs it checks them with: nothing here renews any of them, so each is linted for running out.
/// A file that will not load is reported by the section that loads it, not here.
fn lint_client_cert_expiry(cfg: &Config, f: &mut Vec<Finding>) {
    let now = crate::certstore::now_unix();
    let mut seen = std::collections::BTreeSet::new();
    for (what, path) in client_cert_paths(cfg) {
        if !seen.insert(path) {
            continue;
        }
        let Some(info) = crate::tls::load_certs(path)
            .ok()
            .and_then(|c| crate::certstore::CertInfo::from_der(&c[0]).ok())
        else {
            continue;
        };
        for mut finding in cert_expiry_findings(path, &info, crate::certstore::RenewPlan::None, now)
        {
            finding.message = format!("{what}: {}", finding.message);
            f.push(finding);
        }
    }

    if let Ok(Some(auth)) = crate::client_auth::ClientAuth::from_cfg(&cfg.tls) {
        trust_findings("tls.client_auth", &auth.trust(), now, f);
    }
    if let Ok(Some(header)) =
        crate::client_cert_header::TrustedHeader::from_cfg(&cfg.trusted_client_cert_header)
    {
        if let Some(verifier) = header.verifier() {
            trust_findings("trusted_client_cert_header", &verifier.trust(), now, f);
        }
    }
}

/// The CAs and CRLs a client-certificate verifier (`what`) was built from, linted for running out.
fn trust_findings(
    what: &str,
    trust: &crate::client_auth::TrustInfo,
    now: i64,
    f: &mut Vec<Finding>,
) {
    for ca in &trust.cas {
        let days = ca.info.days_left(now);
        if ca.info.not_after <= now {
            f.push(Finding::error(format!(
                "{what}.ca_path: the CA {:?} has expired, so every client certificate it issued is \
                 refused. Replace the CA bundle (it is reloaded on change).",
                ca.name
            )));
        } else if days < 21 {
            f.push(Finding::warn(format!(
                "{what}.ca_path: the CA {:?} expires in {days} day(s); after that every client \
                 certificate it issued is refused. Add its successor to the bundle now.",
                ca.name
            )));
        }
    }
    for crl in &trust.crls {
        if crl.info.stale(now) {
            f.push(Finding::warn(format!(
                "{what}.crl_paths {}: past its nextUpdate, so the CA has published a newer one. This \
                 one goes on being used, and revocations since it are not applied. Fetch the current \
                 CRL (the file is reloaded on change).",
                crl.name
            )));
        }
    }
}

/// Expiry findings for one certificate. Split out so the thresholds are testable without files.
pub fn cert_expiry_findings(
    path: &str,
    info: &crate::certstore::CertInfo,
    plan: crate::certstore::RenewPlan,
    now: i64,
) -> Vec<Finding> {
    use crate::certstore::RenewPlan;
    let days = info.days_left(now);
    let renews = plan != RenewPlan::None;
    let mut f = Vec::new();
    if info.not_after <= now {
        f.push(Finding::error(format!(
            "the certificate at {path} has expired; clients will refuse it.{}",
            if renews {
                " Renewal is configured but has not succeeded — check the log for renewal errors."
            } else {
                " Replace it — the running proxy reloads the new files without a restart."
            }
        )));
    } else if days < 7 {
        f.push(Finding::error(format!(
            "the certificate at {path} expires in {days} day(s).{}",
            if renews {
                " Renewal should have happened at two-thirds of its lifetime; check the log and \
                 GET /__edgeguard/tls for the last renewal error."
            } else {
                " Nothing in this process renews it; replace the files before then."
            }
        )));
    } else if days < 21 && !renews {
        f.push(Finding::warn(format!(
            "the certificate at {path} expires in {days} days and nothing in this process renews \
             it; replace the files (they are reloaded automatically) or use [tls.acme]."
        )));
    } else if crate::certstore::renewal_due(info.not_before, info.not_after, now) && renews {
        f.push(Finding::info(format!(
            "the certificate at {path} is past two-thirds of its lifetime ({days} days left); the \
             running proxy renews it on its next check."
        )));
    }
    f
}

fn lint_cors(cfg: &Config, f: &mut Vec<Finding>) {
    let c = &cfg.cors;
    if !c.enabled {
        return;
    }
    let wildcard = c.allow_origins.iter().any(|o| o.trim() == "*");
    if wildcard && c.allow_credentials {
        // Also rejected by build, but report it cleanly here so `doctor` names the exact fix.
        f.push(Finding::error(
            "cors.allow_credentials = true cannot be combined with a \"*\" origin; list explicit \
             origins instead.",
        ));
    } else if wildcard {
        f.push(Finding::warn(
            "cors.allow_origins = [\"*\"]: any website may make cross-origin requests and read \
             responses. Prefer an explicit origin list.",
        ));
    }
}

/// The listener timeouts and the drain. They are read when the listener starts, not by
/// `build_runtime`, so a value that does not parse is reported here as the startup error it is.
fn lint_listener(cfg: &Config, f: &mut Vec<Finding>) {
    let opts = match crate::serve::ServeOpts::from_cfg(&cfg.server) {
        Ok(opts) => opts,
        Err(e) => {
            f.push(Finding::error(format!(
                "{e:#}: EdgeGuard will refuse to start"
            )));
            return;
        }
    };
    if opts.header_read_timeout.is_none() {
        f.push(Finding::warn(
            "server.header_read_timeout = \"0\": a client can hold a connection open indefinitely \
             by sending nothing, or a byte at a time, before auth or rate limiting run. Keep the 30s \
             default unless something in front of EdgeGuard already enforces one.",
        ));
    }
    let drain = opts.drain_delay + opts.drain_timeout;
    if drain >= std::time::Duration::from_secs(30) {
        f.push(Finding::warn(format!(
            "server.drain_delay + server.drain_timeout = {}s, at or over Kubernetes' default 30s \
             terminationGracePeriodSeconds: the process is killed before the drain ends and \
             in-flight requests are cut. Raise terminationGracePeriodSeconds above it, or shorten \
             the drain. Once terminationGracePeriodSeconds is raised (as recommended behind an \
             AWS NLB, with drain_delay 20-30s), this warning is expected and can be ignored.",
            drain.as_secs()
        )));
    }
}

/// `[tls.client_auth]` is loaded when the listener starts, so a CA bundle or CRL that will not load
/// is reported here as the startup error it is. `optional` with nothing reading the certificate is
/// a verifier with no effect: a client without a certificate is let in exactly like one with.
/// `[trusted_client_cert_header]` is built with the pipeline, not the runtime, so settings that
/// refuse startup are reported here. A header that is read but required by nothing gives a client
/// without a certificate the same access, like `tls.client_auth.mode = "optional"`.
fn lint_trusted_header(cfg: &Config, f: &mut Vec<Finding>) {
    match crate::client_cert_header::TrustedHeader::from_cfg(&cfg.trusted_client_cert_header) {
        Err(e) => f.push(Finding::error(format!(
            "{e:#}: EdgeGuard will refuse to start"
        ))),
        Ok(Some(_))
            if cfg.auth.mode != "mtls" && cfg.tls.client_auth.forward_client_cert == "off" =>
        {
            f.push(Finding::warn(
                "[trusted_client_cert_header] is read, but neither auth.mode = \"mtls\" nor \
                 forward_client_cert = \"xfcc\" uses it: a request without a certificate gets the \
                 same access. Require it with auth, or pass it to the app.",
            ));
        }
        // The balancer is trusted by its TLS client certificate, which `[tls.client_auth]`
        // verifies against its CA. Any other certificate from that CA, presented by a client that
        // connects directly, passes the handshake too, and with `allowed` empty `mtls` takes it as
        // the principal: it authenticates as itself without the balancer. `allowed` narrows who
        // may, but not the path: a holder of an allowed certificate from that CA can still skip
        // the balancer. Only a CA that issues nothing but the balancer's certificate, or a network
        // that lets only the balancer reach the listener, closes it. Neither is visible here, so:
        // a warning while any certificate passes, a note once `allowed` narrows it.
        Ok(Some(_))
            if !cfg
                .trusted_client_cert_header
                .trusted_proxy_names
                .is_empty()
                && cfg.auth.mode == "mtls" =>
        {
            let path = "Allowed names do not make requests go through the balancer: to require \
                        it, issue the balancer's certificate from a CA of its own that issues \
                        nothing else (then this does not apply), or let only the balancer reach \
                        the listener.";
            if cfg.auth.mtls.allowed.is_empty() {
                f.push(Finding::warn(format!(
                    "[trusted_client_cert_header] trusted_proxy_names with auth.mode = \"mtls\" \
                     and an empty [auth.mtls] allowed: any other certificate the CA in \
                     tls.client_auth.ca_path issues authenticates as itself when its holder \
                     connects directly, not through the balancer. List the client names that may \
                     call in [auth.mtls] allowed to narrow it. {path}"
                )));
            } else {
                f.push(Finding::info(format!(
                    "[trusted_client_cert_header] trusted_proxy_names with auth.mode = \"mtls\": \
                     a certificate from the CA in tls.client_auth.ca_path with a name [auth.mtls] \
                     allowed lists still authenticates when its holder connects directly, not \
                     through the balancer. {path}"
                )));
            }
        }
        Ok(_) => {}
    }
}

fn lint_client_auth(cfg: &Config, f: &mut Vec<Finding>) {
    match crate::client_auth::ClientAuth::from_cfg(&cfg.tls) {
        Err(e) => f.push(Finding::error(format!(
            "{e:#}: EdgeGuard will refuse to start"
        ))),
        // The proxies' names are read from the certificates too: then a client without one is
        // still told apart from the balancer.
        Ok(Some(auth))
            if auth.mode() == crate::client_auth::Mode::Optional
                && cfg.auth.mode != "mtls"
                && cfg.tls.client_auth.forward_client_cert == "off"
                && cfg.server.trusted_forwarder_names.is_empty()
                && (cfg.trusted_client_cert_header.name.trim().is_empty()
                    || cfg
                        .trusted_client_cert_header
                        .trusted_proxy_names
                        .is_empty()) =>
        {
            f.push(Finding::warn(
                "tls.client_auth.mode = \"optional\" with neither auth.mode = \"mtls\" nor \
                 forward_client_cert = \"xfcc\": certificates are checked when presented, but \
                 nothing uses them, so a client without one gets the same access. Use \
                 \"required\", or let auth or the app read the certificate.",
            ));
        }
        Ok(_) => {}
    }
}

/// `[upstream_tls]` is loaded when the proxy starts, not by `build_runtime`, so a CA bundle or
/// client certificate that will not load is reported here as the startup error it is. A
/// `[[upstream_tls.targets]]` entry that names no configured upstream is almost always a typo, and
/// it fails quietly: that upstream gets the default settings.
fn lint_upstream_tls(cfg: &Config, f: &mut Vec<Finding>) {
    if cfg.upstream_tls.post_quantum == "off" {
        f.push(Finding::info(
            "upstream_tls.post_quantum = \"off\": connections to upstreams and every other \
             server this edge calls offer classical key exchange only (X25519, P-256, P-384). \
             Remove the line (\"prefer\") unless a server or middlebox fails on the larger \
             ClientHello.",
        ));
    }
    for t in cfg
        .upstream_tls
        .targets
        .iter()
        .filter(|t| t.post_quantum == "off")
    {
        f.push(Finding::info(format!(
            "[[upstream_tls.targets]] target = {:?} sets post_quantum = \"off\": that upstream \
             is offered classical key exchange only.",
            t.target
        )));
    }
    if let Err(e) = crate::upstream::UpstreamTls::from_cfg(&cfg.upstream_tls) {
        f.push(Finding::error(format!(
            "{e:#}: EdgeGuard will refuse to start"
        )));
        return;
    }
    let upstreams: Vec<(String, u16)> = std::iter::once(cfg.upstream_base())
        .chain(cfg.upstreams.iter().map(|u| u.target.clone()))
        .chain(
            cfg.upstreams
                .iter()
                .flat_map(|u| u.targets.iter().chain(&u.backup).map(|t| t.url.clone())),
        )
        // And where an HTTP check of a target that is not `https://` goes over TLS (`scheme`):
        // it has no settings of its own, so an entry for where the check goes is used. An
        // `https://` target's check uses the target's settings whatever port it dials.
        .chain(cfg.upstreams.iter().flat_map(|u| {
            crate::pool::Pool::from_route(u, "")
                .ok()
                .and_then(|p| {
                    let hc = p.health_check.as_ref()?;
                    (hc.kind == crate::pool::CheckKind::Http).then(|| {
                        p.targets
                            .iter()
                            .filter(|t| !crate::outbound::is_https(&t.base))
                            .map(|t| hc.base_for(t))
                            .collect::<Vec<_>>()
                    })
                })
                .unwrap_or_default()
        }))
        .filter_map(|url| crate::upstream::target_key(&url).ok())
        .collect();
    for t in &cfg.upstream_tls.targets {
        if let Ok(key) = crate::upstream::target_key(&t.target) {
            if !upstreams.contains(&key) {
                f.push(Finding::warn(format!(
                    "[[upstream_tls.targets]] target = {:?} matches no https:// upstream \
                     (server.upstream, or a [[upstreams]] target or targets entry, by host and \
                     port), so its settings are never used.",
                    t.target
                )));
            }
        }
    }
}

/// A pool fails over only as fast as it can tell a target is gone. Without a connect timeout, a
/// target whose packets are dropped holds each request for all of `upstream_timeout` before the
/// next one is tried; with neither a health check nor ejection, a dead target is tried, and fails,
/// on every request that comes to it.
fn lint_pools(cfg: &Config, f: &mut Vec<Finding>) {
    let pools: Vec<_> = cfg
        .upstreams
        .iter()
        .filter(|u| !u.targets.is_empty())
        .collect();
    if pools.is_empty() {
        return;
    }
    if crate::config::parse_duration(&cfg.validation.upstream_connect_timeout)
        .is_ok_and(|d| d.is_zero())
    {
        f.push(Finding::warn(
            "validation.upstream_connect_timeout = \"0\" with [[upstreams]] targets: a target that \
             drops packets (a partitioned network, a firewall) holds each request for the whole \
             upstream_timeout before the next target is tried. Keep a few seconds.",
        ));
    }
    for u in pools {
        // Two entries that differ only in URL credentials: the edge sends neither's userinfo, so
        // they are one backend listed twice (it takes twice the share, and the status page shows
        // two identical rows). Kept as two targets so hash and sticky routing do not move.
        // Compared exactly as the pool loads them (`pool::target_urls`), one warning per backend.
        // Byte-identical entries are another case: the pool refuses those at load ("twice").
        let mut backends: Vec<(String, Vec<&str>)> = Vec::new();
        for t in u.targets.iter().chain(&u.backup) {
            let (configured, bare) = crate::pool::target_urls(&t.url);
            match backends.iter_mut().find(|(b, _)| *b == bare) {
                Some((_, seen)) if !seen.contains(&configured) => seen.push(configured),
                Some(_) => {}
                None => backends.push((bare, vec![configured])),
            }
        }
        for (bare, variants) in backends.iter().filter(|(_, v)| v.len() > 1) {
            f.push(Finding::warn(format!(
                "[[upstreams]] path = {:?} lists {bare:?} {} times with different URL \
                 credentials: the edge does not send URL credentials, so these are one backend \
                 taking a {}-fold share. Remove the duplicates.",
                u.path,
                variants.len(),
                variants.len()
            )));
        }
        let checked = !u.health_check.path.is_empty() || u.health_check.kind == "tcp";
        if !checked && u.eject_after == 0 {
            f.push(Finding::warn(format!(
                "[[upstreams]] path = {:?} has neither a health check nor eject_after: nothing \
                 takes a target out of rotation, so while one is down every request that comes to it \
                 tries it and fails over. Set eject_after (default 1), or a health check.",
                u.path
            )));
        }
    }
}

/// The collectors' clients are built once at startup, outside the runtime `doctor` builds, so
/// their TLS and proxy settings are checked here. The control plane, the JWKS fetch, the alert
/// webhook and LLM telemetry are checked by building the client and the runtime.
fn lint_outbound(cfg: &Config, f: &mut Vec<Finding>) {
    let clients = [
        (
            cfg.log.ship.enabled,
            &cfg.log.ship.outbound,
            "log.ship",
            &cfg.log.ship.url,
        ),
        (
            cfg.tracing.enabled,
            &cfg.tracing.outbound,
            "tracing",
            &cfg.tracing.endpoint,
        ),
        (
            cfg.metrics.otlp.enabled,
            &cfg.metrics.otlp.outbound,
            "metrics.otlp",
            &cfg.metrics.otlp.endpoint,
        ),
    ];
    for (enabled, outbound, what, url) in clients {
        if !enabled || url.trim().is_empty() {
            continue;
        }
        if let Err(e) = crate::outbound::builder(outbound, what, url.trim()) {
            f.push(Finding::error(format!(
                "{e:#}: EdgeGuard will refuse to start"
            )));
        }
    }

    // `[outbound]`'s CA and certificate reach `https://` URLs only. A section on plain http:// is
    // not an error — it may be a collector on this machine — but to another machine it sends in
    // clear text what the operator set `[outbound]` up to protect. `control_plane` has its own.
    for client in cfg.outbound_clients() {
        if client.enabled
            && client.section != "control_plane"
            && is_remote_http(client.url)
            && crate::outbound::Settings::would_inherit_tls(client.outbound)
        {
            f.push(Finding::warn(format!(
                "{}: {:?} is plain http:// to another machine, and [outbound]'s extra_ca_path and \
                 client certificate apply to https:// URLs only, so this client uses neither and \
                 what it sends crosses the network in clear text. Use https://.",
                client.section, client.url
            )));
        }
    }
    if !cfg.outbound.is_empty() {
        let users = crate::outbound::inheritors(cfg);
        f.push(Finding::info(if users.is_empty() {
            "[outbound] is set, but no client this config turns on takes anything from it: each \
             is off, sets its own keys or takes none of those set (the CA and the certificate \
             reach https:// only, and an egress parent never takes the proxy)."
                .to_string()
        } else {
            let users: Vec<String> = users
                .into_iter()
                .map(|(section, keys)| format!("{section} ({})", keys.join(", ")))
                .collect();
            format!("[outbound] is used by {}.", users.join(", "))
        }));
    }
}

/// Whether `url` is plain `http://` to a host other than this one.
fn is_remote_http(url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url) else {
        return false;
    };
    let host = url.host_str().unwrap_or("");
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    url.scheme() == "http" && !local
}

/// A key the parser ignores is a setting that silently keeps its default: an error, so `doctor`
/// fails a deploy over a typo.
fn lint_unknown_keys(cfg: &Config, f: &mut Vec<Finding>) {
    for key in &cfg.unknown_keys {
        f.push(Finding::error(format!(
            "{key}: it is ignored, so its setting keeps the default"
        )));
    }
}

/// `server.allowed_hosts`. Entries that are not hosts fail the build, which `doctor` reports; this
/// checks what the list leaves out.
fn lint_allowed_hosts(cfg: &Config, f: &mut Vec<Finding>) {
    let Ok(hosts) = crate::hosts::AllowedHosts::parse(&cfg.server.allowed_hosts) else {
        return;
    };
    if hosts.is_empty() {
        if cfg.tls.enabled {
            f.push(Finding::info(
                "server.allowed_hosts is empty: a request for any name is served, a scanner that \
                 addresses this edge by its IP included, and the app receives whatever Host the \
                 client chose. List the names this edge serves (the certificate's, at least), and \
                 anything else is answered 421.",
            ));
        }
    } else {
        let names = cfg
            .tls
            .acme
            .domains
            .iter()
            .filter(|_| cfg.tls.enabled && cfg.tls.acme.enabled)
            .map(|d| ("tls.acme.domains", d))
            .chain(
                cfg.tls
                    .redirect_hosts
                    .iter()
                    .map(|d| ("tls.redirect_hosts", d)),
            );
        for (key, name) in names {
            if !hosts.covers(name) {
                f.push(Finding::warn(format!(
                    "{key} has {name:?}, which server.allowed_hosts does not cover: requests for \
                     it are answered 421. Add it to allowed_hosts, or drop it from {key}."
                )));
            }
        }
    }
    // The interim spelling of this setting, from before it existed.
    for rule in &cfg.waf.rules {
        if rule.target == "headers" && rule.pattern.to_ascii_lowercase().contains("^host:") {
            f.push(Finding::info(format!(
                "waf.rules {:?} matches the Host line: server.allowed_hosts does that without a \
                 regex, answers 421 before the WAF, and also checks HTTP/2's :authority. Replace \
                 the rule with allowed_hosts = [<your names>].",
                rule.id
            )));
        }
    }
}

/// `server.trust_forwarded_for`, `forwarded_hops`, `trusted_forwarders` and
/// `trusted_forwarder_names`: a reminder that the header is believed and which entry is the client,
/// the peers it is believed from, and a hop count that has no effect.
fn lint_forwarded(cfg: &Config, f: &mut Vec<Finding>) {
    use crate::config::ForwardedHops;
    let s = &cfg.server;
    let listed = !s.trusted_forwarders.is_empty() || !s.trusted_forwarder_names.is_empty();
    if s.trust_forwarded_for && !listed {
        f.push(Finding::warn(
            "server.trust_forwarded_for = true without server.trusted_forwarders or \
             server.trusted_forwarder_names: X-Forwarded-For is believed on every connection, so \
             anything that reaches this port directly (another pod, a host in the network) \
             writes its own and chooses the client address rate limits, [access] and the log \
             use. List the proxies, e.g. trusted_forwarders = [\"10.0.0.0/20\"] for a load \
             balancer's subnets, or trusted_forwarder_names for the name in the certificate it \
             presents. From 0.9 this combination fails startup.",
        ));
        let header = &cfg.trusted_client_cert_header;
        if !header.name.is_empty()
            && !(header.trusted_proxies.is_empty() && header.trusted_proxy_names.is_empty())
        {
            f.push(Finding::warn(
                "[trusted_client_cert_header] is believed only from the balancer \
                 (trusted_proxies, trusted_proxy_names), X-Forwarded-For from anyone. Set \
                 server.trusted_forwarders or trusted_forwarder_names, usually to the same \
                 ranges or names.",
            ));
        }
    }
    let ForwardedHops::Count(hops) = s.forwarded_hops else {
        if s.trust_forwarded_for {
            f.push(Finding::info(
                "server.trust_forwarded_for = true with server.forwarded_hops = \"auto\": the \
                 client is the rightmost X-Forwarded-For entry that is not in \
                 server.trusted_forwarders; entries further left are what the client sent, and are \
                 ignored. List every proxy whose entries should be walked past, the outer ones of \
                 a chain (CloudFront's ranges in front of an ALB) included.",
            ));
        }
        return;
    };
    if s.trust_forwarded_for {
        let direct = if listed {
            ""
        } else {
            " Only correct when nothing but those proxies can reach EdgeGuard: a client that \
             connects directly writes the whole header (set trusted_forwarders)."
        };
        let chain = if hops > 1 {
            " With a chain, every proxy but the outermost must accept traffic only from the one in \
             front of it (an ALB behind CloudFront: CloudFront's origin-facing prefix list in its \
             security group, and a secret origin header): a client that reaches an inner proxy \
             directly writes the entries the outer one should have."
        } else {
            ""
        };
        f.push(Finding::info(format!(
            "server.trust_forwarded_for = true with server.forwarded_hops = {hops}: the client is \
             the X-Forwarded-For entry {hops} from the right; entries further left are what the \
             client sent, and are ignored. Set forwarded_hops to the number of entries the proxies \
             in front of EdgeGuard append (1 for an ALB in its default append mode or \
             Cloudflare; 2 for a GCP external Application Load Balancer, which appends two, or \
             CloudFront in front of an ALB): too few takes a proxy's address for every client's, \
             too many lets a client choose its address.{direct}{chain}"
        )));
    } else if hops > 1 {
        f.push(Finding::warn(format!(
            "server.forwarded_hops = {hops} without server.trust_forwarded_for: X-Forwarded-For \
             is not read, so it has no effect. Turn trust_forwarded_for on behind the proxies, or \
             remove forwarded_hops."
        )));
    }
}

/// `server.proxy_protocol` names the client from the balancer's header; two settings can undo
/// that. Behind an L4 balancer, `X-Forwarded-For` is whatever the client wrote, so trusting it
/// lets the client choose its address after all. And `[trusted_client_cert_header]` is trusted by
/// the TCP peer: from an L4 balancer, a certificate header is the client's own. (An L7 balancer
/// that also sends PROXY headers, like HAProxy in HTTP mode, writes both itself.)
fn lint_proxy_protocol(cfg: &Config, f: &mut Vec<Finding>) {
    let s = &cfg.server;
    if !s.proxy_protocol {
        if !s.proxy_protocol_trusted.is_empty() {
            f.push(Finding::info(
                "server.proxy_protocol_trusted is set but server.proxy_protocol is off: no PROXY \
                 header is read, and every client behind an L4 balancer has its address.",
            ));
        }
        return;
    }
    if s.trust_forwarded_for {
        f.push(Finding::warn(
            "server.trust_forwarded_for with server.proxy_protocol: an L4 balancer passes the \
             client's own X-Forwarded-For through, and it wins over the PROXY header, so a client \
             chooses its address after all. Turn trust_forwarded_for off unless the balancer is L7 \
             and overwrites the header.",
        ));
    }
    let cidrs = |list: &[String]| -> Vec<crate::access::Cidr> {
        list.iter()
            .filter_map(|t| crate::access::Cidr::parse(t).ok())
            .collect()
    };
    // A PROXY balancer listed as a forwarder: behind an L4 balancer, X-Forwarded-For is the
    // client's own, believed as the balancer's, and the client chooses its address.
    if s.trust_forwarded_for {
        let balancers = cidrs(&s.proxy_protocol_trusted);
        let shared: Vec<&String> = s
            .trusted_forwarders
            .iter()
            .filter(|t| {
                crate::access::Cidr::parse(t)
                    .is_ok_and(|c| balancers.iter().any(|b| b.overlaps(&c)))
            })
            .collect();
        if !shared.is_empty() {
            f.push(Finding::error(format!(
                "server.trusted_forwarders {shared:?} overlaps server.proxy_protocol_trusted: \
                 X-Forwarded-For is believed from the PROXY balancer. Behind an L4 balancer (an \
                 NLB, a TCP proxy) that header is the client's own, so any client chooses its \
                 address. With PROXY protocol the client is already named by the PROXY header: \
                 remove the balancer from trusted_forwarders."
            )));
        }
    }
    let header = &cfg.trusted_client_cert_header;
    if !header.name.is_empty() {
        let balancers = cidrs(&s.proxy_protocol_trusted);
        let shared: Vec<&String> = header
            .trusted_proxies
            .iter()
            .filter(|t| {
                crate::access::Cidr::parse(t)
                    .is_ok_and(|c| balancers.iter().any(|b| b.overlaps(&c)))
            })
            .collect();
        if !shared.is_empty() {
            f.push(Finding::warn(format!(
                "trusted_client_cert_header.trusted_proxies {shared:?} overlaps \
                 server.proxy_protocol_trusted: the certificate header is trusted from the PROXY \
                 balancer. If it passes TCP through (an NLB, a TCP proxy), the header is the \
                 client's own and any client can claim any certificate. Only an L7 balancer that \
                 terminates TLS and writes the header belongs in both."
            )));
        }
    }
}

fn lint_secrets(cfg: &Config, f: &mut Vec<Finding>) {
    // A secret field is populated by `Config::load` either from the file or from the environment
    // (the env/`*_FILE` override wins). We only want to nudge when it came from the *file* — so
    // check whether the env (or `*_FILE`) source is set; if it is, the value is env-backed and the
    // recommended path is already in use. Without this, a correct deployment using the env vars
    // gets wrongly scolded for "committing" a secret.
    if !cfg.auth.jwt.secret.is_empty() && !env_sourced("EDGEGUARD_JWT_SECRET") {
        f.push(Finding::info(
            "auth.jwt.secret is set in the config file; prefer the EDGEGUARD_JWT_SECRET env var (or \
             EDGEGUARD_JWT_SECRET_FILE) so the secret isn't committed.",
        ));
    }
    if !cfg.auth.api_keys.is_empty()
        && !env_sourced("EDGEGUARD_API_KEYS")
        && !env_sourced("EDGEGUARD_NAMED_API_KEYS")
    {
        f.push(Finding::info(
            "auth.api_keys are listed in the config file; prefer the EDGEGUARD_NAMED_API_KEYS \
             (name=key) or EDGEGUARD_API_KEYS env var (or its _FILE form).",
        ));
    }
    if !cfg.control_plane.edge_token.is_empty() && !env_sourced("EDGEGUARD_CP_EDGE_TOKEN") {
        f.push(Finding::info(
            "control_plane.edge_token is set in the config file; prefer EDGEGUARD_CP_EDGE_TOKEN (or \
             EDGEGUARD_CP_EDGE_TOKEN_FILE).",
        ));
    }
    if !cfg.server.ops_token.is_empty() && !env_sourced("EDGEGUARD_OPS_TOKEN") {
        f.push(Finding::info(
            "server.ops_token is set in the config file; prefer EDGEGUARD_OPS_TOKEN (or \
             EDGEGUARD_OPS_TOKEN_FILE).",
        ));
    }
}

/// The ops data endpoints answer anyone: they are on the public port (no `server.admin_port`)
/// and no `server.ops_token` guards them, on an edge that authenticates its callers, so
/// `/__edgeguard/metrics` names them. The finding's text, which the edge also logs at startup;
/// `None` when they are not open.
pub fn open_ops_endpoints(cfg: &Config) -> Option<String> {
    (ops_endpoints_unguarded(cfg) && cfg.auth.mode != "none").then(|| {
        "/__edgeguard/metrics, /tls and /upstreams answer anyone who reaches the public port: \
             the metrics name the consumers this edge authenticates, and /tls and /upstreams \
             describe what is behind it. Set server.admin_port to serve them on a private \
             listener, or server.ops_token (EDGEGUARD_OPS_TOKEN) to require a bearer token."
            .to_string()
    })
}

/// The ops data endpoints are on the public port (no `server.admin_port`) and no
/// `server.ops_token` guards them: whoever reaches the port reads them.
fn ops_endpoints_unguarded(cfg: &Config) -> bool {
    cfg.server.admin_port == 0 && cfg.server.ops_token.trim().is_empty()
}

/// Who can read the ops data endpoints, and how strong the token is that closes them.
fn lint_ops_endpoints(cfg: &Config, f: &mut Vec<Finding>) {
    if let Some(open) = open_ops_endpoints(cfg) {
        f.push(Finding::warn(open));
    }
    // The egress listener's per-destination series name where the workloads go.
    if ops_endpoints_unguarded(cfg) && cfg.egress.enabled && cfg.metrics.consumer_series_max > 0 {
        f.push(Finding::warn(
            "/__edgeguard/metrics answers anyone who reaches the public port, and with [egress] \
             on its edgeguard_egress_destination_* series name the destinations the workloads \
             reach (host:port). Set server.admin_port to serve it on a private listener, \
             server.ops_token (EDGEGUARD_OPS_TOKEN) to require a bearer token, or \
             metrics.consumer_series_max = 0 to turn the per-destination series off.",
        ));
    }
    let token = cfg.server.ops_token.trim();
    if !token.is_empty() && token.chars().count() < 16 {
        f.push(Finding::warn(
            "server.ops_token is shorter than 16 characters: on a public port it can be guessed. \
             Use a random one (e.g. `openssl rand -hex 24`).",
        ));
    }
}

/// Whether a secret env var (or its `*_FILE` companion) is set non-empty — i.e. `Config::load`
/// would have sourced the value from the environment rather than the config file.
fn env_sourced(name: &str) -> bool {
    let nonempty = |k: String| std::env::var(k).is_ok_and(|v| !v.is_empty());
    nonempty(name.to_string()) || nonempty(format!("{name}_FILE"))
}

fn lint_control_plane(cfg: &Config, f: &mut Vec<Finding>) {
    if cfg.control_plane.enforce_quota && !cfg.control_plane.enabled {
        f.push(Finding::error(
            "control_plane.enforce_quota = true requires control_plane.enabled = true (with \
             url/tenant_id/edge_token); otherwise the quota gate can never be evaluated.",
        ));
    }
    let cp = &cfg.control_plane;
    if !matches!(cp.boot_without_policy.as_str(), "local" | "refuse") {
        f.push(Finding::error(format!(
            "control_plane.boot_without_policy = {:?}: expected \"local\" or \"refuse\"; \
             EdgeGuard will refuse to start.",
            cp.boot_without_policy
        )));
    }
    if !cp.enabled {
        return;
    }
    if is_remote_http(&cp.url) {
        f.push(Finding::warn(format!(
            "control_plane.url {:?} is plain http:// to another machine: the edge token, the \
             pushed policy (and any keys in it) and usage reports cross the network in clear \
             text. Use https:// — with control_plane.ca_path for a control plane behind a \
             private CA.",
            cp.url
        )));
    }
    if cp.cache_path.is_empty() {
        f.push(Finding::warn(
            "control_plane.cache_path is empty: the control-plane policy is kept in memory only, \
             so a restart while the control plane is unreachable starts on this config file alone \
             — typically looser than the pushed policy — and loses the usage it has not reported. \
             Set cache_path to keep the last policy, and unsent usage beside it, on disk (written \
             0600; the policy holds its secrets).",
        ));
    } else {
        let dir = std::path::Path::new(&cp.cache_path)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        if !dir.is_dir() {
            f.push(Finding::warn(format!(
                "control_plane.cache_path {:?}: directory {} does not exist, so neither the policy \
                 nor unsent usage can be kept, and a restart would start without them.",
                cp.cache_path,
                dir.display()
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ForwardedHops;
    use std::collections::BTreeMap;

    fn has_error(f: &[Finding]) -> bool {
        f.iter().any(|x| x.level == Level::Error)
    }

    #[test]
    fn post_quantum_off_is_noted_and_prefer_says_nothing() {
        let pq = |f: &[Finding]| -> Vec<String> {
            f.iter()
                .filter(|x| x.message.contains("post_quantum"))
                .map(|x| {
                    assert_eq!(x.level, Level::Info, "{x:?}");
                    x.message.clone()
                })
                .collect()
        };
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.self_signed = true;
        assert!(
            pq(&lint(&cfg)).is_empty(),
            "prefer is the default: nothing to say"
        );

        cfg.tls.post_quantum = "off".into();
        cfg.upstream_tls.post_quantum = "off".into();
        cfg.upstream_tls.targets = vec![crate::config::UpstreamTlsTarget {
            target: "https://legacy.internal".into(),
            post_quantum: "off".into(),
            ..Default::default()
        }];
        let notes = pq(&lint(&cfg));
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("upstream_tls.post_quantum = \"off\"")),
            "{notes:?}"
        );
        assert!(
            notes.iter().any(|n| n.contains("legacy.internal")),
            "{notes:?}"
        );
        assert!(notes
            .iter()
            .any(|n| n.starts_with("tls.post_quantum = \"off\"")));
    }

    #[test]
    fn default_config_has_no_errors() {
        // The shipped default (auth = none) warns but doesn't error.
        let f = lint(&Config::default());
        assert!(!has_error(&f), "{f:?}");
        assert!(f.iter().any(|x| x.message.contains("auth.mode = \"none\"")));
    }

    #[test]
    fn managed_mode_without_a_policy_cache_warns_and_a_bad_boot_mode_errors() {
        let mut cfg = Config::default();
        cfg.control_plane.enabled = true;
        let f = lint(&cfg);
        assert!(
            f.iter()
                .any(|x| x.level == Level::Warn && x.message.contains("cache_path is empty")),
            "{f:?}"
        );
        cfg.control_plane.cache_path = "/no/such/dir/policy.json".into();
        cfg.control_plane.boot_without_policy = "wait".into();
        let f = lint(&cfg);
        assert!(
            f.iter()
                .any(|x| x.level == Level::Warn && x.message.contains("does not exist")),
            "{f:?}"
        );
        assert!(
            f.iter()
                .any(|x| x.level == Level::Error && x.message.contains("boot_without_policy")),
            "{f:?}"
        );
        // Unmanaged, the cache settings mean nothing and say nothing.
        cfg.control_plane.enabled = false;
        cfg.control_plane.boot_without_policy = "local".into();
        assert!(!lint(&cfg).iter().any(|x| x.message.contains("cache_path")));
    }

    #[test]
    fn a_plain_http_control_plane_on_another_machine_warns() {
        let warned = |url: &str| {
            let mut cfg = Config::default();
            cfg.control_plane.enabled = true;
            cfg.control_plane.url = url.into();
            lint(&cfg)
                .iter()
                .any(|x| x.level == Level::Warn && x.message.contains("plain http://"))
        };
        assert!(warned("http://cp.internal:8080"));
        assert!(warned("http://10.0.0.5"));
        assert!(!warned("https://cp.internal"));
        assert!(!warned("http://localhost:8080"), "a sidecar control plane");
        assert!(!warned("http://127.0.0.1:8080"));
        assert!(!warned("http://[::1]:8080"));
    }

    #[test]
    fn pools_that_cannot_tell_a_target_is_gone_are_flagged() {
        let mut cfg = Config::default();
        let warned = |cfg: &Config, needle: &str| {
            lint(cfg)
                .iter()
                .any(|f| f.level == Level::Warn && f.message.contains(needle))
        };
        cfg.validation.upstream_connect_timeout = "0".into();
        assert!(
            !warned(&cfg, "upstream_connect_timeout"),
            "no pool, no finding"
        );
        cfg.upstreams = vec![crate::config::UpstreamRoute {
            path: "/".into(),
            targets: vec!["http://a:1".into(), "http://b:1".into()],
            ..Default::default()
        }];
        assert!(warned(&cfg, "upstream_connect_timeout"));
        assert!(!warned(&cfg, "nothing takes a target out"));
        cfg.upstreams[0].eject_after = 0;
        assert!(warned(&cfg, "nothing takes a target out"));
        cfg.upstreams[0].health_check.kind = "tcp".into();
        assert!(!warned(&cfg, "nothing takes a target out"), "a TCP check");
        cfg.upstreams[0].health_check.kind = "http".into();
        cfg.upstreams[0].health_check.path = "/healthz".into();
        assert!(!warned(&cfg, "nothing takes a target out"));

        // Targets that differ only in credentials are one backend: warned, and named without them.
        assert!(!warned(&cfg, "different URL credentials"));
        cfg.upstreams[0].targets = vec!["http://u:one@a:1".into(), "http://b:1".into()];
        cfg.upstreams[0].backup = vec!["http://u:two@a:1".into()];
        assert!(warned(&cfg, "\"http://a:1\" 2 times"));
        assert!(!lint(&cfg)
            .iter()
            .any(|f| f.message.contains("one@") || f.message.contains("two@")));
        // A trailing `/` is trimmed as the pool trims it: still the same backend.
        cfg.upstreams[0].targets = vec!["http://u:x@a:1/".into(), "http://b:1".into()];
        cfg.upstreams[0].backup = vec!["http://a:1".into()];
        assert!(warned(&cfg, "\"http://a:1\" 2 times"));
        // Three variants of one backend: one warning, naming all three.
        cfg.upstreams[0].targets = vec!["http://u:1@a:1".into(), "http://u:2@a:1".into()];
        cfg.upstreams[0].backup = vec!["http://u:3@a:1".into()];
        let count = lint(&cfg)
            .iter()
            .filter(|f| f.message.contains("different URL credentials"))
            .count();
        assert_eq!(count, 1);
        assert!(warned(&cfg, "\"http://a:1\" 3 times"));
        // Byte-identical entries are not this case (the pool refuses them at load), nor are the
        // same entry with and without a trailing `/`.
        cfg.upstreams[0].targets = vec!["http://u:x@a:1".into(), "http://u:x@a:1".into()];
        cfg.upstreams[0].backup = vec!["http://u:x@a:1/".into()];
        assert!(!warned(&cfg, "different URL credentials"));
    }

    #[test]
    fn proxy_protocol_settings_that_refuse_startup_or_undo_it_are_flagged() {
        let mut cfg = Config::default();
        let with = |cfg: &Config, level: Level, needle: &str| {
            lint(cfg)
                .iter()
                .any(|f| f.level == level && f.message.contains(needle))
        };
        cfg.server.proxy_protocol_trusted = vec!["10.0.0.0/16".into()];
        assert!(with(&cfg, Level::Info, "server.proxy_protocol is off"));

        cfg.server.proxy_protocol = true;
        cfg.server.proxy_protocol_trusted.clear();
        assert!(with(
            &cfg,
            Level::Error,
            "proxy_protocol_trusted is required"
        ));
        cfg.server.proxy_protocol_trusted = vec!["::/0".into()];
        assert!(with(&cfg, Level::Error, "every address"));

        cfg.server.proxy_protocol_trusted = vec!["10.0.0.0/16".into()];
        assert!(!lint(&cfg)
            .iter()
            .any(|f| f.message.contains("proxy_protocol")));
        cfg.server.trust_forwarded_for = true;
        assert!(with(
            &cfg,
            Level::Warn,
            "a client chooses its address after all"
        ));
        cfg.server.trust_forwarded_for = false;

        // The certificate header trusted from the PROXY balancer: inside its range, or around it.
        cfg.trusted_client_cert_header.name = "X-Client-Cert".into();
        cfg.trusted_client_cert_header.trusted_proxies = vec!["10.1.0.7".into()];
        assert!(!with(
            &cfg,
            Level::Warn,
            "overlaps server.proxy_protocol_trusted"
        ));
        for overlapping in ["10.0.3.4", "10.0.0.0/8"] {
            cfg.trusted_client_cert_header.trusted_proxies = vec![overlapping.into()];
            assert!(
                with(&cfg, Level::Warn, "overlaps server.proxy_protocol_trusted"),
                "{overlapping}"
            );
        }
    }

    #[test]
    fn a_trusted_header_that_trusts_anyone_or_is_used_by_nothing_is_flagged() {
        let mut cfg = Config::default();
        cfg.trusted_client_cert_header.name = "X-Amzn-Mtls-Clientcert".into();
        let errors = |cfg: &Config| {
            lint(cfg)
                .into_iter()
                .filter(|f| f.level == Level::Error)
                .map(|f| f.message)
                .collect::<Vec<_>>()
        };
        assert!(
            errors(&cfg)
                .iter()
                .any(|e| e.contains("needs trusted_proxies or trusted_proxy_names")),
            "{:?}",
            errors(&cfg)
        );
        cfg.trusted_client_cert_header.trusted_proxies = vec!["0.0.0.0/0".into()];
        assert!(errors(&cfg).iter().any(|e| e.contains("every address")));
        cfg.trusted_client_cert_header.trusted_proxies.clear();
        cfg.trusted_client_cert_header.trusted_proxy_names = vec!["*".into()];
        assert!(errors(&cfg).iter().any(|e| e.contains("every certificate")));
        cfg.trusted_client_cert_header.trusted_proxy_names.clear();

        cfg.trusted_client_cert_header.trusted_proxies = vec!["10.0.0.0/16".into()];
        let unused = |cfg: &Config| {
            lint(cfg)
                .iter()
                .any(|f| f.level == Level::Warn && f.message.contains("neither auth.mode"))
        };
        assert!(!errors(&cfg)
            .iter()
            .any(|e| e.contains("trusted_client_cert_header")));
        assert!(unused(&cfg), "read, required by nothing");
        cfg.auth.mode = "mtls".into();
        assert!(!unused(&cfg));
        // And with mtls and only the header, the runtime builds: the header is a certificate source.
        assert!(crate::build_runtime(std::sync::Arc::new(cfg)).is_ok());
    }

    #[test]
    fn forwarded_hops_is_named_with_trust_and_flagged_without_it() {
        let mut cfg = Config::default();
        let has = |cfg: &Config, level: Level, needle: &str| {
            lint(cfg)
                .iter()
                .any(|f| f.level == level && f.message.contains(needle))
        };
        assert!(!has(&cfg, Level::Info, "forwarded_hops"));
        cfg.server.trust_forwarded_for = true;
        cfg.server.trusted_forwarders = vec!["10.0.0.0/20".into()];
        assert!(has(&cfg, Level::Info, "server.forwarded_hops = 1:"));
        // One note, not two.
        assert_eq!(
            lint(&cfg)
                .iter()
                .filter(|f| f.message.contains("trust_forwarded_for"))
                .count(),
            1
        );
        assert!(!has(&cfg, Level::Info, "every proxy but the outermost"));
        cfg.server.forwarded_hops = ForwardedHops::Count(2);
        assert!(has(&cfg, Level::Info, "server.forwarded_hops = 2:"));
        assert!(has(&cfg, Level::Info, "every proxy but the outermost"));
        assert!(!has(&cfg, Level::Warn, "forwarded_hops"));
        cfg.server.trust_forwarded_for = false;
        cfg.server.trusted_forwarders.clear();
        assert!(has(&cfg, Level::Warn, "without server.trust_forwarded_for"));
        // Out of range fails the runtime build, which doctor reports as the startup error it is.
        cfg.server.forwarded_hops = ForwardedHops::Count(0);
        let err = crate::build_runtime(std::sync::Arc::new(cfg.clone()))
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("server.forwarded_hops = 0"));
        cfg.server.forwarded_hops = ForwardedHops::Count(11);
        assert!(crate::build_runtime(std::sync::Arc::new(cfg)).is_err());
    }

    #[test]
    fn allowed_hosts_is_checked_against_the_names_the_certificate_and_redirects_carry() {
        let has = |cfg: &Config, level: Level, needle: &str| {
            lint(cfg)
                .iter()
                .any(|f| f.level == level && f.message.contains(needle))
        };
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        assert!(has(&cfg, Level::Info, "server.allowed_hosts is empty"));
        cfg.tls.enabled = false;
        assert!(!has(&cfg, Level::Info, "server.allowed_hosts is empty"));

        cfg.tls.enabled = true;
        cfg.tls.acme.enabled = true;
        cfg.tls.acme.domains = vec!["app.example.com".into(), "*.example.org".into()];
        cfg.tls.redirect_hosts = vec!["www.example.com".into()];
        cfg.server.allowed_hosts = vec!["app.example.com".into()];
        assert!(!has(&cfg, Level::Info, "server.allowed_hosts is empty"));
        assert!(has(
            &cfg,
            Level::Warn,
            "tls.acme.domains has \"*.example.org\""
        ));
        assert!(has(
            &cfg,
            Level::Warn,
            "tls.redirect_hosts has \"www.example.com\""
        ));
        assert!(!has(&cfg, Level::Warn, "\"app.example.com\", which"));
        cfg.server.allowed_hosts = vec![
            "app.example.com".into(),
            "*.example.org".into(),
            "www.example.com".into(),
        ];
        assert!(!has(
            &cfg,
            Level::Warn,
            "which server.allowed_hosts does not cover"
        ));

        // The WAF rule it replaces.
        cfg.waf.rules = vec![crate::config::WafRule {
            id: "host-allowlist".into(),
            target: "headers".into(),
            pattern: "(?mi)^host:[ \\t]*(?:evil)".into(),
        }];
        assert!(has(
            &cfg,
            Level::Info,
            "waf.rules \"host-allowlist\" matches the Host line"
        ));

        // An entry that is not a host is a build error, which doctor reports as one.
        cfg.waf.rules.clear();
        cfg.server.allowed_hosts = vec!["app.example.com:443".into()];
        assert!(lint(&cfg).iter().all(|f| !f
            .message
            .contains("which server.allowed_hosts does not cover")));
    }

    #[test]
    fn a_jwt_requirement_without_jwt_auth_is_flagged() {
        let raw = r#"
            [auth]
            mode = "apikey"
            api_keys = ["k"]
            [auth.jwt]
            require = { scope = "api:write", "realm_access.roles" = ["admin", "ops"] }
        "#;
        let cfg: Config = toml::from_str(raw).unwrap();
        // Both forms parse: a string, and a list of values all required.
        assert_eq!(
            cfg.auth.jwt.require["realm_access.roles"].values(),
            ["admin".to_string(), "ops".to_string()]
        );
        assert_eq!(
            cfg.auth.jwt.require["scope"].values(),
            ["api:write".to_string()]
        );
        let flagged = |cfg: &Config| {
            lint(cfg)
                .iter()
                .any(|f| f.level == Level::Warn && f.message.contains("auth.jwt.require is set"))
        };
        assert!(flagged(&cfg));
        let mut jwt = cfg.clone();
        jwt.auth.mode = "jwt".into();
        assert!(!flagged(&jwt));
    }

    #[test]
    fn trusting_forwarded_for_without_the_proxies_listed_is_flagged() {
        let mut cfg = Config::default();
        let has = |cfg: &Config, level: Level, needle: &str| {
            lint(cfg)
                .iter()
                .any(|f| f.level == level && f.message.contains(needle))
        };
        cfg.server.trust_forwarded_for = true;
        assert!(has(&cfg, Level::Warn, "without server.trusted_forwarders"));
        assert!(has(&cfg, Level::Warn, "From 0.9"));
        assert!(has(&cfg, Level::Info, "connects directly"));
        cfg.server.trusted_forwarders = vec!["10.0.0.0/20".into()];
        assert!(!has(&cfg, Level::Warn, "without server.trusted_forwarders"));
        assert!(!has(&cfg, Level::Info, "connects directly"));
        // Names list the proxies as well as addresses do.
        cfg.server.trusted_forwarders.clear();
        cfg.server.trusted_forwarder_names = vec!["spiffe://prod.example/ingress/*".into()];
        assert!(!has(&cfg, Level::Warn, "without server.trusted_forwarders"));
        assert!(!has(&cfg, Level::Info, "connects directly"));
        cfg.server.trusted_forwarder_names.clear();
        cfg.server.trusted_forwarders = vec!["10.0.0.0/20".into()];

        // The certificate header guarded by its peer, the address header not: only with the
        // header read.
        let guarded = "X-Forwarded-For from anyone";
        cfg.trusted_client_cert_header.name = "X-Client-Cert".into();
        cfg.trusted_client_cert_header.trusted_proxies = vec!["10.0.0.0/20".into()];
        assert!(!has(&cfg, Level::Warn, guarded));
        cfg.server.trusted_forwarders.clear();
        assert!(has(&cfg, Level::Warn, guarded));
        // Guarded by the balancer's name: the same.
        cfg.trusted_client_cert_header.trusted_proxies.clear();
        cfg.trusted_client_cert_header.trusted_proxy_names = vec!["lb.internal".into()];
        assert!(has(&cfg, Level::Warn, guarded));
        cfg.server.trusted_forwarder_names = vec!["lb.internal".into()];
        assert!(!has(&cfg, Level::Warn, guarded));
        cfg.server.trusted_forwarder_names.clear();
        cfg.server.trust_forwarded_for = false;
        assert!(!has(&cfg, Level::Warn, guarded));
        cfg.trusted_client_cert_header = Default::default();

        // "auto" is named for what it does.
        cfg.server.trust_forwarded_for = true;
        cfg.server.trusted_forwarders = vec!["10.0.0.0/20".into()];
        cfg.server.forwarded_hops = ForwardedHops::Auto;
        assert!(has(
            &cfg,
            Level::Info,
            "rightmost X-Forwarded-For entry that is not"
        ));
        assert!(!has(&cfg, Level::Info, "server.forwarded_hops = 1:"));

        // A PROXY balancer listed as a forwarder: an error. Not without PROXY protocol, and not
        // for ranges apart.
        cfg.server.forwarded_hops = ForwardedHops::Count(1);
        cfg.server.proxy_protocol = true;
        cfg.server.proxy_protocol_trusted = vec!["10.0.0.0/16".into()];
        cfg.server.trusted_forwarders = vec!["10.0.1.0/24".into()];
        assert!(has(
            &cfg,
            Level::Error,
            "overlaps server.proxy_protocol_trusted"
        ));
        cfg.server.trusted_forwarders = vec!["192.168.0.0/24".into()];
        assert!(!has(
            &cfg,
            Level::Error,
            "overlaps server.proxy_protocol_trusted"
        ));
        cfg.server.trusted_forwarders = vec!["10.0.1.0/24".into()];
        cfg.server.proxy_protocol = false;
        assert!(!has(
            &cfg,
            Level::Error,
            "overlaps server.proxy_protocol_trusted"
        ));
    }

    #[test]
    fn a_balancer_trusted_by_name_with_any_certificate_allowed_is_flagged() {
        let mut cfg = Config::default();
        cfg.trusted_client_cert_header.name = "X-Forwarded-Client-Cert".into();
        cfg.trusted_client_cert_header.format = "xfcc".into();
        cfg.trusted_client_cert_header.trusted_proxy_names =
            vec!["spiffe://prod.example/ns/ingress/*".into()];
        cfg.auth.mode = "mtls".into();
        let found = |cfg: &Config, level: Level| {
            lint(cfg).iter().any(|f| {
                f.level == level
                    && f.message
                        .contains("trusted_proxy_names with auth.mode = \"mtls\"")
                    && f.message
                        .contains("do not make requests go through the balancer")
            })
        };
        assert!(found(&cfg, Level::Warn), "any certificate from the CA");
        assert!(!found(&cfg, Level::Info));
        // `allowed` narrows who may call, not the path: still reported, as a note.
        cfg.auth.mtls.allowed = vec!["spiffe://prod.example/ns/web/*".into()];
        assert!(!found(&cfg, Level::Warn));
        assert!(
            found(&cfg, Level::Info),
            "allowed does not enforce the path"
        );
        cfg.auth.mtls.allowed.clear();
        cfg.auth.mode = "jwt".into();
        assert!(!found(&cfg, Level::Warn) && !found(&cfg, Level::Info));
        cfg.auth.mode = "mtls".into();
        cfg.trusted_client_cert_header.trusted_proxy_names.clear();
        cfg.trusted_client_cert_header.trusted_proxies = vec!["10.0.0.0/16".into()];
        assert!(
            !found(&cfg, Level::Warn) && !found(&cfg, Level::Info),
            "trusted by address only"
        );
    }

    #[test]
    fn a_collector_client_that_will_not_build_is_an_error() {
        let mut cfg = Config::default();
        cfg.tracing.enabled = true;
        cfg.tracing.endpoint = "https://otel.internal:4318/v1/traces".into();
        cfg.tracing.outbound.ca_path = "/no/such/ca.pem".into();
        cfg.log.ship.enabled = true;
        cfg.log.ship.url = "http://vector.internal:9000".into();
        cfg.log.ship.outbound.client_cert_path = "/etc/eggrd/edge.pem".into();
        cfg.log.ship.outbound.client_key_path = "/etc/eggrd/edge.key".into();
        cfg.metrics.otlp.enabled = true;
        cfg.metrics.otlp.endpoint = "https://otel.internal:4318/v1/metrics".into();
        cfg.metrics.otlp.outbound.proxy = "socks5://egress:1080".into();
        let errors: Vec<String> = lint(&cfg)
            .into_iter()
            .filter(|x| x.level == Level::Error)
            .map(|x| x.message)
            .collect();
        for key in ["tracing.ca_path", "log.ship.ca_path", "metrics.otlp.proxy"] {
            assert!(errors.iter().any(|e| e.contains(key)), "{key}: {errors:?}");
        }
        // Off, its settings are not checked.
        cfg.tracing.enabled = false;
        cfg.log.ship.enabled = false;
        cfg.metrics.otlp.enabled = false;
        assert!(!has_error(&lint(&cfg)));
    }

    #[test]
    fn default_listener_settings_lint_clean() {
        let f = lint(&Config::default());
        assert!(
            !f.iter().any(|x| x.message.contains("server.")),
            "the defaults must not trip a listener lint: {f:?}"
        );
    }

    #[test]
    fn an_unparseable_listener_duration_is_an_error() {
        let mut cfg = Config::default();
        cfg.server.drain_timeout = "soon".into();
        let f = lint(&cfg);
        assert!(
            f.iter()
                .any(|x| x.level == Level::Error && x.message.contains("server.drain_timeout")),
            "{f:?}"
        );
    }

    #[test]
    fn a_disabled_header_timeout_and_a_drain_past_the_kill_deadline_warn() {
        let mut cfg = Config::default();
        cfg.server.header_read_timeout = "0".into();
        cfg.server.drain_delay = "10s".into();
        cfg.server.drain_timeout = "20s".into();
        let f = lint(&cfg);
        let warns: Vec<_> = f.iter().filter(|x| x.level == Level::Warn).collect();
        assert!(
            warns
                .iter()
                .any(|x| x.message.contains("header_read_timeout")),
            "{f:?}"
        );
        assert!(warns.iter().any(|x| x.message.contains("= 30s")), "{f:?}");
    }

    /// `optional` client authentication nothing reads is flagged; certificates the proxies'
    /// names are read from are something that reads them.
    #[test]
    fn optional_client_auth_is_flagged_only_while_nothing_reads_the_certificate() {
        let dir = std::env::temp_dir().join(format!(
            "eg-doctor-ca-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "doctor test CA");
        let ca = params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, ca.pem()).unwrap();

        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.client_auth.mode = "optional".into();
        cfg.tls.client_auth.ca_path = ca_path.to_string_lossy().into_owned();
        let flagged = |cfg: &Config| {
            lint(cfg)
                .iter()
                .any(|f| f.level == Level::Warn && f.message.contains("nothing uses them"))
        };
        assert!(flagged(&cfg));
        // X-Forwarded-For believed by the balancer's certificate name.
        cfg.server.trust_forwarded_for = true;
        cfg.server.trusted_forwarder_names = vec!["lb.internal".into()];
        assert!(!flagged(&cfg));
        cfg.server.trusted_forwarder_names.clear();
        // The certificate header believed by the balancer's certificate name.
        cfg.trusted_client_cert_header.name = "X-Client-Cert".into();
        cfg.trusted_client_cert_header.trusted_proxy_names = vec!["lb.internal".into()];
        assert!(!flagged(&cfg));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_auth_without_tls_or_without_a_ca_is_an_error() {
        let mut cfg = Config::default();
        cfg.tls.client_auth.mode = "required".into();
        cfg.tls.client_auth.ca_path = "/etc/eggrd/client-ca.pem".into();
        let f = lint(&cfg);
        assert!(
            f.iter()
                .any(|x| x.level == Level::Error && x.message.contains("[tls] enabled")),
            "{f:?}"
        );
        cfg.tls.enabled = true;
        cfg.tls.client_auth.ca_path = String::new();
        let f = lint(&cfg);
        assert!(
            f.iter()
                .any(|x| x.level == Level::Error && x.message.contains("ca_path is required")),
            "{f:?}"
        );
    }

    #[test]
    fn an_upstream_tls_file_that_will_not_load_is_an_error() {
        let mut cfg = Config::default();
        cfg.upstream_tls.ca_path = "/no/such/upstream-ca.pem".into();
        let f = lint(&cfg);
        assert!(
            f.iter()
                .any(|x| x.level == Level::Error && x.message.contains("ca_path")),
            "{f:?}"
        );
    }

    #[test]
    fn an_upstream_tls_target_that_matches_no_upstream_warns() {
        let mut cfg = Config::default();
        cfg.server.upstream = "https://app.internal:8443".into();
        cfg.upstream_tls.targets = vec![
            crate::config::UpstreamTlsTarget {
                target: "https://app.internal:8443".into(),
                ..Default::default()
            },
            crate::config::UpstreamTlsTarget {
                target: "https://app.internl:8443".into(),
                ..Default::default()
            },
        ];
        let f = lint(&cfg);
        let warns: Vec<_> = f
            .iter()
            .filter(|x| x.message.contains("matches no https:// upstream"))
            .collect();
        assert_eq!(warns.len(), 1, "{f:?}");
        assert!(warns[0].message.contains("app.internl"), "{f:?}");
    }

    #[test]
    fn pool_targets_and_backups_count_as_upstreams_for_upstream_tls() {
        let mut cfg = Config {
            upstreams: vec![crate::config::UpstreamRoute {
                path: "/".into(),
                targets: vec![crate::config::TargetCfg {
                    url: "https://a.internal".into(),
                    weight: None,
                    check_host: None,
                }],
                backup: vec!["https://dr.example.com:8443".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        cfg.upstream_tls.targets = ["https://a.internal", "https://dr.example.com:8443"]
            .iter()
            .map(|t| crate::config::UpstreamTlsTarget {
                target: t.to_string(),
                ..Default::default()
            })
            .collect();
        let f = lint(&cfg);
        assert!(
            !f.iter()
                .any(|x| x.message.contains("matches no https:// upstream")),
            "{f:?}"
        );
    }

    #[test]
    fn an_upstream_tls_entry_for_where_a_check_goes_over_tls_is_used() {
        let mut cfg = Config {
            upstreams: vec![crate::config::UpstreamRoute {
                path: "/".into(),
                targets: vec!["http://a.internal:8080".into()],
                health_check: crate::config::HealthCheckCfg {
                    path: "/healthz".into(),
                    port: 9443,
                    scheme: "https".into(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        cfg.upstream_tls.targets = vec![crate::config::UpstreamTlsTarget {
            target: "https://a.internal:9443".into(),
            ..Default::default()
        }];
        let warned = |cfg: &Config| {
            lint(cfg)
                .iter()
                .any(|x| x.message.contains("matches no https:// upstream"))
        };
        assert!(!warned(&cfg), "the check dials it over TLS");
        cfg.upstreams[0].health_check.scheme.clear();
        assert!(warned(&cfg), "over plain http, nothing uses it");
        // Nor does a TCP check, which speaks no TLS, even to an https:// target's port.
        cfg.upstreams[0].targets = vec!["https://a.internal:8443".into()];
        cfg.upstreams[0].health_check = crate::config::HealthCheckCfg {
            kind: "tcp".into(),
            port: 9443,
            ..Default::default()
        };
        assert!(warned(&cfg), "a TCP check does not use it");
        // Nor an HTTPS check of an https:// target on another port: it uses the target's entry.
        cfg.upstreams[0].health_check = crate::config::HealthCheckCfg {
            path: "/healthz".into(),
            port: 9443,
            ..Default::default()
        };
        assert!(warned(&cfg), "the check uses the target's own settings");
        // The same for a target written `HTTPS://`: a URL's scheme is case-insensitive.
        cfg.upstreams[0].targets = vec!["HTTPS://a.internal:8443".into()];
        assert!(warned(&cfg), "an upper-case scheme is https:// too");
    }

    #[test]
    fn placeholder_basic_credential_is_an_error() {
        let mut cfg = Config::default();
        cfg.auth.mode = "basic".into();
        let mut users = BTreeMap::new();
        users.insert(
            "admin".to_string(),
            "$argon2id$REPLACE_ME$run-edgeguard---hash".to_string(),
        );
        cfg.auth.users = users;
        let f = lint(&cfg);
        assert!(has_error(&f), "{f:?}");
    }

    #[test]
    fn plaintext_basic_password_warns_not_errors() {
        let mut cfg = Config::default();
        cfg.auth.mode = "basic".into();
        let mut users = BTreeMap::new();
        users.insert("admin".to_string(), "hunter2".to_string());
        cfg.auth.users = users;
        let f = lint(&cfg);
        assert!(!has_error(&f), "{f:?}");
        assert!(f.iter().any(|x| x.level == Level::Warn));
    }

    #[test]
    fn credentialed_wildcard_cors_is_an_error() {
        let mut cfg = Config::default();
        cfg.cors.enabled = true;
        cfg.cors.allow_origins = vec!["*".into()];
        cfg.cors.allow_credentials = true;
        assert!(has_error(&lint(&cfg)));
    }

    #[test]
    fn tls_enabled_without_any_certificate_source_is_an_error() {
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        assert!(
            has_error(&lint(&cfg)),
            "no cert, no ACME, no self-signed must be an error"
        );

        // Any one of the three ways to get a certificate clears it.
        cfg.tls.self_signed = true;
        cfg.tls.cert_path = "/tmp/c.pem".into();
        cfg.tls.key_path = "/tmp/k.pem".into();
        assert!(!has_error(&lint(&cfg)));
    }

    #[test]
    fn self_signed_without_paths_is_an_error_and_with_them_only_warns() {
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.self_signed = true;
        // The paths are the OUTPUT location, so omitting them is not a "we'll pick one" case.
        assert!(has_error(&lint(&cfg)));

        cfg.tls.cert_path = "/tmp/c.pem".into();
        cfg.tls.key_path = "/tmp/k.pem".into();
        let f = lint(&cfg);
        assert!(!has_error(&f));
        assert!(
            f.iter().any(|x| x.message.contains("proves no identity")),
            "self-signed must warn that it is not publicly trusted"
        );
    }

    #[test]
    fn redirect_port_colliding_with_another_listener_is_an_error() {
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.self_signed = true;
        cfg.tls.cert_path = "/tmp/c.pem".into();
        cfg.tls.key_path = "/tmp/k.pem".into();

        cfg.tls.redirect_port = cfg.server.port;
        assert!(
            has_error(&lint(&cfg)),
            "redirect port == server port must be an error"
        );

        cfg.server.admin_port = 9090;
        cfg.tls.redirect_port = 9090;
        assert!(
            has_error(&lint(&cfg)),
            "redirect port == admin port must be an error"
        );

        cfg.tls.redirect_port = 80;
        assert!(!has_error(&lint(&cfg)));
    }

    #[test]
    fn a_redirect_to_a_port_other_than_443_is_noted_until_redirect_to_port_is_set() {
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.self_signed = true;
        cfg.tls.cert_path = "/tmp/c.pem".into();
        cfg.tls.key_path = "/tmp/k.pem".into();
        cfg.server.port = 8443;
        let noted = |cfg: &Config| {
            lint(cfg)
                .iter()
                .any(|x| x.message.contains("set tls.redirect_to_port = 443"))
        };
        // No redirect listener: nothing to note.
        assert!(!noted(&cfg));
        cfg.tls.redirect_port = 8080;
        assert!(noted(&cfg));
        assert!(!has_error(&lint(&cfg)), "a note, not an error");
        cfg.tls.redirect_to_port = 443;
        assert!(!noted(&cfg));
        // On 443 itself, the redirect needs no port anyway.
        cfg.tls.redirect_to_port = 0;
        cfg.server.port = 443;
        assert!(!noted(&cfg));
    }

    #[test]
    fn non_3xx_redirect_status_is_an_error() {
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.self_signed = true;
        cfg.tls.cert_path = "/tmp/c.pem".into();
        cfg.tls.key_path = "/tmp/k.pem".into();
        cfg.tls.redirect_port = 80;
        cfg.tls.redirect_status = 200;
        assert!(has_error(&lint(&cfg)));
    }

    #[test]
    fn hsts_without_tls_warns_that_it_does_nothing() {
        let cfg = Config::default();
        // The shipped default is hsts = true, tls.enabled = false — a combination that reads as
        // protected and is not, which is exactly what doctor exists to say out loud.
        assert!(cfg.headers.hsts && !cfg.tls.enabled);
        let f = lint(&cfg);
        assert!(f
            .iter()
            .any(|x| x.message.contains("Strict-Transport-Security")));
        assert!(!has_error(&f), "it is a warning, not an error");
    }

    #[test]
    fn jwt_without_any_key_is_an_error() {
        let mut cfg = Config::default();
        cfg.auth.mode = "jwt".into();
        cfg.auth.jwt.secret = String::new();
        assert!(has_error(&lint(&cfg)));
    }

    #[test]
    fn secret_in_config_warns_only_when_not_env_sourced() {
        let mut cfg = Config::default();
        cfg.auth.jwt.secret = "shhh".into();
        let mentions_secret =
            |f: &[Finding]| f.iter().any(|x| x.message.contains("auth.jwt.secret"));

        // No env source set → the value came from the file, so nudge.
        std::env::remove_var("EDGEGUARD_JWT_SECRET");
        std::env::remove_var("EDGEGUARD_JWT_SECRET_FILE");
        assert!(mentions_secret(&lint(&cfg)));

        // Env-backed (the recommended path) → must NOT be scolded for "committing" a secret.
        std::env::set_var("EDGEGUARD_JWT_SECRET", "shhh");
        assert!(!mentions_secret(&lint(&cfg)));
        std::env::remove_var("EDGEGUARD_JWT_SECRET");
    }

    /// An expired certificate written to a temp dir; returns (dir, cert path, key path).
    fn expired_pair(tag: &str) -> (std::path::PathBuf, String, String) {
        let dir = std::env::temp_dir().join(format!("eg-doctor-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(100);
        params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(10);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let (c, k) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        let s = |p: std::path::PathBuf| p.to_string_lossy().into_owned();
        (dir, s(c), s(k))
    }

    fn has(f: &[Finding], needle: &str) -> bool {
        f.iter().any(|x| x.message.contains(needle))
    }

    #[test]
    fn an_acme_client_that_will_not_build_is_an_error() {
        let mut cfg = Config::default();
        cfg.tls.acme.enabled = true;
        cfg.tls.acme.outbound.ca_path = "/no/such/acme-ca.pem".into();
        assert!(has(&lint(&cfg), "tls.acme.ca_path"));
        cfg.tls.acme.outbound.ca_path.clear();
        cfg.tls.acme.directory_url = "http://acme.internal/directory".into();
        assert!(has(&lint(&cfg), "not https://"));
        // Off, it is not checked.
        cfg.tls.acme.enabled = false;
        assert!(!has(&lint(&cfg), "not https://"));
    }

    #[test]
    fn outbound_defaults_are_reported_where_they_are_used() {
        let (dir, cert, key) = expired_pair("outbound");
        let mut cfg = Config::default();
        cfg.outbound.client_cert_path = cert;
        cfg.outbound.client_key_path = key;
        cfg.outbound.proxy = "http://egress:3128".into();
        cfg.inherit_outbound();
        let info = |f: &[Finding]| {
            f.iter()
                .filter(|x| x.level == Level::Info && x.message.starts_with("[outbound]"))
                .map(|x| x.message.clone())
                .collect::<Vec<_>>()
        };
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            [
                "[outbound] is set, but no client this config turns on takes anything from it: \
                 each is off, sets its own keys or takes none of those set (the CA and the \
                 certificate reach https:// only, and an egress parent never takes the proxy)."
            ]
        );
        assert!(
            !has(&f, "outbound: "),
            "an unused certificate is not linted"
        );

        cfg.log.ship.enabled = true;
        cfg.log.ship.url = "https://logs.internal/ingest".into();
        cfg.alerts.enabled = true;
        cfg.alerts.webhook_url = "https://hooks.chat.example/T0".into();
        cfg.alerts.outbound.proxy = "none".into();
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            ["[outbound] is used by log.ship (client_cert_path, proxy), alerts (client_cert_path)."]
        );
        // Its certificate is linted once, as `[outbound]`'s, however many sections present it.
        let expired: Vec<&Finding> = f
            .iter()
            .filter(|x| x.message.starts_with("outbound: ") && x.message.contains("expired"))
            .collect();
        assert_eq!(expired.len(), 1, "{f:?}");

        // Plain http:// to another machine gets none of its TLS: say so. On this machine, fine.
        let warned = |cfg: &Config| has(&lint(cfg), "apply to https:// URLs only");
        assert!(!warned(&cfg));
        cfg.log.ship.url = "http://127.0.0.1:9000/ingest".into();
        assert!(!warned(&cfg));
        cfg.log.ship.url = "http://logs.internal:9000/ingest".into();
        assert!(warned(&cfg));
        // Nothing to inherit but the proxy: nothing lost on http://.
        cfg.outbound.client_cert_path.clear();
        cfg.outbound.client_key_path.clear();
        cfg.inherit_outbound();
        assert!(!warned(&cfg));
        let _ = std::fs::remove_dir_all(dir);

        // A broken [outbound] fails the runtime build — startup, reload and `doctor` — even with
        // nothing using it yet.
        let mut cfg = Config::default();
        cfg.outbound.ca_path = "/etc/eggrd/corp-ca.pem".into();
        let e = crate::build_runtime(std::sync::Arc::new(cfg))
            .err()
            .unwrap();
        assert!(
            format!("{e:#}").contains("outbound.ca_path is not a setting"),
            "{e:#}"
        );
    }

    /// A URL's scheme is case-insensitive: a section on `HTTPS://` takes `[outbound]`'s TLS
    /// settings as one on `https://` does, and is listed among its users.
    #[test]
    fn an_upper_case_https_section_is_one_of_outbound_users() {
        let mut cfg = Config::default();
        cfg.outbound.extra_ca_path = "/etc/eggrd/corp-ca.pem".into();
        cfg.inherit_outbound();
        cfg.log.ship.enabled = true;
        cfg.log.ship.url = "HTTPS://logs.corp.example/ingest".into();
        let info: Vec<String> = lint(&cfg)
            .into_iter()
            .filter(|x| x.level == Level::Info && x.message.starts_with("[outbound]"))
            .map(|x| x.message)
            .collect();
        assert_eq!(info, ["[outbound] is used by log.ship (extra_ca_path)."]);
    }

    /// In managed mode the policy replaces `[auth]`, `jwks_url` included, but the JWKS client still
    /// reaches it with this file's keys: a policy that sets one makes it a user of `[outbound]`,
    /// so it is listed as one and the certificate it would present is linted.
    #[test]
    fn in_managed_mode_a_pushed_jwks_url_is_one_of_outbound_users() {
        let (dir, cert, key) = expired_pair("pushed-jwks");
        let mut cfg = Config::default();
        cfg.outbound.client_cert_path = cert.clone();
        cfg.outbound.client_key_path = key.clone();
        cfg.outbound.proxy = "http://egress:3128".into();
        cfg.inherit_outbound();
        let info = |f: &[Finding]| {
            f.iter()
                .filter(|x| x.level == Level::Info && x.message.starts_with("[outbound]"))
                .map(|x| x.message.clone())
                .collect::<Vec<_>>()
        };
        let expired = |f: &[Finding], what: &str| {
            f.iter()
                .filter(|x| x.message.starts_with(what) && x.message.contains("expired"))
                .count()
        };

        // Unmanaged, with no jwks_url: nothing takes [outbound], nothing is linted.
        let f = lint(&cfg);
        assert!(
            info(&f)[0].starts_with("[outbound] is set, but no client"),
            "{f:?}"
        );
        assert_eq!(expired(&f, "outbound: "), 0, "{f:?}");

        // Managed: the JWKS client a policy may turn on is listed, and its certificate linted.
        // The control plane's client presents a certificate of its own here, so `outbound`'s
        // is linted only for the JWKS client; it still takes the proxy.
        let (cp_dir, cp_cert, cp_key) = expired_pair("pushed-jwks-cp");
        cfg.control_plane.enabled = true;
        cfg.control_plane.url = "https://cp.example".into();
        cfg.control_plane.outbound.client_cert_path = cp_cert;
        cfg.control_plane.outbound.client_key_path = cp_key;
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            [
                "[outbound] is used by control_plane (proxy), auth.jwt if the control plane \
                 pushes a jwks_url (client_cert_path, proxy)."
            ]
        );
        assert_eq!(expired(&f, "outbound: "), 1, "{f:?}");
        assert_eq!(
            crate::outbound::inheritors(&cfg),
            [
                ("control_plane", vec!["proxy"]),
                (
                    crate::outbound::PUSHED_JWKS,
                    vec!["client_cert_path", "proxy"]
                )
            ]
        );

        // A jwks_url in this file is counted as it is unmanaged, and not twice.
        cfg.auth.jwt.jwks_url = "https://idp.example/jwks".into();
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            ["[outbound] is used by control_plane (proxy), auth.jwt (client_cert_path, proxy)."]
        );
        assert_eq!(expired(&f, "outbound: "), 1, "{f:?}");

        // An http:// one takes no TLS from this file, and the policy replaces it all the same:
        // the JWKS client a policy may push is still counted.
        cfg.auth.jwt.jwks_url = "http://127.0.0.1:9000/jwks".into();
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            [
                "[outbound] is used by control_plane (proxy), auth.jwt (proxy), auth.jwt if the \
                 control plane pushes a jwks_url (client_cert_path, proxy)."
            ]
        );
        assert_eq!(expired(&f, "outbound: "), 1, "{f:?}");
        cfg.auth.jwt.jwks_url.clear();

        // [auth.jwt]'s own keys: it takes nothing from [outbound], and its own certificate is
        // linted as auth.jwt's.
        cfg.auth.jwt.outbound.client_cert_path = cert;
        cfg.auth.jwt.outbound.client_key_path = key;
        cfg.auth.jwt.outbound.proxy = "none".into();
        let f = lint(&cfg);
        assert_eq!(info(&f), ["[outbound] is used by control_plane (proxy)."]);
        assert_eq!(expired(&f, "auth.jwt: "), 1, "{f:?}");
        assert_eq!(expired(&f, "outbound: "), 0, "{f:?}");
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(cp_dir);
    }

    /// An `https://` egress parent takes `[outbound]`'s CA and certificate: it is one of its users,
    /// and the certificate it presents is linted. Not its proxy, as it is dialled directly; not
    /// an `http://` parent, nor one of a listener that is off.
    #[test]
    fn an_https_egress_parent_is_one_of_outbound_users() {
        let (dir, cert, key) = expired_pair("egress-parent");
        let mut cfg = Config::default();
        cfg.outbound.extra_ca_path = cert.clone();
        cfg.outbound.client_cert_path = cert;
        cfg.outbound.client_key_path = key;
        cfg.outbound.proxy = "http://egress:3128".into();
        cfg.inherit_outbound();
        cfg.egress.enabled = true;
        cfg.egress.parent = "https://squid.internal:3129".into();
        let info = |f: &[Finding]| {
            f.iter()
                .filter(|x| x.level == Level::Info && x.message.starts_with("[outbound]"))
                .map(|x| x.message.clone())
                .collect::<Vec<_>>()
        };
        let expired = |f: &[Finding]| {
            f.iter()
                .filter(|x| x.message.starts_with("outbound: ") && x.message.contains("expired"))
                .count()
        };
        let unused = [
            "[outbound] is set, but no client this config turns on takes anything from it: each \
             is off, sets its own keys or takes none of those set (the CA and the certificate \
             reach https:// only, and an egress parent never takes the proxy).",
        ];
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            ["[outbound] is used by egress.parent (extra_ca_path, client_cert_path)."]
        );
        assert_eq!(expired(&f), 1, "{f:?}");
        assert_eq!(
            crate::outbound::inheritors(&cfg),
            [("egress.parent", vec!["extra_ca_path", "client_cert_path"])]
        );

        // Beside a section that takes the proxy too, each is listed with what it takes.
        cfg.log.ship.enabled = true;
        cfg.log.ship.url = "https://logs.internal/ingest".into();
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            [
                "[outbound] is used by log.ship (extra_ca_path, client_cert_path, proxy), \
                 egress.parent (extra_ca_path, client_cert_path)."
            ]
        );
        assert_eq!(
            expired(&f),
            1,
            "linted once, however many present it: {f:?}"
        );
        cfg.log.ship.enabled = false;

        // A plain-http parent takes nothing from [outbound]; nor does one of a listener that is off.
        cfg.egress.parent = "http://squid.internal:3128".into();
        let f = lint(&cfg);
        assert_eq!(info(&f), unused);
        assert_eq!(expired(&f), 0, "{f:?}");
        cfg.egress.parent = "https://squid.internal:3129".into();
        cfg.egress.enabled = false;
        let f = lint(&cfg);
        assert_eq!(info(&f), unused);
        assert_eq!(expired(&f), 0, "{f:?}");
        cfg.egress.enabled = true;

        // The CA alone: only it is listed, and no certificate is linted.
        let (cert, key) = (
            cfg.outbound.client_cert_path.clone(),
            cfg.outbound.client_key_path.clone(),
        );
        cfg.outbound.client_cert_path.clear();
        cfg.outbound.client_key_path.clear();
        cfg.inherit_outbound();
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            ["[outbound] is used by egress.parent (extra_ca_path)."]
        );
        assert_eq!(expired(&f), 0, "{f:?}");

        // The certificate alone: only it is listed, and it is linted.
        cfg.outbound.extra_ca_path.clear();
        cfg.outbound.client_cert_path = cert;
        cfg.outbound.client_key_path = key;
        cfg.inherit_outbound();
        let f = lint(&cfg);
        assert_eq!(
            info(&f),
            ["[outbound] is used by egress.parent (client_cert_path)."]
        );
        assert_eq!(expired(&f), 1, "{f:?}");

        // Only the proxy set: nothing an https:// parent takes.
        cfg.outbound.client_cert_path.clear();
        cfg.outbound.client_key_path.clear();
        cfg.inherit_outbound();
        assert_eq!(info(&lint(&cfg)), unused);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `lint` reads the certificate on disk — but only when TLS is on and a path is set.
    #[test]
    fn lint_reports_an_expired_certificate_on_disk_only_when_tls_serves_it() {
        let (dir, cert, key) = expired_pair("lint");
        let mut cfg = Config::default();
        cfg.tls.cert_path = cert.clone();
        cfg.tls.key_path = key;

        cfg.tls.enabled = false;
        assert!(
            !has(&lint(&cfg), "has expired"),
            "TLS off: the file is not served"
        );

        cfg.tls.enabled = true;
        let f = lint(&cfg);
        assert!(
            f.iter()
                .any(|x| x.level == Level::Error && x.message.contains("has expired")),
            "{:?}",
            f.iter().map(|x| &x.message).collect::<Vec<_>>()
        );

        cfg.tls.cert_path = String::new();
        assert!(!has(&lint(&cfg), "has expired"), "no path: nothing to read");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `[[tls.certs]]` mistakes that would stop the proxy at startup are errors here first.
    #[test]
    fn sni_certificates_with_bad_hosts_or_unreadable_files_are_errors() {
        let (dir, cert, key) = expired_pair("sni");
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.cert_path = cert.clone();
        cfg.tls.key_path = key.clone();
        let sni = |hosts: &[&str], path: &str| crate::config::SniCertCfg {
            cert_path: path.to_string(),
            key_path: key.clone(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
        };
        let errors = |cfg: &Config| {
            lint(cfg)
                .into_iter()
                .filter(|x| x.level == Level::Error && x.message.contains("tls.certs"))
                .count()
        };
        cfg.tls.certs = vec![sni(&["api.example.com", "*.example.org"], &cert)];
        assert_eq!(errors(&cfg), 0);
        cfg.tls.certs = vec![sni(&[], &cert)];
        assert_eq!(errors(&cfg), 1, "empty hosts");
        cfg.tls.certs = vec![sni(&["a.*.example.com"], &cert)];
        assert_eq!(errors(&cfg), 1, "wildcard not in the first label");
        cfg.tls.certs = vec![sni(&["api.example.com"], "/nonexistent/cert.pem")];
        assert_eq!(errors(&cfg), 1, "unreadable certificate");
        // An extra pair's expiry is reported like the default one's.
        cfg.tls.certs = vec![sni(&["api.example.com"], &cert)];
        let expired = lint(&cfg)
            .into_iter()
            .filter(|x| x.message.contains("has expired"))
            .count();
        assert_eq!(expired, 2, "the default pair and the extra one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_challenge_settings_that_would_fail_an_order_are_errors() {
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.acme.enabled = true;
        cfg.tls.acme.domains = vec!["*.example.com".into()];
        let errors = |cfg: &Config| -> Vec<String> {
            lint(cfg)
                .into_iter()
                .filter(|x| x.level == Level::Error)
                .map(|x| x.message)
                .collect()
        };
        assert!(
            errors(&cfg).iter().any(|m| m.contains("wildcard")),
            "wildcard over http-01"
        );
        cfg.tls.acme.challenge = "dns-01".into();
        assert!(
            errors(&cfg).iter().any(|m| m.contains("provider")),
            "dns-01 with no provider"
        );
        cfg.tls.acme.dns.provider = "cloudflare".into();
        cfg.tls.acme.dns.zone_id = "zone".into();
        cfg.tls.acme.dns.api_token_env = "EG_DOCTOR_TOKEN_UNSET_NEVER".into();
        assert!(
            errors(&cfg)
                .iter()
                .any(|m| m.contains("$EG_DOCTOR_TOKEN_UNSET_NEVER")),
            "token variable unset"
        );
        std::env::set_var("EG_DOCTOR_TOKEN_SET", "t");
        cfg.tls.acme.dns.api_token_env = "EG_DOCTOR_TOKEN_SET".into();
        assert!(
            !errors(&cfg)
                .iter()
                .any(|m| m.contains("tls.acme") || m.contains("wildcard")),
            "{:?}",
            errors(&cfg)
        );
        // Route 53 without AWS credentials in the environment.
        cfg.tls.acme.dns.provider = "route53".into();
        cfg.tls.acme.dns.zone_id = "Z0123456789ABC".into();
        for var in [
            "AWS_ACCESS_KEY_ID",
            "AWS_ROLE_ARN",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        ] {
            std::env::remove_var(var);
        }
        assert!(
            errors(&cfg)
                .iter()
                .any(|m| m.contains("$AWS_ACCESS_KEY_ID")),
            "{:?}",
            errors(&cfg)
        );
        cfg.tls.acme.challenge = "tls-alpn-01".into();
        assert!(errors(&cfg).iter().any(|m| m.contains("tls-alpn-01")));
    }

    #[test]
    fn acme_without_renewal_is_warned_about() {
        let (dir, cert, key) = expired_pair("acme");
        let mut cfg = Config::default();
        cfg.tls.enabled = true;
        cfg.tls.cert_path = cert;
        cfg.tls.key_path = key;
        cfg.tls.acme.enabled = true;
        cfg.tls.acme.domains = vec!["example.com".into()];

        cfg.tls.acme.renew = true;
        assert!(!has(&lint(&cfg), "tls.acme.renew = false"));
        cfg.tls.acme.renew = false;
        assert!(has(&lint(&cfg), "tls.acme.renew = false"));
        cfg.tls.acme.enabled = false;
        assert!(
            !has(&lint(&cfg), "tls.acme.renew = false"),
            "ACME off: nothing to renew"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificate_expiry_thresholds_depend_on_whether_anything_renews() {
        use crate::certstore::{CertInfo, RenewPlan};
        let day = 86_400;
        let now = 1_000 * day;
        let cert = |days_left: i64| CertInfo {
            not_before: now - 80 * day,
            not_after: now + days_left * day,
            serial: "01".into(),
            self_issued: true,
            ari_id: None,
        };
        let levels = |days_left, plan| {
            cert_expiry_findings("c.pem", &cert(days_left), plan, now)
                .into_iter()
                .map(|x| x.level)
                .collect::<Vec<_>>()
        };
        assert_eq!(levels(-1, RenewPlan::SelfSigned), vec![Level::Error]);
        assert_eq!(levels(3, RenewPlan::None), vec![Level::Error]);
        assert_eq!(levels(3, RenewPlan::Acme), vec![Level::Error]);
        assert_eq!(levels(14, RenewPlan::None), vec![Level::Warn]);
        // Renewing, past the ⅔ point but with weeks left: only informational.
        assert_eq!(levels(14, RenewPlan::Acme), vec![Level::Info]);
        assert!(levels(200, RenewPlan::None).is_empty());
    }

    #[test]
    fn ops_endpoints_on_the_public_port_are_flagged_unless_closed() {
        let open = |admin_port: u16, token: &str, mode: &str| {
            let mut cfg = Config::default();
            cfg.server.admin_port = admin_port;
            cfg.server.ops_token = token.into();
            cfg.auth.mode = mode.into();
            lint(&cfg)
                .iter()
                .any(|f| f.level == Level::Warn && f.message.contains("answer anyone"))
        };
        assert!(
            open(0, "", "apikey"),
            "public port, no token, callers named"
        );
        assert!(!open(9090, "", "apikey"), "a private listener");
        assert!(!open(0, "ops-0123456789abcdef", "apikey"), "a token");
        assert!(!open(0, "", "none"), "no callers to name");

        let mut cfg = Config::default();
        cfg.server.ops_token = "short".into();
        assert!(lint(&cfg)
            .iter()
            .any(|f| f.level == Level::Warn && f.message.contains("shorter than 16")));
        cfg.server.ops_token = "ops-0123456789abcdef".into();
        assert!(!lint(&cfg)
            .iter()
            .any(|f| f.message.contains("shorter than 16")));
    }

    #[test]
    fn egress_destination_series_on_an_unguarded_public_metrics_endpoint_are_flagged() {
        let named = |enabled: bool, admin_port: u16, token: &str, cap: usize| {
            let mut cfg = Config::default();
            cfg.egress.enabled = enabled;
            cfg.server.admin_port = admin_port;
            cfg.server.ops_token = token.into();
            cfg.metrics.consumer_series_max = cap;
            lint(&cfg).iter().any(|f| {
                f.level == Level::Warn && f.message.contains("edgeguard_egress_destination_")
            })
        };
        assert!(named(true, 0, "", 100), "public port, no token, series on");
        assert!(!named(false, 0, "", 100), "no egress listener");
        assert!(!named(true, 9090, "", 100), "a private admin listener");
        assert!(!named(true, 0, "ops-0123456789abcdef", 100), "a token");
        assert!(!named(true, 0, "", 0), "the series off");
    }

    #[test]
    fn an_egress_proxy_others_can_reach_with_nothing_saying_who_may_is_an_error() {
        use crate::config::EgressEntryCfg;
        let egress = |f: &[Finding]| -> Vec<(Level, String)> {
            f.iter()
                .filter(|x| x.message.contains("egress."))
                .map(|x| (x.level, x.message.clone()))
                .collect()
        };
        let mut cfg = Config::default();
        cfg.egress.allow = vec![EgressEntryCfg {
            host: ".pypi.org".into(),
            ..Default::default()
        }];
        // Off: nothing said, whatever it holds.
        cfg.egress.listen = "0.0.0.0:3128".into();
        assert!(egress(&lint(&cfg)).is_empty());
        // On, on loopback, a plain list: nothing to say.
        cfg.egress.enabled = true;
        cfg.egress.listen = "127.0.0.1:3128".into();
        assert!(egress(&lint(&cfg)).is_empty(), "{:?}", egress(&lint(&cfg)));
        // Reachable from other hosts with no sources: an error.
        cfg.egress.listen = "0.0.0.0:3128".into();
        let found = egress(&lint(&cfg));
        assert!(
            found
                .iter()
                .any(|(l, m)| *l == Level::Error && m.contains("egress.sources is empty")),
            "{found:?}"
        );
        // Sources of every address: still open.
        cfg.egress.sources = vec!["0.0.0.0/0".into()];
        let found = egress(&lint(&cfg));
        assert!(
            found
                .iter()
                .any(|(l, m)| *l == Level::Error && m.contains("open proxy")),
            "{found:?}"
        );
        // A real list closes it.
        cfg.egress.sources = vec!["10.0.0.0/8".into()];
        assert!(egress(&lint(&cfg)).is_empty());
        // Wide destination lists, private ranges and public_only = false are each said.
        cfg.egress.allow.push(EgressEntryCfg {
            host: "*".into(),
            ..Default::default()
        });
        cfg.egress.allow.push(EgressEntryCfg {
            cidr: "::/0".into(),
            ..Default::default()
        });
        cfg.egress.allow.push(EgressEntryCfg {
            cidr: "10.20.0.0/16".into(),
            ..Default::default()
        });
        let found = egress(&lint(&cfg));
        assert!(
            found
                .iter()
                .any(|(l, m)| *l == Level::Warn && m.contains("lists *, ::/0")),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|(l, m)| *l == Level::Info && m.contains("10.20.0.0/16, which is not public")),
            "{found:?}"
        );
        cfg.egress.allow.push(EgressEntryCfg {
            cidr: "128.0.0.0/2".into(),
            ..Default::default()
        });
        let found = egress(&lint(&cfg));
        assert!(
            found
                .iter()
                .any(|(l, m)| *l == Level::Warn && m.contains("169.254.169.254")),
            "a range holding the metadata address: {found:?}"
        );
        cfg.egress.public_only = false;
        assert!(egress(&lint(&cfg))
            .iter()
            .any(|(l, m)| *l == Level::Warn && m.contains("public_only = false")));
    }

    #[test]
    fn a_parent_given_credentials_in_the_clear_is_warned_about() {
        use crate::config::EgressEntryCfg;
        let clear = |parent: &str| -> Vec<String> {
            let mut cfg = Config::default();
            cfg.egress.enabled = true;
            cfg.egress.listen = "127.0.0.1:3128".into();
            cfg.egress.allow = vec![EgressEntryCfg {
                host: ".pypi.org".into(),
                ..Default::default()
            }];
            cfg.egress.parent = parent.into();
            lint(&cfg)
                .into_iter()
                .filter(|x| x.level == Level::Warn && x.message.contains("egress.parent"))
                .map(|x| x.message)
                .collect()
        };
        let found = clear("http://eggrd:hunter2@proxy.corp:3128");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("in the clear") && found[0].contains("https://"),
            "{found:?}"
        );
        // Named redacted, never with its password.
        assert!(!found[0].contains("hunter2"), "{found:?}");
        // No credentials, loopback, or TLS: nothing crosses the network in the clear.
        for quiet in [
            "http://proxy.corp:3128",
            "http://eggrd:pw@127.0.0.1:3129",
            "http://eggrd:pw@localhost:3129",
            "https://eggrd:pw@proxy.corp:3128",
        ] {
            assert!(clear(quiet).is_empty(), "{quiet}: {:?}", clear(quiet));
        }
    }

    #[test]
    fn egress_auth_never_opens_the_listener_and_what_it_names_is_checked() {
        use crate::config::{EgressEntryCfg, EgressPrincipalCfg};
        let egress = |cfg: &Config| -> Vec<(Level, String)> {
            lint(cfg)
                .into_iter()
                .filter(|x| x.message.contains("egress.") || x.message.contains("auth.users"))
                .map(|x| (x.level, x.message))
                .collect()
        };
        let has = |cfg: &Config, level: Level, needle: &str| {
            egress(cfg)
                .iter()
                .any(|(l, m)| *l == level && m.contains(needle))
        };
        let mut cfg = Config::default();
        cfg.egress.enabled = true;
        cfg.egress.listen = "0.0.0.0:3128".into();
        // No sources: loopback only, an error, with auth or without.
        assert!(has(&cfg, Level::Error, "egress.sources is empty"));
        cfg.egress.auth = "basic".into();
        cfg.auth.users.insert("alice".into(), "pw".into());
        assert!(
            has(&cfg, Level::Error, "egress.sources is empty"),
            "{:?}",
            egress(&cfg)
        );
        // Every address and no auth: the open proxy, an error.
        cfg.egress.sources = vec!["0.0.0.0/0".into()];
        cfg.egress.auth = "none".into();
        assert!(has(&cfg, Level::Error, "open proxy"), "{:?}", egress(&cfg));
        // Every address with auth: a warning that the credentials are the only gate.
        cfg.egress.auth = "basic".into();
        assert!(!egress(&cfg).iter().any(|(l, _)| *l == Level::Error));
        assert!(
            has(&cfg, Level::Warn, "the only gate"),
            "{:?}",
            egress(&cfg)
        );
        // The workloads' ranges with auth: the clear-text note only.
        cfg.egress.sources = vec!["10.0.0.0/8".into()];
        assert!(!egress(&cfg).iter().any(|(l, _)| *l == Level::Error));
        assert!(has(&cfg, Level::Info, "in the clear"));
        // The users' values are checked for the egress listener when the reverse proxy does not
        // use Basic: a plaintext value warned of, the shipped placeholder an error.
        assert!(
            has(&cfg, Level::Warn, "plaintext password"),
            "{:?}",
            egress(&cfg)
        );
        cfg.auth
            .users
            .insert("bob".into(), "$argon2id$REPLACE_ME$xxx".into());
        assert!(
            has(&cfg, Level::Error, "auth.users[\"bob\"]"),
            "{:?}",
            egress(&cfg)
        );
        cfg.auth.users.remove("bob");
        // A principal that names no one, and a user named `key`, are warned of.
        cfg.auth.api_keys = vec!["k-1".into(), "k-2".into()];
        let key_principal =
            crate::auth::match_api_key(&cfg.auth.api_keys, "k-1").expect("a key's principal");
        let other_key =
            crate::auth::match_api_key(&cfg.auth.api_keys, "k-2").expect("a key's principal");
        let entry = |name: &str, allow: Vec<EgressEntryCfg>| EgressPrincipalCfg {
            name: name.into(),
            allow,
        };
        cfg.egress.principal = vec![
            entry("alice", Vec::new()),
            entry(&key_principal, Vec::new()),
        ];
        assert!(
            !has(&cfg, Level::Warn, "applies to no one"),
            "{:?}",
            egress(&cfg)
        );
        // k-2 has no entry while others have lists: said, with the rotation advice.
        assert!(
            egress(&cfg).iter().any(|(l, m)| *l == Level::Warn
                && m.contains("no egress.principal entry")
                && m.contains(&other_key)),
            "{:?}",
            egress(&cfg)
        );
        cfg.egress.principal.push(entry("mallory", Vec::new()));
        cfg.auth.users.insert("key".into(), "x".into());
        assert!(has(&cfg, Level::Warn, "\"mallory\""));
        assert!(has(&cfg, Level::Warn, "named \"key\""));
        // A stale key override (a rotated key) is no warning: loading refuses it, and doctor
        // reports that as the config's build error.
        cfg.egress
            .principal
            .push(entry("apikey:00000000deadbeef", Vec::new()));
        assert!(crate::egress::Policy::build(&cfg).is_err());
        cfg.egress.principal.pop();
        // Names taken from a hashed log would match no one.
        cfg.log.principal = crate::accesslog::PrincipalLogMode::Hash;
        assert!(
            has(&cfg, Level::Warn, "log.principal = \"hash\""),
            "{:?}",
            egress(&cfg)
        );
        // A principal's own list gets the destination warnings, naming the principal.
        cfg.egress.principal = vec![entry(
            "alice",
            vec![
                EgressEntryCfg {
                    host: "*".into(),
                    ..Default::default()
                },
                EgressEntryCfg {
                    cidr: "169.254.0.0/16".into(),
                    ..Default::default()
                },
            ],
        )];
        assert!(
            has(
                &cfg,
                Level::Warn,
                "egress.principal \"alice\" allow lists \"*\""
            ) || has(
                &cfg,
                Level::Warn,
                "egress.principal \"alice\" allow lists *"
            ),
            "{:?}",
            egress(&cfg)
        );
        assert!(
            has(&cfg, Level::Warn, "169.254.169.254")
                && egress(&cfg)
                    .iter()
                    .any(|(_, m)| m.contains("\"alice\"") && m.contains("169.254.0.0/16")),
            "{:?}",
            egress(&cfg)
        );
        // No one to sign in: every request would be 407.
        cfg.auth.users.clear();
        cfg.auth.api_keys.clear();
        cfg.egress.principal.clear();
        assert!(has(&cfg, Level::Warn, "407"));
    }

    #[test]
    fn unnamed_keys_are_warned_of_and_named_ones_match_principal_lists() {
        use crate::config::{ApiKey, EgressPrincipalCfg};
        let warned = |cfg: &Config, needle: &str| {
            lint(cfg)
                .iter()
                .any(|x| x.level == Level::Warn && x.message.contains(needle))
        };
        let unnamed = |cfg: &Config| -> Vec<String> {
            lint(cfg)
                .into_iter()
                .filter(|x| x.message.contains("has no name"))
                .map(|x| x.message)
                .collect()
        };
        let mut cfg = Config::default();
        cfg.auth.api_keys = vec![ApiKey::named("ci-runner", "k-1"), "k-2".into()];
        // Keys that nothing uses: not a word.
        assert!(unnamed(&cfg).is_empty());
        cfg.auth.mode = "apikey".into();
        let said = unnamed(&cfg);
        assert_eq!(said.len(), 1, "{said:?}");
        let id = ApiKey::bare("k-2").derived_id();
        assert!(said[0].contains("auth.api_keys[1]"), "{said:?}");
        assert!(said[0].contains(&format!("apikey:{id}")), "{said:?}");
        assert!(!said[0].contains("k-2"), "never the key: {said:?}");
        // The egress listener's user `key` uses them too.
        cfg.auth.mode = "none".into();
        cfg.egress.enabled = true;
        cfg.egress.auth = "basic".into();
        cfg.egress.sources = vec!["10.0.0.0/8".into()];
        assert_eq!(unnamed(&cfg).len(), 1);

        // A list named by a key's name applies to it; one named by a name no key has is refused
        // at load (doctor's build error), not a warning.
        let entry = |name: &str| EgressPrincipalCfg {
            name: name.into(),
            allow: Vec::new(),
        };
        cfg.egress.principal = vec![entry("apikey:ci-runner"), entry(&format!("apikey:{id}"))];
        assert!(!warned(&cfg, "applies to no one"), "{:?}", lint(&cfg));
        assert!(crate::egress::Policy::build(&cfg).is_ok());
        cfg.egress.principal.push(entry("apikey:deploy"));
        let e = format!("{:#}", crate::egress::Policy::build(&cfg).unwrap_err());
        assert!(
            e.contains("egress.principal \"apikey:deploy\" names no configured API key"),
            "{e}"
        );
        assert!(!warned(&cfg, "apikey:deploy"), "{:?}", lint(&cfg));
    }
}
