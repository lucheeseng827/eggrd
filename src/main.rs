//! EdgeGuard — a drop-in security front door for any HTTP app.
//!
//! Modes:
//!   * Co-process (default for PaaS/VPS): `edgeguard --wrap "npm start"` launches the app
//!     on APP_PORT and proxies the public PORT to it.
//!   * Front proxy (separate service): omit `--wrap` and point UPSTREAM at the app.
//!
//! TLS termination (with optional ACME), Prometheus metrics, and config hot-reload are all
//! driven by the config file (`[tls]`, `[tls.acme]`, and any change to the watched file).
//!
//! Utility: `edgeguard --hash` reads a password on stdin and prints an Argon2id PHC hash
//! for `auth.users`, so operators don't need a separate argon2 tool.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use edgeguard::config::{parse_duration, Config};
use edgeguard::generate::{generate, Target};
use edgeguard::logship;
use edgeguard::otlp_metrics;
use edgeguard::telemetry;
use edgeguard::{
    acme, build_admin_router, build_public_router, build_router, build_runtime, build_state,
    certstore, client_auth, cp, doctor, hash_password, reload, scaffold, selfsigned, serve,
    supervisor, tls,
};

/// The selected mode of operation. `serve` is the default; `hash` and `generate` are standalone
/// utilities that run and exit without starting a listener.
enum Cmd {
    Serve {
        wrap: Option<String>,
        config: Option<String>,
    },
    /// `edgeguard --hash`: read a password on stdin, print an argon2 hash.
    Hash,
    /// `edgeguard generate`: render the `[headers]` policy as static-host / edge config.
    Generate {
        config: Option<String>,
        target: String,
        out: Option<String>,
    },
    /// `edgeguard doctor`: load + validate the config and print advisory warnings.
    Doctor { config: Option<String> },
    /// `edgeguard check <url>`: look at a running site from outside and grade what it serves.
    Check(CheckArgs),
    /// `edgeguard init`: scaffold a starter `edgeguard.toml` (+ a wrap-your-app Dockerfile).
    Init { force: bool },
    /// `edgeguard cert`: write a self-signed certificate + key. Standalone utility — it makes
    /// files and exits, so a certificate can be produced before (or without) running the proxy,
    /// e.g. in a Dockerfile build stage or a compose init step.
    Cert {
        hosts: Vec<String>,
        days: u32,
        cert_out: String,
        key_out: String,
        force: bool,
    },
    /// `edgeguard connect`: a connector, next to an app that takes no inbound connections, that
    /// dials out to an edge's `[connect]` port and serves the app through it (experimental).
    Connect(edgeguard::connect::ConnectorOpts),
    /// `edgeguard egress import <squid.conf>`: a Squid config as an `[egress]` section.
    EgressImport {
        path: String,
        partial: bool,
        out: Option<String>,
    },
}

/// `edgeguard check`'s arguments.
struct CheckArgs {
    target: String,
    json: bool,
    /// Exit 1 when a failure is at or above this; `None` never fails the run.
    fail_on: Option<edgeguard::frontdoor::Severity>,
    timeout_secs: u64,
    public_only: bool,
    http_port: Option<u16>,
    ca: Option<String>,
}

fn parse_args() -> Result<Cmd> {
    let mut wrap = std::env::var("WRAP_CMD").ok().filter(|s| !s.is_empty());
    let mut config = std::env::var("EDGEGUARD_CONFIG")
        .ok()
        .filter(|s| !s.is_empty());

    let argv: Vec<String> = std::env::args().skip(1).collect();

    // `generate` is a subcommand word (e.g. `edgeguard generate --target _headers`); the rest of
    // the CLI is flag-only, matching the existing `--hash` / `--wrap` style.
    if argv.first().map(String::as_str) == Some("generate") {
        let mut target = "_headers".to_string();
        let mut out = None;
        let mut it = argv.iter().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--config" => config = Some(require_value(&mut it, "--config")?),
                "--target" => target = require_value(&mut it, "--target")?,
                "--out" | "-o" => out = Some(require_value(&mut it, "--out")?),
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    print_version();
                    std::process::exit(0);
                }
                // Reject unknown flags rather than ignoring them, matching `doctor` and `init`.
                // A typo like `--targt vercel` must not silently emit the default `_headers`
                // target and report success.
                other => anyhow::bail!("unknown argument for `edgeguard generate`: {other}"),
            }
        }
        return Ok(Cmd::Generate {
            config,
            target,
            out,
        });
    }

    // `doctor`: validate the config and report foot-guns. Flag-only after the subcommand word.
    if argv.first().map(String::as_str) == Some("doctor") {
        let mut it = argv.iter().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--config" => config = Some(require_value(&mut it, "--config")?),
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    print_version();
                    std::process::exit(0);
                }
                // Reject unknown flags rather than ignoring them: a typo like `--confg` must not
                // silently fall through to validating the default config instead of the file meant.
                other => anyhow::bail!("unknown argument for `edgeguard doctor`: {other}"),
            }
        }
        return Ok(Cmd::Doctor { config });
    }

    // `check <url>`: the one subcommand that takes a positional argument, the URL.
    if argv.first().map(String::as_str) == Some("check") {
        let mut args = CheckArgs {
            target: String::new(),
            json: false,
            fail_on: Some(edgeguard::frontdoor::Severity::High),
            timeout_secs: 10,
            public_only: false,
            http_port: None,
            ca: None,
        };
        let mut it = argv.iter().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--json" => args.json = true,
                "--fail-on" => {
                    let v = require_value(&mut it, "--fail-on")?;
                    args.fail_on = edgeguard::frontdoor::Severity::parse_threshold(&v)
                        .map_err(|e| anyhow::anyhow!("--fail-on: {e}"))?;
                }
                "--timeout" => {
                    let v = require_value(&mut it, "--timeout")?;
                    args.timeout_secs =
                        v.parse().ok().filter(|s| *s > 0).with_context(|| {
                            format!("--timeout expects whole seconds, got {v:?}")
                        })?;
                }
                "--public-only" => args.public_only = true,
                "--http-port" => {
                    let v = require_value(&mut it, "--http-port")?;
                    args.http_port = Some(
                        v.parse()
                            .with_context(|| format!("--http-port expects a port, got {v:?}"))?,
                    );
                }
                "--ca" => args.ca = Some(require_value(&mut it, "--ca")?),
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    print_version();
                    std::process::exit(0);
                }
                other if other.starts_with('-') => {
                    anyhow::bail!("unknown argument for `edgeguard check`: {other}")
                }
                url if args.target.is_empty() => args.target = url.to_string(),
                extra => anyhow::bail!(
                    "`edgeguard check` takes one URL; got {:?} and {extra:?}",
                    args.target
                ),
            }
        }
        anyhow::ensure!(
            !args.target.is_empty(),
            "`edgeguard check` needs a URL, e.g. `edgeguard check https://app.example.com`"
        );
        return Ok(Cmd::Check(args));
    }

    // `connect`: run as a connector. Flag-only after the subcommand word, every flag required but
    // --server-name.
    if argv.first().map(String::as_str) == Some("connect") {
        let (mut edge, mut upstream, mut cert, mut key, mut ca, mut server_name) =
            (None, None, None, None, None, None);
        let mut it = argv.iter().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--edge" => edge = Some(require_value(&mut it, "--edge")?),
                "--upstream" => upstream = Some(require_value(&mut it, "--upstream")?),
                "--cert" => cert = Some(require_value(&mut it, "--cert")?),
                "--key" => key = Some(require_value(&mut it, "--key")?),
                "--ca" => ca = Some(require_value(&mut it, "--ca")?),
                "--server-name" => server_name = Some(require_value(&mut it, "--server-name")?),
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    print_version();
                    std::process::exit(0);
                }
                other => anyhow::bail!("unknown argument for `edgeguard connect`: {other}"),
            }
        }
        let missing = |flag: &str| {
            anyhow::anyhow!(
                "`edgeguard connect` needs {flag} (and --edge, --upstream, --cert, --key and --ca)"
            )
        };
        return Ok(Cmd::Connect(edgeguard::connect::ConnectorOpts {
            edge: edge.ok_or_else(|| missing("--edge"))?,
            upstream: upstream.ok_or_else(|| missing("--upstream"))?,
            cert_path: cert.ok_or_else(|| missing("--cert"))?,
            key_path: key.ok_or_else(|| missing("--key"))?,
            ca_path: ca.ok_or_else(|| missing("--ca"))?,
            server_name,
        }));
    }

    // `egress import <squid.conf>`: the only `egress` subcommand so far.
    if argv.first().map(String::as_str) == Some("egress") {
        let mut it = argv.iter().skip(1);
        match it.next().map(String::as_str) {
            Some("import") => {}
            Some("-h") | Some("--help") => {
                print_help();
                std::process::exit(0);
            }
            other => anyhow::bail!(
                "`edgeguard egress` takes `import <squid.conf> [--partial] [-o <path>]`, not {}",
                other.unwrap_or("nothing")
            ),
        }
        let (mut path, mut partial, mut out) = (None, false, None);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--partial" => partial = true,
                "--out" | "-o" => out = Some(require_value(&mut it, "--out")?),
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                other if other.starts_with('-') => {
                    anyhow::bail!("unknown argument for `edgeguard egress import`: {other}")
                }
                file if path.is_none() => path = Some(file.to_string()),
                extra => {
                    anyhow::bail!("`edgeguard egress import` takes one file; got {extra:?} too")
                }
            }
        }
        let path = path.context(
            "`edgeguard egress import` needs a Squid config, e.g. `edgeguard egress import \
             /etc/squid/squid.conf`",
        )?;
        return Ok(Cmd::EgressImport { path, partial, out });
    }

    // `cert`: emit a self-signed certificate/key pair. Flag-only after the subcommand word.
    if argv.first().map(String::as_str) == Some("cert") {
        let mut hosts: Vec<String> = Vec::new();
        let mut days = 90u32;
        let mut cert_out = "./tls/cert.pem".to_string();
        let mut key_out = "./tls/key.pem".to_string();
        let mut force = false;
        let mut it = argv.iter().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                // Repeatable, and comma-separated, so both `--host a --host b` and
                // `--host a,b` do the obvious thing.
                "--host" => hosts.extend(
                    require_value(&mut it, "--host")?
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                ),
                "--days" => {
                    let v = require_value(&mut it, "--days")?;
                    days = v
                        .parse()
                        .with_context(|| format!("--days expects a number of days, got {v:?}"))?;
                }
                "--cert-out" => cert_out = require_value(&mut it, "--cert-out")?,
                "--key-out" => key_out = require_value(&mut it, "--key-out")?,
                "--force" | "-f" => force = true,
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    print_version();
                    std::process::exit(0);
                }
                other => anyhow::bail!("unknown argument for `edgeguard cert`: {other}"),
            }
        }
        if hosts.is_empty() {
            hosts = selfsigned::DEFAULT_HOSTS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        return Ok(Cmd::Cert {
            hosts,
            days,
            cert_out,
            key_out,
            force,
        });
    }

    // `init`: scaffold a starter config (+ Dockerfile). Refuses to clobber an existing
    // edgeguard.toml unless `--force`.
    if argv.first().map(String::as_str) == Some("init") {
        let mut force = false;
        for arg in argv.iter().skip(1) {
            match arg.as_str() {
                "--force" | "-f" => force = true,
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    print_version();
                    std::process::exit(0);
                }
                other => anyhow::bail!("unknown argument for `edgeguard init`: {other}"),
            }
        }
        return Ok(Cmd::Init { force });
    }

    let mut hash = false;
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--wrap" => wrap = Some(require_value(&mut it, "--wrap")?),
            "--config" => config = Some(require_value(&mut it, "--config")?),
            "--hash" => hash = true,
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                print_version();
                std::process::exit(0);
            }
            // This catch-all used to be `_ => {}`, which meant every unrecognised argument was
            // discarded in silence. `edgeguard --version` started a proxy instead of printing a
            // version, and a typo such as `--wrpa "npm start"` started an unwrapped, unconfigured
            // proxy that looked healthy. Fail loudly: a front door that ignores its instructions
            // is worse than one that refuses to open.
            other => anyhow::bail!("unknown argument: {other} (run `edgeguard --help` for usage)"),
        }
    }
    Ok(if hash {
        Cmd::Hash
    } else {
        Cmd::Serve { wrap, config }
    })
}

/// Pull the value that must follow a flag (e.g. the `<path>` in `--config <path>`), erroring if
/// the flag was the last token rather than silently keeping the default. Generic over the arg
/// iterator so the `generate` and serve parsers share it.
fn require_value<'a, I: Iterator<Item = &'a String>>(it: &mut I, flag: &str) -> Result<String> {
    it.next()
        .cloned()
        .with_context(|| format!("{flag} requires a value"))
}

/// `edgeguard --version`. Read from the crate manifest at compile time, so the binary and the
/// image tag cannot disagree about what they are. There was no way to ask a published image its
/// version before 0.3.1 — `--version` fell through to the catch-all below and started a proxy.
fn print_version() {
    println!("edgeguard {}", env!("CARGO_PKG_VERSION"));
}

fn print_help() {
    eprintln!(
        "edgeguard [--wrap \"<start command>\"] [--config <path>]\n\
         edgeguard init [--force]               # scaffold edgeguard.toml + a wrap-your-app Dockerfile\n\
         edgeguard doctor [--config <path>]     # validate the config and warn on foot-guns\n\
         edgeguard check <url> [--json] [--fail-on high|medium|low|info|never] [--timeout <s>]\n\
         \x20        [--public-only] [--http-port <n>] [--ca <pem>]\n\
         \x20                                    # grade what a running site serves (passive; exit 1 on --fail-on)\n\
         edgeguard cert [--host <h>]... [--days <n>] [--cert-out <p>] [--key-out <p>] [--force]\n\
         \x20                                    # write a self-signed certificate + key (dev/internal use)\n\
         edgeguard --hash                       # read a password on stdin, print an argon2 hash\n\
         edgeguard connect --edge <host:port> --upstream <http://app> --cert <p> --key <p> --ca <p>\n\
         \x20        [--server-name <name>]          # dial out to an edge's [connect] port and serve the app (experimental)\n\
         edgeguard egress import <squid.conf> [--partial] [-o <path>]\n\
         \x20                                    # a Squid config as an [egress] section (exit 1 on lines it cannot map)\n\
         edgeguard --version                    # print the version and exit\n\
         edgeguard generate [--target <t>] [--config <path>] [--out <path>]\n\
         \x20                                    # emit static-host / edge config from [headers]\n\
         \x20  targets: _headers (Netlify/CF Pages), vercel, vercel-middleware, netlify-edge\n\
         env: PORT, APP_PORT, ADMIN_PORT, REDIRECT_PORT, UPSTREAM, WRAP_CMD, EDGEGUARD_CONFIG,\n\
         \x20    EDGEGUARD_JWT_SECRET, EDGEGUARD_API_KEYS, EDGEGUARD_NAMED_API_KEYS"
    );
}

/// Look at a running site and grade it (the `check` subcommand). A standalone utility like
/// `doctor`: no config, no logging, no listener.
///
/// Exit codes: `0` nothing failed at or above `--fail-on`; `1` something did; `2` the URL could
/// not be checked at all (it is not a URL, it carries credentials, or `--ca` could not be read).
async fn run_check(args: CheckArgs) -> Result<()> {
    use edgeguard::frontdoor::{self, Options, SystemResolver};

    let mut opts = Options::new(Arc::new(SystemResolver {
        public_only: args.public_only,
    }));
    opts.timeout = Duration::from_secs(args.timeout_secs);
    opts.http_port = args.http_port;
    if let Some(ca) = &args.ca {
        match frontdoor::load_extra_roots(ca) {
            Ok(roots) => opts.extra_roots = roots,
            Err(e) => {
                eprintln!("edgeguard check: --ca: {e:#}");
                std::process::exit(2);
            }
        }
    }
    let report = match frontdoor::check(&args.target, &opts).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("edgeguard check: {e}");
            std::process::exit(2);
        }
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.render_text());
    }
    if args.fail_on.is_some_and(|t| report.fails_at(t)) {
        std::process::exit(1);
    }
    Ok(())
}

/// Render and emit static-host / edge config for the `[headers]` policy (the `generate`
/// subcommand). Like `--hash`, this is a standalone utility: no logging, no listener.
fn run_generate(config: Option<String>, target: &str, out: Option<String>) -> Result<()> {
    let cfg = Config::load(config.as_deref())?;
    let target = Target::parse(target)?;
    let content = generate(&cfg, target);
    match out {
        Some(path) => {
            std::fs::write(&path, &content).with_context(|| format!("writing {path}"))?;
            eprintln!("wrote {} ({} target)", path, target.filename());
        }
        None => print!("{content}"),
    }
    Ok(())
}

/// Write a self-signed certificate + key (the `cert` subcommand). Like `--hash` and `generate`,
/// a standalone utility: no logging setup, no listener, no config file needed.
fn run_cert(hosts: &[String], days: u32, cert_out: &str, key_out: &str, force: bool) -> Result<()> {
    // Overwriting a certificate is not recoverable — the previous key is gone, and anything that
    // pinned or trusted it breaks — so refuse unless the operator said so, matching `init`.
    if !force {
        for path in [cert_out, key_out] {
            anyhow::ensure!(
                !selfsigned::path_present(path),
                "{path} already exists (pass --force to overwrite it)"
            );
        }
    }
    selfsigned::write_to(hosts, days, cert_out, key_out)?;
    eprintln!(
        "wrote {cert_out} and {key_out} ({}, {days} days)",
        hosts.join(", ")
    );
    eprintln!(
        "This certificate is self-signed: it encrypts traffic but proves no identity, so \
         browsers will warn and strict clients will refuse it. Trust it explicitly \
         (curl --cacert {cert_out}) for local/internal use, or use [tls.acme] for a publicly \
         trusted certificate."
    );
    eprintln!("Point [tls] at it:\n  [tls]\n  enabled   = true\n  cert_path = \"{cert_out}\"\n  key_path  = \"{key_out}\"");
    Ok(())
}

/// `edgeguard egress import`: a Squid config as an `[egress]` section, on stdout or in `out`.
/// The notes and the lines not carried go to stderr (and into the file's opening comment).
///
/// Exit codes: `0` written; `1` a line could not be mapped (without `--partial`; nothing is
/// written) or the rules do not reduce to an allow-list (never written); `2` a file could not be
/// read, or an include cycled or went too deep.
fn run_egress_import(path: &str, partial: bool, out: Option<&str>) -> Result<()> {
    use edgeguard::egress::squid_import::{import, Refused};

    let imported = match import(std::path::Path::new(path)) {
        Ok(i) => i,
        Err(e) => {
            if let Some(refused) = e.downcast_ref::<Refused>() {
                eprintln!("edgeguard egress import: {refused}");
                std::process::exit(1);
            }
            eprintln!("edgeguard egress import: {e:#}");
            std::process::exit(2);
        }
    };
    for n in &imported.notes {
        eprintln!("note: {n}");
    }
    for u in &imported.unmapped {
        eprintln!("not carried: {u}");
    }
    if !imported.unmapped.is_empty() && !partial {
        eprintln!(
            "edgeguard egress import: {} line(s) above cannot be mapped to [egress], so nothing \
             was written; --partial writes what maps",
            imported.unmapped.len()
        );
        std::process::exit(1);
    }
    match out {
        Some(file) => {
            std::fs::write(file, &imported.toml).with_context(|| format!("writing {file}"))?;
            eprintln!("wrote {file}");
        }
        None => print!("{}", imported.toml),
    }
    Ok(())
}

/// Read a password from stdin and print its Argon2id PHC hash. Reading from stdin (not
/// argv) keeps the secret out of the process list; pipe it with `echo -n 'pw' | ...`.
fn run_hash() -> Result<()> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        eprint!("Password to hash: ");
    }
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("reading password from stdin")?;
    let password = input.trim_end_matches(['\n', '\r']);
    if password.is_empty() {
        anyhow::bail!("no password supplied on stdin");
    }
    println!("{}", hash_password(password)?);
    Ok(())
}

/// `edgeguard doctor`: load + validate the config and print advisory findings. Reuses the exact
/// load + `build_runtime` paths the proxy uses (so it can't drift from real startup behavior),
/// then layers the [`doctor`] lints on top. Exits non-zero if anything is a hard error, so it
/// can gate a deploy in CI.
fn run_doctor(config: Option<String>) -> Result<()> {
    use doctor::Level;

    let cfg = match Config::load(config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "✗ [error] config failed to load: {}",
                edgeguard::redact::userinfo(&format!("{e:#}"))
            );
            std::process::exit(1);
        }
    };
    // Everything printed below names configured URLs without their credentials.
    let shown = |text: String| edgeguard::redact::userinfo(&text).into_owned();

    let findings = doctor::lint(&cfg);
    // Hard validation: the same startup sequence the proxy runs. `build_state` does
    // `CpClient::from_cfg` (managed mode) before `build_runtime`, so a broken `[control_plane]`
    // would pass `doctor` if we only built the runtime — validate both, mirroring real boot.
    let cp_err = cp::CpClient::from_cfg(&cfg.control_plane).err();
    let build_err = build_runtime(Arc::new(cfg)).err();

    let mut errors = 0usize;
    let mut warns = 0usize;
    for f in &findings {
        match f.level {
            Level::Error => errors += 1,
            Level::Warn => warns += 1,
            Level::Info => {}
        }
        println!(
            "{} [{}] {}",
            f.level.glyph(),
            f.level.label(),
            shown(f.message.clone())
        );
    }
    if let Some(e) = &cp_err {
        errors += 1;
        println!(
            "✗ [error] control-plane config does not build: {}",
            shown(format!("{e:#}"))
        );
    }
    if let Some(e) = &build_err {
        errors += 1;
        println!(
            "✗ [error] config does not build: {}",
            shown(format!("{e:#}"))
        );
    }

    // Only claim a clean bill of health when there was genuinely nothing to report — info-level
    // findings (e.g. "TLS disabled") are still output above, so they must suppress the banner.
    if findings.is_empty() && cp_err.is_none() && build_err.is_none() {
        println!("✓ no issues found");
    }
    println!("\n{errors} error(s), {warns} warning(s)");
    if errors > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// `edgeguard init`: scaffold a starter `edgeguard.toml` and a wrap-your-app
/// `Dockerfile.edgeguard`, tailored to the runtime detected from the working directory. Refuses
/// to overwrite either file unless `--force`, so re-running it never silently clobbers edits.
fn run_init(force: bool) -> Result<()> {
    let mut entries = Vec::new();
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            entries.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    let runtime = scaffold::Runtime::detect(&entries);

    // Refuse to clobber existing files — re-running `init` must never silently overwrite edits.
    // This is an expected user condition, not a crash, so exit cleanly (no error backtrace).
    if !force {
        for path in ["edgeguard.toml", "Dockerfile.edgeguard"] {
            if std::path::Path::new(path).exists() {
                eprintln!(
                    "{path} already exists; re-run `edgeguard init --force` to overwrite it."
                );
                std::process::exit(1);
            }
        }
    }

    std::fs::write("edgeguard.toml", scaffold::EDGEGUARD_TOML).context("writing edgeguard.toml")?;
    std::fs::write("Dockerfile.edgeguard", scaffold::dockerfile(runtime))
        .context("writing Dockerfile.edgeguard")?;

    eprintln!("Detected runtime: {}", runtime.label());
    eprintln!("Wrote edgeguard.toml and Dockerfile.edgeguard.\n");
    eprint!("{}", scaffold::next_steps(runtime));
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    // A startup error can quote a configured URL (an upstream, a Redis or collector URL, a proxy);
    // its credentials never reach the terminal or the container log.
    run()
        .await
        .map_err(|e| anyhow::anyhow!("{}", edgeguard::redact::display(&e)))
}

async fn run() -> Result<()> {
    // `--hash` and `generate` are standalone utilities: no logging setup, no listener. `serve`
    // (the default) falls through to the proxy bootstrap below.
    let cmd = parse_args()?;
    // reqwest has no crypto provider of its own: it takes the process default, and panics with
    // none installed. `serve` installs it from the config, below; every other command, here.
    if !matches!(cmd, Cmd::Serve { .. }) {
        tls::init_crypto();
    }
    let (wrap, config) = match cmd {
        Cmd::Hash => return run_hash(),
        Cmd::Generate {
            config,
            target,
            out,
        } => return run_generate(config, &target, out),
        Cmd::Doctor { config } => return run_doctor(config),
        Cmd::Check(args) => return run_check(args).await,
        Cmd::Init { force } => return run_init(force),
        Cmd::Cert {
            hosts,
            days,
            cert_out,
            key_out,
            force,
        } => return run_cert(&hosts, days, &cert_out, &key_out, force),
        Cmd::Connect(opts) => return run_connect(opts).await,
        Cmd::EgressImport { path, partial, out } => {
            return run_egress_import(&path, partial, out.as_deref())
        }
        Cmd::Serve { wrap, config } => (wrap, config),
    };

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // The file as it is about to be read, for the hot-reload watcher's baseline (see reload::watch).
    let loaded = config
        .as_deref()
        .map(|p| reload::Snapshot::of(std::path::Path::new(p)));
    let cfg = Arc::new(Config::load(config.as_deref())?);
    // Before any client is built: every outbound client without a rustls config of its own
    // (reqwest's, redis's) takes this default, so they all offer what `[upstream_tls]
    // post_quantum` says. `Config::load` has checked the value.
    let outbound_pq = cfg.upstream_tls.post_quantum_mode()?;
    if !tls::init_crypto_for(outbound_pq) {
        warn!(
            post_quantum = outbound_pq.as_str(),
            "a crypto provider was installed before the config was read: the outbound clients \
             that use the process default do not follow upstream_tls.post_quantum"
        );
    }
    for key in &cfg.unknown_keys {
        warn!("{key}: it is ignored, so its setting keeps the default");
    }
    // Listener settings are read once, here, so a bad duration or PROXY protocol trust list fails
    // before anything starts.
    let serve_opts = serve::ServeOpts::from_cfg(&cfg.server)?;
    if serve_opts.proxy_protocol.is_some() {
        info!(trusted = ?cfg.server.proxy_protocol_trusted, "reading PROXY protocol headers on the public and redirect listeners, and as optional on the admin listener");
    }
    // Managed mode: the CRLs the control plane last gave this edge, kept beside the policy cache,
    // are restored before any client-certificate verifier is built from them, so a restart while
    // the control plane is unreachable keeps its revocations.
    let crl_cache = edgeguard::pushed_crls::Cache::from_cfg(&cfg.control_plane);
    if let Some(cache) = &crl_cache {
        match cache.load() {
            Ok(Some(set)) => {
                info!(path = %cache.path(), crls = set.crls.len(), "restored the control plane's CRLs from disk");
                edgeguard::pushed_crls::PushedCrls::global().replace(set);
            }
            Ok(None) => {}
            Err(e) => {
                warn!(error = format!("{e:#}"), path = %cache.path(), "ignoring the kept CRL set")
            }
        }
    }
    // Likewise the client-certificate verifier: a CA bundle or CRL that does not load, or client
    // authentication asked for without TLS, fails here.
    let client_auth = client_auth::ClientAuth::from_cfg(&cfg.tls)?;

    // Shutdown runs in two phases. `shutdown` flips on the signal: the public listeners stop
    // taking new work and drain, and the background loops stop (flushing what they hold). `stop`
    // flips once the public listener has drained: only then are the wrapped app, the admin
    // listener and the usage reporter stopped, so a request still in flight can reach the app,
    // `/ready` keeps answering `503` for the whole drain, and what the drain serves is reported.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);
    // The access-log shipper stops later still, once the public and egress listeners have
    // drained: the drain writes records too (an egress tunnel closed by it, `end: "shutdown"`),
    // and a shipper gone by then would drop them, counted as queue-full.
    let (ship_stop_tx, ship_stop_rx) = watch::channel(false);

    // Start the wrapped app (co-process mode) if requested.
    let supervisor_task = wrap.clone().map(|cmd| {
        let app_port = cfg.server.app_port;
        let rx = stop_rx.clone();
        tokio::spawn(async move {
            supervisor::run(cmd, app_port, rx).await;
        })
    });

    // Best-effort readiness wait, but only when the upstream is local (a wrapped child or one
    // derived from APP_PORT). For an external UPSTREAM there's no local port to wait on, and with
    // a `/` route (a pool, say) the default upstream takes no requests at all.
    let root_route = cfg.upstreams.iter().any(|u| u.path == "/");
    if wrap.is_some() || (cfg.server.upstream.is_empty() && !root_route) {
        wait_for_upstream(cfg.server.app_port, Duration::from_secs(30)).await;
    }

    // Every client certificate this edge presents — to upstreams, the control plane, collectors,
    // the JWKS endpoint — is watched and re-read like the listener's own, and warned about as it
    // nears expiry: each file pair once, from the moment the first client loads it, including
    // clients a reload builds later.
    {
        let tls = cfg.tls.clone();
        let rx = shutdown_rx.clone();
        let runtime = tokio::runtime::Handle::current();
        edgeguard::outbound::watch_identities(move |store| {
            watch_client_identity(store, &tls, &rx, &runtime)
        });
    }

    if !cfg.outbound.is_empty() {
        let o = &cfg.outbound;
        let used_by: Vec<String> = edgeguard::outbound::inheritors(&cfg)
            .into_iter()
            .map(|(section, keys)| format!("{section} ({})", keys.join(", ")))
            .collect();
        info!(
            extra_ca_path = %o.extra_ca_path,
            client_cert_path = %o.client_cert_path,
            proxy = %edgeguard::outbound::redact_proxy(&o.proxy),
            used_by = ?used_by,
            "[outbound] defaults for the edge's own clients"
        );
    }
    let state = build_state(cfg.clone())?;
    // Connectors (`[connect]`, experimental): bound here, so a port in use or a certificate that
    // does not load stops startup rather than leaving every connector:// target unreachable.
    if let Some(settings) = edgeguard::connect::Settings::from_cfg(&cfg.connect)? {
        let listener = edgeguard::connect::Listener::bind(settings).await?;
        // Until the public listener has drained, so a request in flight to a connector finishes.
        tokio::spawn(listener.run(Arc::clone(&state.connectors), stop_rx.clone()));
    }
    // This is the registry `/__edgeguard/metrics` and `/__edgeguard/tls` serve: it reports the
    // process's client certificates.
    state.metrics.report_client_certs();
    // `[trusted_client_cert_header]` with `ca_path`: its CA bundle and CRLs reload like the
    // listener's, so a revocation applies without a restart.
    if let Some(verifier) = state.client_cert_header.as_ref().and_then(|h| h.verifier()) {
        tokio::spawn(client_auth::watch(
            Arc::clone(verifier),
            shutdown_rx.clone(),
        ));
    }
    let header_verifies = state
        .client_cert_header
        .as_ref()
        .and_then(|h| h.verifier())
        .is_some();
    if let Some(header) = &state.client_cert_header {
        info!(header = %header.name(), trusted_proxies = ?header.trusted_proxies(), trusted_proxy_names = ?header.trusted_proxy_names(), verify = header.verifier().is_some(), "reading client certificates from a load balancer header");
    }
    // The one place the runtime is rebuilt from: the config file and, in managed mode, the
    // control-plane policy on top. The reload watcher and the policy poller both go through it.
    let policy = edgeguard::policy::Policy::new(
        cfg.clone(),
        state.runtime.clone(),
        state.policy_pending.clone(),
    )?;
    // Managed mode: start on the last policy the control plane gave this edge, if one was kept,
    // so a restart while the control plane is unreachable does not fall back to the file alone.
    // Done before the listener binds, so no request is served under the file's policy first.
    let cached_policy = policy.restore_cached();
    if let (Some(client), Some(cached)) = (&state.cp, &cached_policy) {
        client.set_cached_policy_etag(&cached.etag);
    }
    if policy.pending() {
        warn!("control_plane.boot_without_policy = \"refuse\" and no cached policy: answering 503 until the control plane provides one");
    }
    if state.runtime.load().forwarders.trusts_any_peer() {
        warn!("{}", edgeguard::proxy::Forwarders::TRUSTS_ANY_PEER);
    }
    if let Some(open) = edgeguard::doctor::open_ops_endpoints(&cfg) {
        warn!("{open}");
    }
    // Upstream pools: their active health checks, for whichever runtime is current.
    for pool in state.runtime.load().pools().filter(|p| p.is_pool()) {
        let tier = |backup: bool| -> Vec<String> {
            pool.targets
                .iter()
                .filter(|t| t.backup == backup)
                .map(|t| match t.weight {
                    1 => t.label.clone(),
                    w => format!("{} (weight {w})", t.label),
                })
                .collect()
        };
        info!(route = %pool.route, targets = ?tier(false), backup = ?tier(true), balance = ?pool.balance, hash_on = ?pool.hash_on.as_ref().map(|h| h.label()), sticky_cookie = ?pool.sticky_cookie_name(), health_check = ?pool.health_check.as_ref().map(|h| h.label()), "upstream pool");
    }
    edgeguard::pool::spawn_health_checks(&state, shutdown_rx.clone());
    // Clones for the managed-mode background loops (grabbed before `state` is moved into the router).
    let cp_client = state.cp.clone();
    // The ACME order below runs before the managed-mode loops take ownership of `cp_client`, and it
    // needs the same client: in managed mode the CA's SHARED rate limits are held by the control
    // plane, not by this box's local ledger. See `acme::check_budget`.
    let acme_cp = state.cp.clone();
    let cp_metrics = state.metrics.clone();
    // Also grabbed here, before `state` moves into the router below: the access-log shipper is
    // installed on the same registry the response path already holds.
    let log_metrics = state.metrics.clone();
    // The TLS branch below installs the live certificate store on the same registry, so its
    // series render with the rest and `/__edgeguard/tls` can reach it.
    let tls_metrics = state.metrics.clone();
    let cp_quota = state.quota.clone();
    let csp_sink = state.csp.clone();
    // Flipped by the signal handler below, so `/ready` fails from the first moment of shutdown.
    let draining = state.draining.clone();
    let listener_metrics = state.metrics.clone();

    // Hard quota needs the managed-mode client to poll verdicts; without it the gate would stay
    // permissive forever. Fail fast rather than silently not enforcing a configured cap.
    anyhow::ensure!(
        !(cfg.control_plane.enforce_quota && cp_client.is_none()),
        "control_plane.enforce_quota requires control_plane.enabled = true (with url/tenant_id/edge_token)"
    );

    // Egress mode (`[egress]`, experimental): the forward proxy on a listener of its own, through
    // the same accept loop, so the header-read timeout, the connection cap and PROXY protocol
    // apply as on the public port, and it stops accepting with it on shutdown (joined after the
    // public drain, below). An open tunnel is detached from the accept loop, and the accept loop
    // stops waiting for a request at `drain_timeout` without stopping it, so `egress::serve`
    // counts every request until its record is written, waits within the same `drain_timeout`,
    // then cuts the rest and waits a short grace for their records (I4).
    // Bound here, so a port in use stops startup.
    let egress_task = if let Some(egress) = state.runtime.load().egress.clone() {
        let listener = TcpListener::bind(egress.listen)
            .await
            .with_context(|| format!("binding the egress listener on {}", egress.listen))?;
        let opts = serve_opts
            .clone()
            .with_stats(state.metrics.listener_stats("egress"));
        let rx = shutdown_rx.clone();
        warn!(
            listen = %egress.listen,
            public_only = egress.public_only,
            parent = egress.parent.as_ref().map(|p| p.shown()),
            "egress mode is on (experimental): CONNECT and absolute-form http:// to the \
             destinations in [egress] allow"
        );
        let state = state.clone();
        Some(tokio::spawn(async move {
            let resolver = Arc::new(edgeguard::egress::SystemResolver);
            if let Err(e) = edgeguard::egress::serve(listener, state, resolver, opts, rx).await {
                warn!(error = %e, "egress listener stopped");
            }
        }))
    } else {
        None
    };

    // Optional private admin listener: when `server.admin_port` is set, the internal ops
    // endpoints (health/readiness/metrics) move to a separate plain-HTTP listener so they
    // aren't exposed on the public port; the public port then serves only the proxy (plus the
    // browser-facing CSP sink). See the README "Public/private split" section.
    let app = if cfg.server.admin_port != 0 {
        let ip: IpAddr =
            cfg.server.admin_addr.parse().with_context(|| {
                format!("invalid server.admin_addr {:?}", cfg.server.admin_addr)
            })?;
        let admin_addr = SocketAddr::new(ip, cfg.server.admin_port);
        let admin_listener = TcpListener::bind(admin_addr)
            .await
            .with_context(|| format!("binding admin listener on {admin_addr}"))?;
        let admin_app = build_admin_router(state.clone());
        // Stopped after the public drain (on `stop`, not `shutdown`), so probes and scrapes see
        // the drain. No connection cap and no drain delay, and PROXY protocol headers read as
        // optional, so a balancer's health check (an NLB's brings a `LOCAL` header) is answered
        // beside direct probes and scrapes: see `ServeOpts::for_admin`.
        let admin_opts = serve_opts
            .for_admin()
            .with_stats(state.metrics.listener_stats("admin"));
        let admin_rx = stop_rx.clone();
        info!(listen = %admin_addr, "EdgeGuard admin endpoints listening (health/ready/metrics)");
        tokio::spawn(async move {
            if let Err(e) =
                serve::serve(admin_listener, None, admin_app, admin_opts, admin_rx).await
            {
                warn!(error = %e, "admin listener stopped");
            }
        });
        build_public_router(state)
    } else {
        build_router(state)
    };

    // Config hot-reload: watch the config file (if one was given) and swap policy in place.
    if let (Some(path), Some(loaded)) = (config.clone(), loaded) {
        let policy = Arc::clone(&policy);
        tokio::spawn(async move {
            if let Err(e) = reload::watch(PathBuf::from(path), policy, loaded).await {
                warn!(
                    error = edgeguard::redact::display(&e),
                    "config watcher stopped"
                );
            }
        });
    }

    // Access-log shipping: stream the structured request log to a collector.
    //
    // Started independently of managed mode on purpose. Centralized logs are useful to an operator
    // running one edge with no control plane at all, and coupling the two would mean a self-hosted
    // user could not have logs without also enrolling in a hosted control plane.
    let mut ship_task = None;
    if cfg.log.ship.enabled {
        // The same identity the fleet registry uses, so a log line and a fleet row can be joined by
        // `edge_id`. Two different identifiers for one process would make that join impossible
        // exactly when someone is trying to correlate a bad edge's logs with its version.
        let edge_id = if cfg.control_plane.edge_id.trim().is_empty() {
            std::env::var("HOSTNAME")
                .ok()
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| format!("edge-{}", std::process::id()))
        } else {
            cfg.control_plane.edge_id.trim().to_string()
        };
        match logship::spawn_joinable(&cfg.log.ship, edge_id, ship_stop_rx).context("[log.ship]")? {
            Some((shipper, task)) => {
                log_metrics.set_log_shipper(shipper);
                ship_task = Some(task);
            }
            None => warn!("[log.ship] is enabled but produced no shipper; check log.ship.url"),
        }
    }

    // Request tracing: one OTLP SERVER span per proxied request, batched off-box.
    //
    // Independent of managed mode and of `[llm.telemetry]`, deliberately. A plain reverse-proxy
    // install — the majority — emitted no traces at all, because the only span this proxy produced
    // was the LLM client span.
    if cfg.tracing.enabled {
        match telemetry::spawn_span_shipper(&cfg.tracing, shutdown_rx.clone())
            .context("[tracing]")?
        {
            Some(shipper) => {
                log_metrics.set_span_shipper(shipper);
            }
            None => warn!("[tracing] is enabled but produced no shipper; check tracing.endpoint"),
        }
    }

    // OTLP metrics: the Prometheus registry, pushed to a collector on an interval.
    if cfg.metrics.otlp.enabled
        && otlp_metrics::spawn_exporter(&cfg.metrics.otlp, log_metrics.clone(), shutdown_rx.clone())
            .context("[metrics.otlp]")?
            .is_none()
    {
        warn!("[metrics.otlp] is enabled but no exporter started; check metrics.otlp.endpoint");
    }

    // Managed mode: poll the control plane for policy (hot-reloading it) and report usage deltas.
    // The usage reporter, awaited at exit: its last act is to keep or send the unsent usage.
    let mut report_task = None;
    if let Some(cp_client) = cp_client {
        let poll = parse_duration(&cfg.control_plane.poll_interval).unwrap_or_else(|e| {
            warn!(error = %e, interval = %cfg.control_plane.poll_interval, "invalid poll_interval; using 30s");
            Duration::from_secs(30)
        });
        let report = parse_duration(&cfg.control_plane.report_interval).unwrap_or_else(|e| {
            warn!(error = %e, interval = %cfg.control_plane.report_interval, "invalid report_interval; using 60s");
            Duration::from_secs(60)
        });
        let poll_rx = shutdown_rx.clone();
        let poller = cp_client.clone();
        let policy = Arc::clone(&policy);
        let etag = cached_policy.map(|c| c.etag);
        tokio::spawn(async move { cp::poll_loop(poller, policy, poll, etag, poll_rx).await });
        // CRLs from the control plane, on the policy's interval, when this edge verifies client
        // certificates at all: on its listener, or in a load balancer's header.
        if client_auth.is_some() || header_verifies {
            tokio::spawn(cp::crl_poll_loop(
                cp_client.clone(),
                edgeguard::pushed_crls::PushedCrls::global(),
                crl_cache,
                poll,
                shutdown_rx.clone(),
            ));
        }
        // Quota enforcement poller (opt-in): publishes the edge's quota verdict to the shared
        // QuotaState the proxy hard-stops on.
        if cfg.control_plane.enforce_quota {
            let quota_interval = parse_duration(&cfg.control_plane.quota_poll_interval)
                .unwrap_or_else(|e| {
                    warn!(error = %e, interval = %cfg.control_plane.quota_poll_interval, "invalid quota_poll_interval; using 30s");
                    Duration::from_secs(30)
                });
            let quota_rx = shutdown_rx.clone();
            let quota_client = cp_client.clone();
            tokio::spawn(async move {
                cp::quota_loop(quota_client, cp_quota, quota_interval, quota_rx).await
            });
        }
        // Folded CSP reports (crate::csp_sink): one request per distinct pair per interval.
        let csp_rx = shutdown_rx.clone();
        let (csp_client, csp_metrics) = (cp_client.clone(), cp_metrics.clone());
        tokio::spawn(
            async move { cp::csp_flush_loop(csp_client, csp_sink, csp_metrics, csp_rx).await },
        );
        // Stopped with the second phase, once the public listener has drained: a request
        // answered during the drain is counted after the signal, and is in the last report (or
        // on disk) like any other.
        let report_rx = stop_rx.clone();
        report_task = Some(tokio::spawn(async move {
            cp::report_loop(cp_client, cp_metrics, report, report_rx).await
        }));
    }

    // A single task starts the shutdown on Ctrl-C/SIGTERM: readiness fails first, then the public
    // listeners drain and the background loops stop. See `stop` above for the second phase.
    tokio::spawn(async move {
        wait_for_signal().await;
        info!("shutdown signal received; draining");
        draining.store(true, std::sync::atomic::Ordering::Release);
        let _ = shutdown_tx.send(true);
    });

    let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, cfg.server.port));

    if cfg.tls.enabled {
        // Fail on a bad `redirect_status` here, before anything binds. The check also lives in
        // `serve_redirect`, but that runs inside a spawned task whose error only warns — the
        // listener would then be closed with the proxy still serving HTTPS, so a bare hostname
        // got "connection refused" from a config mistake that should not have started at all.
        if cfg.tls.redirect_port != 0 {
            tls::parse_redirect_status(cfg.tls.redirect_status)?;
        }
        // ACME runs FIRST. It must: both paths write to the same cert_path, and the ACME branch
        // below skips issuance when a certificate is already there — so generating a self-signed
        // one first would make it silently win over the publicly trusted certificate the
        // operator actually asked for, on the public domain where that matters most. Ordering it
        // this way keeps `self_signed` the floor it is documented to be ("never fail to start
        // for want of a certificate"): after a successful order `ensure` finds the file and does
        // nothing, and a failed order propagates below rather than falling back to an untrusted
        // certificate on a public name.
        if cfg.tls.acme.enabled {
            // The account key and the issued key are written 0600; one left readable by others
            // (eggrd 0.7 wrote the account 0644) is made private before anything reads it.
            acme::tighten_cached_secrets(&cfg.tls.acme, &cfg.tls);
            // Build the ACME client once now, so a CA bundle, certificate or proxy that will not
            // load fails startup — not the renewal two months from now, with a certificate on disk
            // that skipped issuance today.
            acme::http_client(&cfg.tls.acme)?;
            let settings = edgeguard::outbound::Settings::of(
                &cfg.tls.acme.outbound,
                &cfg.tls.acme.directory_url,
            );
            info!(
                directory = %edgeguard::redact::userinfo(&cfg.tls.acme.directory_url),
                trust = settings.trust.label_for(edgeguard::outbound::PublicRoots::System),
                client_cert = settings.identity.is_some(),
                proxy = %edgeguard::outbound::redact_proxy(settings.proxy.0),
                "ACME client"
            );
            // Only order a certificate when one isn't already on disk; re-ordering on every
            // boot would burn ACME issuance rate limits. Renewal before expiry is the job of
            // `certstore::maintain`, started once the listener's certificate is loaded.
            // BOTH files, not just the certificate. A cert without its key is not a usable
            // pair: skipping issuance there used to hand the half-pair to `selfsigned::ensure`
            // below, which regenerates both — quietly serving a self-signed certificate on the
            // domain ACME was configured for. Missing either file means order one.
            if selfsigned::path_present(&cfg.tls.cert_path)
                && selfsigned::path_present(&cfg.tls.key_path)
            {
                info!(cert = %cfg.tls.cert_path, "ACME: using existing certificate (skipping issuance)");
            } else {
                match acme::obtain_certificate(&cfg.tls.acme, &cfg.tls, acme_cp.as_deref())
                    .await
                    .context("ACME certificate provisioning")?
                {
                    acme::Issuance::Issued => {}
                    // The budget refused, so no order was sent and no certificate arrived. Falling
                    // through to `selfsigned::ensure` below would put an untrusted certificate on
                    // the public domain ACME was configured for — the exact substitution the
                    // ordering above exists to prevent, and every browser reaching this edge would
                    // see an interstitial.
                    //
                    // There is nothing on disk (the branch above already established that), so
                    // there is also nothing to keep serving. Refusing to start is the honest
                    // outcome: it is loud, it names the bucket and the retry instant, and it leaves
                    // the previous replica serving in any rollout that has one.
                    // Not a rate limit at all: the control plane answered and refused this edge.
                    acme::Issuance::Deferred {
                        source: acme::DeferSource::Refused,
                        key,
                        ..
                    } => {
                        anyhow::bail!(
                            "the control plane refused this edge a fleet ACME lease ({key}) and no \
                             certificate is on disk. Refusing to start rather than ordering one \
                             outside the fleet's books, or serving a self-signed certificate on \
                             {:?}. Check [control_plane] edge_token (revoked, or for another app) \
                             and, if this edge's app requires one, its client certificate.",
                            cfg.tls.acme.domains,
                        );
                    }
                    acme::Issuance::Deferred {
                        bucket,
                        key,
                        retry_at_unix,
                        source,
                    } => {
                        // `source` decides what the operator should do, so it leads the message. A
                        // FLEET refusal means another edge under the same key spent the allowance
                        // and nothing about this box will change that; a LOCAL one usually means
                        // this box's certificate cache is not durable, which is fixable here.
                        anyhow::bail!(
                            "ACME issuance is rate-limited by the {} budget ({} limit{}) and no \
                             certificate is on disk; it next admits at unix {}. Refusing to start \
                             rather than serving a self-signed certificate on {:?}. {}",
                            source.label(),
                            bucket,
                            if key.is_empty() {
                                String::new()
                            } else {
                                format!(" for {key:?}")
                            },
                            retry_at_unix,
                            cfg.tls.acme.domains,
                            match source {
                                acme::DeferSource::Fleet =>
                                    "Another edge under the same key has spent the fleet's \
                                     allowance; check GET /v3/acme/budget on the control plane.",
                                acme::DeferSource::Local =>
                                    "Restore the certificate cache from a durable volume, or wait.",
                                acme::DeferSource::Refused => unreachable!("handled above"),
                            }
                        );
                    }
                }
            }
        }
        if cfg.tls.self_signed {
            selfsigned::ensure(
                &cfg.tls.self_signed_host_list(),
                cfg.tls.self_signed_days,
                &cfg.tls.cert_path,
                &cfg.tls.key_path,
            )
            .context("generating a self-signed certificate")?;
        }
        let cert_store = certstore::CertStore::load(
            &cfg.tls.cert_path,
            &cfg.tls.key_path,
            certstore::CertSource::from_cfg(&cfg.tls),
        )
        .context("loading the TLS certificate (does the key match the certificate?)")?;
        tls_metrics.set_cert_store(Arc::clone(&cert_store));
        // Managed mode: report the served certificate on the usage heartbeat, so the control plane
        // sees edges about to serve an expired certificate and follows renewals of managed ones.
        if let Some(client) = &acme_cp {
            let domains = if cfg.tls.acme.enabled {
                cfg.tls.acme.domains.clone()
            } else {
                Vec::new()
            };
            client.set_cert_store(Arc::clone(&cert_store), domains);
        }
        // Extra pairs served by hostname (`[[tls.certs]]`). Each is its own store: loaded now (a
        // pair that cannot be served fails startup, as the default one does), watched, and checked
        // for expiry below.
        let mut sni_certs = Vec::new();
        for c in &cfg.tls.certs {
            let store =
                certstore::CertStore::load(&c.cert_path, &c.key_path, certstore::CertSource::File)
                    .with_context(|| {
                        format!(
                            "loading [[tls.certs]] {} (does the key match the certificate?)",
                            c.cert_path
                        )
                    })?;
            sni_certs.push(certstore::SniCert {
                hosts: c.hosts.clone(),
                store,
            });
        }
        let resolver: Arc<dyn rustls::server::ResolvesServerCert> = if sni_certs.is_empty() {
            Arc::clone(&cert_store) as _
        } else {
            let resolver = certstore::SniResolver::new(Arc::clone(&cert_store), sni_certs.clone())
                .context("[[tls.certs]]")?;
            info!(certs = ?resolver, "serving certificates by hostname (SNI)");
            tls_metrics.set_sni_certs(sni_certs.clone());
            Arc::new(resolver)
        };
        let server_config = tls::server_config_with_options(
            resolver,
            client_auth.clone(),
            cfg.tls.http2,
            cfg.tls.post_quantum_mode()?,
        )?;
        if let Some(auth) = &client_auth {
            info!(mode = ?auth.mode(), "verifying client certificates (mutual TLS)");
            tokio::spawn(client_auth::watch(Arc::clone(auth), shutdown_rx.clone()));
            tls_metrics.set_client_auth(Arc::clone(auth));
        }
        for c in &sni_certs {
            if cfg.tls.watch {
                let store = Arc::clone(&c.store);
                let rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    if let Err(e) = certstore::watch(store, rx).await {
                        warn!(error = edgeguard::redact::display(&e), "certificate watcher stopped; changes on disk are picked up by the hourly check");
                    }
                });
            }
            // Nothing here renews these (`RenewPlan::None`), but the loop still re-reads them hourly
            // and warns as they near expiry.
            let renewer = certstore::Renewer {
                store: Arc::clone(&c.store),
                plan: certstore::RenewPlan::None,
                tls: cfg.tls.clone(),
                cp: None,
                challenges: None,
            };
            tokio::spawn(certstore::maintain(renewer, shutdown_rx.clone()));
        }

        // While the redirect listener holds the HTTP-01 port, ACME renewals publish their
        // challenge tokens here and that listener answers them (see `tls::redirect_router`).
        let challenges = acme::shared_challenges(cfg.tls.redirect_port);

        if cfg.tls.watch {
            let store = Arc::clone(&cert_store);
            let rx = shutdown_rx.clone();
            tokio::spawn(async move {
                if let Err(e) = certstore::watch(store, rx).await {
                    warn!(error = edgeguard::redact::display(&e), "certificate watcher stopped; changes on disk are picked up by the hourly check");
                }
            });
        }
        // Always running, whatever the source: it is also what warns when a certificate nothing
        // here renews is nearing expiry, and the backstop reload for filesystems without events.
        let renewer = certstore::Renewer {
            store: Arc::clone(&cert_store),
            plan: certstore::RenewPlan::from_cfg(&cfg.tls),
            tls: cfg.tls.clone(),
            cp: acme_cp.clone(),
            challenges: challenges.clone(),
        };
        tokio::spawn(certstore::maintain(renewer, shutdown_rx.clone()));

        // HTTP→HTTPS redirect on a second, plaintext port. Bound after any ACME order above has
        // finished and dropped its own `:80` listener, so the two never contend for the port.
        if cfg.tls.redirect_port != 0 {
            let redirect_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, cfg.tls.redirect_port));
            let redirect_listener = TcpListener::bind(redirect_addr).await.with_context(|| {
                format!(
                    "binding HTTP→HTTPS redirect listener on {redirect_addr}                      (ports below 1024 need privilege or CAP_NET_BIND_SERVICE)"
                )
            })?;
            // The port visitors are sent to, which is not ours behind a balancer on another one.
            let tls_port = cfg.redirect_to_port();
            let status = cfg.tls.redirect_status;
            // `tls.redirect_hosts`, or the names this edge serves. Parsed when the state was
            // built, so this cannot fail today; if it ever does, it stops the edge rather than
            // redirect every name.
            let hosts = tls::RedirectHosts::new(
                &cfg.tls.redirect_hosts,
                edgeguard::hosts::AllowedHosts::parse(&cfg.server.allowed_hosts)?,
            );
            let redirect_opts = serve_opts
                .clone()
                .with_stats(listener_metrics.listener_stats("redirect"));
            let redirect_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                if let Err(e) = tls::serve_redirect(
                    redirect_listener,
                    tls_port,
                    status,
                    hosts,
                    challenges,
                    redirect_opts,
                    redirect_rx,
                )
                .await
                {
                    warn!(error = %e, "HTTP→HTTPS redirect listener stopped");
                }
            });
        }

        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding public TLS listener on {addr}"))?;
        info!(
            // The bound address: with `port = 0`, the port the system chose.
            listen = %listener.local_addr().unwrap_or(addr),
            upstream = %default_upstream(&cfg),
            auth = %cfg.auth.mode,
            rate_limit = cfg.ratelimit.enabled,
            store = %cfg.ratelimit.store,
            waf = %cfg.waf.mode,
            tls = true,
            redirect_port = cfg.tls.redirect_port,
            "EdgeGuard listening (HTTPS)"
        );
        let public_opts = serve_opts.with_stats(listener_metrics.listener_stats("public"));
        serve::serve(
            listener,
            Some(server_config),
            app,
            public_opts,
            shutdown_rx.clone(),
        )
        .await
        .context("TLS server error")?;
    } else {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding public listener on {addr}"))?;
        info!(
            // The bound address: with `port = 0`, the port the system chose.
            listen = %listener.local_addr().unwrap_or(addr),
            upstream = %default_upstream(&cfg),
            auth = %cfg.auth.mode,
            rate_limit = cfg.ratelimit.enabled,
            store = %cfg.ratelimit.store,
            waf = %cfg.waf.mode,
            "EdgeGuard listening"
        );
        let public_opts = serve_opts.with_stats(listener_metrics.listener_stats("public"));
        serve::serve(listener, None, app, public_opts, shutdown_rx.clone())
            .await
            .context("server error")?;
    }

    // The egress listener got the same signal and drains as long at most: wait for it, so its
    // last answers are written before the process exits.
    if let Some(task) = egress_task {
        let _ = task.await;
    }
    // Both listeners have drained, their last records written: the shipper may flush and stop.
    // Waited for at the end, below, beside the wrapped app and the usage report.
    let _ = ship_stop_tx.send(true);

    // The public listener has drained: stop the wrapped app and the admin listener. Wait for the
    // app to exit (the supervisor sends SIGTERM, then SIGKILL after 10s), since returning from
    // here drops it, and dropping it kills it outright.
    let _ = stop_tx.send(true);
    if let Some(task) = supervisor_task {
        if tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .is_err()
        {
            warn!("wrapped app still stopping after 15s; exiting anyway");
        }
    }

    // Stopped with the wrapped app above, the reporter keeps the unsent usage on disk (a report
    // already on its way gets 2 s to be answered; one still unanswered is abandoned and its usage
    // kept with the rest), then tries a last report. Wait for that report, briefly: on a cut network it would wait out the client's
    // timeout, and what it carries is on disk by then.
    if let Some(task) = report_task {
        if tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .is_err()
        {
            warn!("the last usage report is still waiting after 5s; exiting with the usage kept on disk (with control_plane.cache_path)");
        }
    }

    // The shipper's last flush: a batch's POST is bounded (10 s, one retry), but a collector that
    // is down could hold several batches for longer than a stop should take, so bounded here too.
    if let Some(task) = ship_task {
        if tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .is_err()
        {
            warn!(
                "the access-log shipper is still flushing after 10s; exiting with the rest unsent"
            );
        }
    }

    info!("EdgeGuard stopped");
    Ok(())
}

/// Keep a client certificate this edge presents current: watched and re-read on change, so a
/// rotated certificate reaches the next handshake with no restart, and warned about as it nears
/// expiry. Nothing here renews it. Spawned on `runtime`, since a reload may load a new one from
/// any thread.
fn watch_client_identity(
    store: &Arc<certstore::CertStore>,
    tls: &edgeguard::config::TlsCfg,
    shutdown_rx: &watch::Receiver<bool>,
    runtime: &tokio::runtime::Handle,
) {
    let watched = Arc::clone(store);
    let rx = shutdown_rx.clone();
    runtime.spawn(async move {
        if let Err(e) = certstore::watch(watched, rx).await {
            warn!(error = edgeguard::redact::display(&e), "client certificate watcher stopped; changes on disk are picked up by the hourly check");
        }
    });
    let renewer = certstore::Renewer {
        store: Arc::clone(store),
        plan: certstore::RenewPlan::None,
        tls: tls.clone(),
        cp: None,
        challenges: None,
    };
    runtime.spawn(certstore::maintain(renewer, shutdown_rx.clone()));
}

/// Where requests no other prefix claims go, for the startup log: a `/` route's target or
/// targets, else `server.upstream`; without any credentials in them.
fn default_upstream(cfg: &Config) -> String {
    let all = match cfg.upstreams.iter().find(|u| u.path == "/") {
        Some(root) if !root.targets.is_empty() => root
            .targets
            .iter()
            .map(|t| t.url.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        Some(root) => root.target.clone(),
        None => cfg.upstream_base(),
    };
    edgeguard::redact::userinfo(&all).into_owned()
}

/// Poll the upstream port until it accepts a connection or the timeout elapses.
async fn wait_for_upstream(port: u16, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            info!(port, "upstream is ready");
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            warn!(
                port,
                "upstream not ready before timeout; serving anyway (will 502 until up)"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// `edgeguard connect`: dial the edge, serve the app through it, dial again when the connection
/// ends, until Ctrl-C or SIGTERM.
async fn run_connect(opts: edgeguard::connect::ConnectorOpts) -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let connector = edgeguard::connect::Connector::new(&opts)?;
    warn!("edgeguard connect is experimental: the protocol may change before 1.0, so run the edge's release");
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_signal().await;
        let _ = tx.send(true);
    });
    connector.run(rx).await;
    Ok(())
}

/// Resolve on Ctrl-C or SIGTERM.
async fn wait_for_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let term = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut s) = signal(SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edgeguard::config::UpstreamRoute;

    #[test]
    fn the_startup_log_names_where_a_root_route_sends_requests() {
        let mut cfg = Config::default();
        cfg.server.app_port = 3000;
        let route = |path: &str, target: &str, targets: &[&str]| UpstreamRoute {
            path: path.into(),
            target: target.into(),
            targets: targets.iter().map(|t| (*t).into()).collect(),
            ..Default::default()
        };
        cfg.upstreams = vec![route("/api", "", &["http://api-1", "http://api-2"])];
        assert_eq!(default_upstream(&cfg), "http://127.0.0.1:3000");
        cfg.upstreams
            .push(route("/", "", &["http://a", "http://b"]));
        assert_eq!(default_upstream(&cfg), "http://a, http://b");
        cfg.upstreams[1] = route("/", "http://single", &[]);
        assert_eq!(default_upstream(&cfg), "http://single");
    }
}
