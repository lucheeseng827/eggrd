//! Property tests over what the egress listener parses (I1, risk 1): `CONNECT`'s authority
//! ([`tunnel::parse_authority`]), the absolute-form target ([`forward::parse_target`]), and whole
//! request heads sent to the real listener. Parsing never panics, and no generated input reaches
//! a destination that is not listed: the stub resolver records every name asked for, the origin
//! every request it gets, and a trap listener (unlisted, on another port) every connection.

mod egress_support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::http::Uri;
use edgeguard::egress::forward::parse_target;
use edgeguard::egress::tunnel::parse_authority;
use edgeguard::egress::Target;
use egress_support::*;
use proptest::prelude::*;
use proptest::test_runner::{Config as RunnerConfig, TestRunner};

/// What a URI parser could be fooled by: case, dots, userinfo, ports, IP spellings, encodings.
fn host_part() -> impl Strategy<Value = String> {
    let listed = prop::sample::select(vec!["origin.test", "ORIGIN.test", "origin.test."]);
    let other = prop::sample::select(vec![
        "evil.test",
        "origin.test.evil.test",
        "evil.origin.test",
        "127.0.0.1",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "0x7f.1",
        "2130706433",
        "169.254.169.254",
        "origin_test",
        "origin.test%2e",
        "origin.test\\.evil.test",
        "",
    ]);
    prop_oneof![
        5 => listed.prop_map(String::from),
        4 => other.prop_map(String::from),
        1 => "[a-z0-9.\\-]{0,14}",
    ]
}

fn userinfo() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        12 => Just(""),
        1 => Just("user@"),
        1 => Just("user:pass@"),
        1 => Just("origin.test@"),
        1 => Just("evil.test@"),
        1 => Just("@"),
    ]
}

fn port_part(listed: u16, trap: u16) -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just(format!(":{listed}")),
        Just(format!(":{listed}")),
        Just(format!(":{listed}")),
        Just(format!(":{listed}")),
        Just(format!(":{listed}")),
        Just(format!(":{trap}")),
        Just(":0".to_string()),
        Just(":".to_string()),
        Just(":65536".to_string()),
        Just(":80".to_string()),
        Just(format!(":0{listed}")),
        Just(format!(":+{listed}")),
        Just(format!(": {listed}")),
    ]
}

fn path_part() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("/"),
        Just("/"),
        Just("/"),
        Just("/a?b=1"),
        Just(""),
        Just("/a?b=1"),
        Just("#frag"),
        Just("?q"),
        Just("/@evil.test/"),
        Just("/\\evil.test"),
        Just("/%2F%2Fevil.test"),
        Just("//evil.test/"),
        Just("*"),
    ]
}

fn scheme() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        10 => Just("http://"),
        1 => Just("HTTP://"),
        1 => Just("https://"),
        1 => Just("http:/"),
        1 => Just("http:"),
        1 => Just(""),
        1 => Just("//"),
        1 => Just("ftp://"),
    ]
}

/// A URI-ish string: scheme, userinfo, host, port, path.
fn uri_text(listed: u16, trap: u16) -> impl Strategy<Value = String> {
    (
        scheme(),
        userinfo(),
        host_part(),
        port_part(listed, trap),
        path_part(),
    )
        .prop_map(|(s, u, h, p, path)| format!("{s}{u}{h}{p}{path}"))
}

/// Cases per property: `PROPTEST_CASES` when set (proptest's own variable), else 512.
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512)
}

/// Whether `target:port` is the one listed destination.
fn is_listed(target: &Target, port: u16, listed: u16) -> bool {
    *target == Target::Name("origin.test".into()) && port == listed
}

proptest! {
    #![proptest_config(RunnerConfig { cases: cases(), ..RunnerConfig::default() })]

    /// Neither parser panics, whatever `http::Uri` accepts; what they return is consistent with
    /// the URI, never carries userinfo, and names `origin.test` only when the URI's host is it.
    #[test]
    fn the_target_parsers_never_panic_and_agree_with_the_uri(
        text in prop_oneof![uri_text(8080, 9090), "\\PC{0,48}"],
    ) {
        let Ok(uri) = text.parse::<Uri>() else { return Ok(()) };
        for (got, absolute) in [(parse_authority(&uri), false), (parse_target(&uri), true)] {
            let Some((target, port, shown)) = got else { continue };
            prop_assert_ne!(port, 0);
            prop_assert_eq!(&shown, &format!("{target}:{port}"));
            let authority = uri.authority().expect("a target has an authority");
            prop_assert!(!authority.as_str().contains('@'), "{}", text);
            prop_assert_eq!(Target::parse(authority.host()), Some(target.clone()));
            if absolute {
                prop_assert!(uri.scheme_str().unwrap().eq_ignore_ascii_case("http"));
            } else {
                prop_assert!(uri.scheme().is_none());
            }
            if target == Target::Name("origin.test".into()) {
                let host = authority.host().trim_end_matches('.').to_ascii_lowercase();
                prop_assert_eq!(host, "origin.test");
            }
        }
    }
}

/// Whole request heads, sent to the real listener, where only `origin.test:<origin>` is listed
/// (`public_only` off, so the stub's loopback answer is not what refuses the rest). The stub
/// answers *every* name with 127.0.0.1, so anything that got past step 4 would connect.
#[test]
fn no_generated_request_reaches_an_unlisted_destination() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ((port, seen), (trap_port, trapped), p) = rt.block_on(async {
        let o = origin().await;
        let t = trap().await;
        let listed = o.0;
        let p = proxy(move |c| {
            c.egress.public_only = false;
            c.egress.allow = vec![host("origin.test", &[listed])];
        })
        .await;
        (o, t, p)
    });
    let method = prop_oneof![
        6 => Just("GET"),
        2 => Just("POST"),
        1 => Just("HEAD"),
        1 => Just("OPTIONS"),
        1 => Just("CONNECT"),
        1 => Just("get"),
    ];
    let version = prop_oneof![
        6 => Just("HTTP/1.1"),
        2 => Just("HTTP/1.0"),
        1 => Just("HTTP/2.0"),
        1 => Just("HTTP/1.1 x"),
        1 => Just(""),
    ];
    let host_header = prop_oneof![
        Just(String::new()),
        Just("Host: origin.test\r\n".to_string()),
        Just(format!("Host: origin.test:{port}\r\n")),
        Just(format!("Host: evil.test:{trap_port}\r\n")),
        Just(format!("Host: origin.test:{port}\r\nHost: evil.test\r\n")),
    ];
    let extra = prop_oneof![
        4 => Just(""),
        1 => Just("Content-Length: 0\r\n"),
        1 => Just("Transfer-Encoding: chunked\r\nContent-Length: 0\r\n"),
        1 => Just("Proxy-Connection: keep-alive\r\n"),
        1 => Just("Connection: Host\r\n"),
        1 => Just("X-Fold: a\r\n b\r\n"),
    ];
    let structured = (
        method,
        uri_text(port, trap_port),
        version,
        host_header,
        extra,
    )
        .prop_map(|(m, u, v, h, e)| format!("{m} {u} {v}\r\n{h}{e}Connection: close\r\n\r\n"));
    let noise = "[ -~]{0,80}".prop_map(|line| format!("{line}\r\nConnection: close\r\n\r\n"));
    let strategy = prop_oneof![8 => structured, 1 => noise];

    let cases = cases();
    let mut runner = TestRunner::new(RunnerConfig {
        cases,
        ..RunnerConfig::default()
    });
    runner
        .run(&strategy, |req| {
            rt.block_on(raw(p.addr, req.as_bytes(), Duration::from_millis(500)));
            prop_assert_eq!(trapped.load(Ordering::SeqCst), 0, "{}", req);
            let asked = p.asked.lock().unwrap().clone();
            prop_assert!(
                asked.iter().all(|n| n == "origin.test."),
                "{} {:?}",
                req,
                asked
            );
            for s in seen.lock().unwrap().iter() {
                let host = s.header("host").unwrap_or_default();
                let target = parse_target(&format!("http://{host}/").parse::<Uri>().unwrap());
                prop_assert!(
                    target.is_some_and(|(t, port_seen, _)| is_listed(&t, port_seen, port)),
                    "{} reached the origin as {:?}",
                    req,
                    s
                );
            }
            Ok(())
        })
        .unwrap();
    // Not vacuous: the generator does find the listed origin, and only it.
    let reached = seen.lock().unwrap().len();
    assert!(
        reached > 0,
        "no generated request reached the listed origin"
    );
    eprintln!("{reached} of {cases} generated requests reached the listed origin");
}
