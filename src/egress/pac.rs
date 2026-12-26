//! The proxy auto-config file (I5): `GET /proxy.pac` on the egress listener.
//!
//! A browser or an OS proxy setting pointed at `http://<eggrd>:3128/proxy.pac` learns which
//! hosts to send through eggrd: the hosts `egress.allow` lists go to `PROXY <egress.pac_proxy>`,
//! every other one to `egress.pac_otherwise` (`DIRECT` by default). It is generated from the
//! default list when the config loads (and reloads), never per request.
//!
//! What the file can and cannot say:
//!
//! - It routes by **host** only. The port is eggrd's to decide: a listed host on a port its entry
//!   does not admit still goes to eggrd, which answers `403` `port`, so the client is told why.
//! - A `[[egress.principal]]`'s own list is not in it: the file is per network, not per caller.
//! - A `connect_only` entry is in it like any other: PAC routes by host and cannot tell the
//!   methods apart, and `https://` to the host (a `CONNECT`) is what the entry is for. Plain
//!   `http://` to it still goes to eggrd, which answers `403` `method`.
//! - A `cidr` entry matches an IPv4-literal host only (`isInNet` on a literal, so the file never
//!   makes the client resolve a name). An IPv6 `cidr` entry is left out, said in a comment: PAC
//!   has no portable IPv6 test, so such hosts get `pac_otherwise`.
//! - `*` sends every name with a dot in it to eggrd, and a `/0` every IPv4 literal. A name of one
//!   label (`localhost`, `intranet`: PAC's `isPlainHostName`) is not sent to eggrd by `*`, as
//!   eggrd would refuse it under `public_only` and it names the client's own network: it gets
//!   `pac_otherwise`, unless an entry names it (`host = "intranet"` or `".intranet"`), which still
//!   sends it to eggrd: a name any entry but `*` matches never goes to `pac_otherwise`.
//!
//! Every string the file embeds is a JavaScript string literal written by [`js_string`], so no
//! name or setting can end the literal or the script, whatever the config holds.

use anyhow::{bail, Result};

use crate::access::Cidr;
use crate::config::EgressEntryCfg;
use crate::hosts::{is_host_name, parse_ip};

/// Its `Content-Type`.
pub const CONTENT_TYPE: &str = "application/x-ns-proxy-autoconfig";

/// The paths it is served at: the usual one, and WPAD's.
pub const PATHS: [&str; 2] = ["/proxy.pac", "/wpad.dat"];

/// The file for `allow` (already checked by [`super::DestList::parse`]), sending listed hosts to
/// `proxy` (`host:port`) and the rest to `otherwise`. Both are checked here.
pub fn build(allow: &[EgressEntryCfg], proxy: &str, otherwise: &str) -> Result<String> {
    let proxy = proxy.trim();
    if proxy.is_empty() {
        bail!(
            "egress.pac = true needs egress.pac_proxy: the host:port clients reach this \
             listener at (egress.listen is the address it binds, which is not what they use)"
        );
    }
    if !is_host_port(proxy) {
        bail!("egress.pac_proxy = {proxy:?}: expected host:port, as clients reach the listener");
    }
    let otherwise = check_results(otherwise)?;
    let mut tests = Vec::new();
    let mut skipped = Vec::new();
    for e in allow {
        // `e.connect_only` makes no difference here (the module's doc says why).
        let (host, cidr) = (e.host.trim(), e.cidr.trim());
        if !host.is_empty() {
            tests.push(host_test(host));
        } else if !cidr.is_empty() {
            match Cidr::parse(cidr) {
                Ok(Cidr::V4 { base, prefix }) => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    tests.push(format!(
                        "isV4(h) && isInNet(h, {}, {})",
                        js_string(&std::net::Ipv4Addr::from(base).to_string()),
                        js_string(&std::net::Ipv4Addr::from(mask).to_string())
                    ));
                }
                _ => skipped.push(cidr.to_string()),
            }
        }
    }
    let mut out = String::new();
    out.push_str(
        "// eggrd egress: proxy auto-config, generated from [egress] allow.\n\
         // Listed hosts go through the proxy; the rest as egress.pac_otherwise says. The proxy\n\
         // decides each request itself (the port, the source, credentials): this file routes.\n",
    );
    for c in &skipped {
        out.push_str(&format!(
            "// Not here: cidr {} (no portable IPv6 test in PAC); such hosts get the fallback.\n",
            js_comment(c)
        ));
    }
    out.push_str("function FindProxyForURL(url, host) {\n");
    out.push_str("  var h = host.toLowerCase();\n");
    out.push_str("  if (h.length > 1 && h.charAt(h.length - 1) == \".\") h = h.substring(0, h.length - 1);\n");
    out.push_str(&format!(
        "  var proxy = {};\n",
        js_string(&format!("PROXY {proxy}"))
    ));
    for t in &tests {
        out.push_str(&format!("  if ({t}) return proxy;\n"));
    }
    out.push_str(&format!("  return {};\n}}\n", js_string(&otherwise)));
    out.push_str(
        "// h is s, or a name under it.\n\
         function under(h, s) {\n\
         \x20 return h == s || (h.length > s.length && h.substring(h.length - s.length - 1) == \".\" + s);\n\
         }\n\
         // h is exactly one label under s.\n\
         function oneLabel(h, s) {\n\
         \x20 if (h.length <= s.length + 1 || h.substring(h.length - s.length - 1) != \".\" + s) return false;\n\
         \x20 return h.substring(0, h.length - s.length - 1).indexOf(\".\") < 0;\n\
         }\n\
         // h is an IPv4 literal.\n\
         function isV4(h) {\n\
         \x20 return /^[0-9]{1,3}(\\.[0-9]{1,3}){3}$/.test(h);\n\
         }\n\
         // h is a name, not an address.\n\
         function isName(h) {\n\
         \x20 return !isV4(h) && h.indexOf(\":\") < 0 && h.indexOf(\"[\") < 0;\n\
         }\n",
    );
    Ok(out)
}

/// The test for one `host` entry, as `dest.rs` matches it: `*` any name, `.example.com` the
/// name and every name under it, `*.example.com` one label more, else the name exactly.
fn host_test(host: &str) -> String {
    let lower = host.to_ascii_lowercase();
    let name = |s: &str| s.strip_suffix('.').unwrap_or(s).to_string();
    if lower == "*" {
        // Not a name of one label (`localhost`, `intranet`): eggrd would refuse most of them
        // (`public_only`), and they are the client's own network's. An entry naming one still
        // sends it to eggrd, as its own test comes before or after this one alike.
        "isName(h) && !isPlainHostName(h)".to_string()
    } else if let Some(domain) = lower.strip_prefix('.') {
        format!("under(h, {})", js_string(&name(domain)))
    } else if let Some(domain) = lower.strip_prefix("*.") {
        format!("oneLabel(h, {})", js_string(&name(domain)))
    } else {
        format!("h == {}", js_string(&name(&lower)))
    }
}

/// `host:port`: a host name, an IPv4 address or a bracketed IPv6 one, and a port 1-65535.
fn is_host_port(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let port_ok = !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0);
    let host_ok = if host.starts_with('[') {
        host.ends_with(']') && parse_ip(host).is_some_and(|ip| ip.is_ipv6())
    } else {
        host.parse::<std::net::Ipv4Addr>().is_ok() || is_host_name(host)
    };
    port_ok && host_ok
}

/// `pac_otherwise`: one or more of `DIRECT`, `PROXY host:port`, `HTTPS host:port`,
/// `SOCKS host:port`, `SOCKS4 host:port`, `SOCKS5 host:port`, separated by `;`. Returned in the
/// form PAC writes it, `"PROXY a:1; DIRECT"`.
fn check_results(raw: &str) -> Result<String> {
    let mut parts = Vec::new();
    for part in raw.split(';') {
        let words: Vec<&str> = part.split_whitespace().collect();
        let ok = match words.as_slice() {
            [d] => d.eq_ignore_ascii_case("DIRECT"),
            [kind, at] => {
                ["PROXY", "HTTPS", "SOCKS", "SOCKS4", "SOCKS5"]
                    .iter()
                    .any(|k| kind.eq_ignore_ascii_case(k))
                    && is_host_port(at)
            }
            _ => false,
        };
        if !ok {
            bail!(
                "egress.pac_otherwise = {raw:?}: expected DIRECT, or PROXY host:port (also HTTPS, \
                 SOCKS, SOCKS4, SOCKS5), several separated by `;`"
            );
        }
        let mut w: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        w[0] = w[0].to_ascii_uppercase();
        parts.push(w.join(" "));
    }
    Ok(parts.join("; "))
}

/// `s` as a JavaScript string literal, in double quotes: `"` and `\` escaped, and every
/// character that is not printable ASCII, `<` and `>` too (so the text can never close a
/// `<script>` it is pasted into), written as `\uXXXX`. A line terminator (including U+2028 and
/// U+2029, which end a line in older engines) cannot appear unescaped.
pub fn js_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' if c != '<' && c != '>' => out.push(c),
            _ => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// Text for a `//` comment: one line, printable ASCII only.
fn js_comment(s: &str) -> String {
    s.chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(h: &str) -> EgressEntryCfg {
        EgressEntryCfg {
            host: h.into(),
            ..Default::default()
        }
    }

    fn cidr(c: &str) -> EgressEntryCfg {
        EgressEntryCfg {
            cidr: c.into(),
            ..Default::default()
        }
    }

    #[test]
    fn each_entry_form_becomes_its_test() {
        let pac = build(
            &[
                host("Example.COM"),
                host(".pypi.org"),
                host("*.example.net"),
                cidr("203.0.113.0/24"),
                cidr("2001:db8::/32"),
            ],
            "eggrd.internal:3128",
            "DIRECT",
        )
        .unwrap();
        assert!(pac.contains("  var proxy = \"PROXY eggrd.internal:3128\";\n"));
        assert!(pac.contains("  if (h == \"example.com\") return proxy;\n"));
        assert!(pac.contains("  if (under(h, \"pypi.org\")) return proxy;\n"));
        assert!(pac.contains("  if (oneLabel(h, \"example.net\")) return proxy;\n"));
        assert!(pac.contains(
            "  if (isV4(h) && isInNet(h, \"203.0.113.0\", \"255.255.255.0\")) return proxy;\n"
        ));
        assert!(pac.contains("// Not here: cidr 2001:db8::/32"));
        assert!(pac.contains("  return \"DIRECT\";\n}\n"));
        assert!(pac.starts_with("// eggrd egress"));
    }

    #[test]
    fn everything_entries_send_everything_of_their_kind() {
        let pac = build(&[host("*"), cidr("0.0.0.0/0")], "10.0.0.5:3128", "DIRECT").unwrap();
        assert!(pac.contains("  if (isName(h) && !isPlainHostName(h)) return proxy;\n"));
        assert!(pac.contains("isInNet(h, \"0.0.0.0\", \"0.0.0.0\")"));
    }

    #[test]
    fn a_one_label_name_is_not_sent_by_the_wildcard_but_is_when_named() {
        // `*` leaves `localhost` and `intranet` to the fallback.
        let pac = build(&[host("*")], "10.0.0.5:3128", "DIRECT").unwrap();
        assert!(pac.contains("!isPlainHostName(h)"), "{pac}");
        // An entry naming one sends it to eggrd, whatever the order of the entries.
        for allow in [[host("*"), host("intranet")], [host("intranet"), host("*")]] {
            let pac = build(&allow, "10.0.0.5:3128", "DIRECT").unwrap();
            assert!(
                pac.contains("  if (h == \"intranet\") return proxy;\n"),
                "{pac}"
            );
        }
        // Only `*` is qualified: no other test mentions plain names.
        let pac = build(&[host(".corp"), host("intranet")], "eggrd:3128", "DIRECT").unwrap();
        assert!(!pac.contains("isPlainHostName"), "{pac}");
    }

    #[test]
    fn the_fallback_is_checked_and_written_as_pac_writes_it() {
        let pac = build(&[], "[2001:db8::5]:3128", "proxy corp:8080 ;direct").unwrap();
        assert!(pac.contains("  return \"PROXY corp:8080; DIRECT\";\n"));
        assert!(pac.contains("\"PROXY [2001:db8::5]:3128\""));
        for bad in [
            "",
            "NOWHERE",
            "PROXY corp",
            "PROXY corp:0",
            "PROXY a b:1",
            "DIRECT;",
        ] {
            assert!(build(&[], "eggrd:3128", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_proxy_to_advertise_is_required_and_checked() {
        let err = format!("{:#}", build(&[], "", "DIRECT").unwrap_err());
        assert!(err.contains("egress.pac_proxy"), "{err}");
        for bad in [
            "eggrd",
            "eggrd:",
            "eggrd:99999",
            "http://eggrd:3128",
            "eggrd:3128/x",
            "2001:db8::5:3128",
            "\"eggrd\":3128",
        ] {
            assert!(build(&[], bad, "DIRECT").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_string_cannot_end_its_literal_or_the_script() {
        assert_eq!(js_string("plain.example"), "\"plain.example\"");
        assert_eq!(js_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(
            js_string("x\n\r\u{2028}\u{2029}</script>"),
            "\"x\\u000a\\u000d\\u2028\\u2029\\u003c/script\\u003e\""
        );
        // Outside the BMP: a surrogate pair, as JavaScript strings hold it.
        assert_eq!(js_string("\u{1F600}"), "\"\\ud83d\\ude00\"");
        assert_eq!(js_comment("a\nb\u{e9}"), "a?b?");
    }

    #[test]
    fn every_embedded_name_goes_through_the_escaper() {
        // A host entry is checked as a host name before it gets here, but the file does not rely
        // on that: whatever reaches it is a literal.
        let pac = build(&[host("a\"b")], "eggrd:3128", "DIRECT").unwrap();
        assert!(pac.contains("h == \"a\\\"b\""), "{pac}");
    }
}
