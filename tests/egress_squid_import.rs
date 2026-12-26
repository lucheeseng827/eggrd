//! `edgeguard egress import` (I5): a Squid config as an `[egress]` section. The subset it reads,
//! every construct it cannot map listed with its file and line, `--partial`, the rules that do
//! not reduce to an allow-list refused with the reason, `include`, and the real `squid.conf`s in
//! this tree. Every TOML it writes is loaded back through `Config::load` and `Policy::build`, so
//! the output is always a config eggrd starts with.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use edgeguard::accesslog::EgressLogFormat;
use edgeguard::config::Config;
use edgeguard::egress::squid_import::{import, Imported, Refused};
use edgeguard::egress::{Policy, Refusal, Target};

/// A fresh directory for one test's files, removed when it goes out of scope.
struct TempDir(PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> TempDir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "eggrd-squid-import-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    TempDir(d)
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, text).unwrap();
    p
}

/// Import `text` as `squid.conf`.
fn import_text(text: &str) -> anyhow::Result<Imported> {
    let d = dir();
    import(&write(&d, "squid.conf", text))
}

/// The TOML loaded as eggrd loads a config file: no unknown key, and `[egress]` compiles.
fn load(toml: &str) -> (Config, std::sync::Arc<Policy>) {
    let d = dir();
    let path = write(&d, "edgeguard.toml", toml);
    let cfg = Config::load(Some(path.to_str().unwrap())).expect("the output loads");
    assert!(
        cfg.unknown_keys.is_empty(),
        "{:?}\n{toml}",
        cfg.unknown_keys
    );
    let policy = Policy::build(&cfg)
        .expect("[egress] builds")
        .expect("[egress] is on");
    (cfg, policy)
}

fn clean(text: &str) -> (Imported, Config, std::sync::Arc<Policy>) {
    let imported = import_text(text).expect("imports");
    assert!(
        imported.unmapped.is_empty(),
        "unmapped: {:#?}",
        imported.unmapped
    );
    let (cfg, policy) = load(&imported.toml);
    (imported, cfg, policy)
}

fn refused(text: &str) -> String {
    let err = import_text(text).expect_err("refused");
    let r = err
        .downcast_ref::<Refused>()
        .unwrap_or_else(|| panic!("not a refusal: {err:#}"));
    r.to_string()
}

fn name(n: &str) -> Target {
    Target::parse(n).unwrap()
}

const SUBSET: &str = "\
http_port 127.0.0.1:3130
acl office src 10.1.0.0/16
acl office src 10.2.0.0/255.255.0.0
acl sites dstdomain .pypi.org files.pythonhosted.org
acl api dst 203.0.113.0/24
acl SSL_ports port 443
acl Safe_ports port 80 443
acl CONNECT method CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow office sites
http_access allow office api
http_access deny all
";

#[test]
fn the_subset_maps_to_an_allow_list() {
    let (imported, cfg, policy) = clean(SUBSET);
    let e = &cfg.egress;
    assert_eq!(e.listen, "127.0.0.1:3130");
    assert_eq!(e.sources, ["10.1.0.0/16", "10.2.0.0/16"]);
    assert_eq!(e.auth, "none");
    assert!(e.public_only);
    assert_eq!(e.ports, [443]);
    // `.pypi.org` is the domain and every name under it, in Squid and in eggrd alike.
    for ok in [
        "pypi.org",
        "files.pypi.org",
        "a.b.pypi.org",
        "files.pythonhosted.org",
    ] {
        assert_eq!(policy.dest.check(&name(ok), 443), Ok(()), "{ok}");
    }
    assert_eq!(
        policy.dest.check(&name("pythonhosted.org"), 443),
        Err(Refusal::NotListed)
    );
    assert_eq!(
        policy.dest.check(&name("notpypi.org"), 443),
        Err(Refusal::NotListed)
    );
    assert_eq!(policy.dest.check(&name("203.0.113.9"), 443), Ok(()));
    // CONNECT was allowed to 443 only; plain http:// to 80 is narrowed away, and said so.
    assert_eq!(policy.dest.check(&name("pypi.org"), 80), Err(Refusal::Port));
    assert!(imported
        .notes
        .iter()
        .any(|n| n.line == 11 && n.why.starts_with("narrowed: plain http://")));
    // `dst` matches addresses only: said.
    assert!(imported
        .notes
        .iter()
        .any(|n| n.line == 5 && n.why.contains("IP-literal")));
    // The notes head the file, as comments.
    assert!(imported.toml.starts_with("# [egress], imported"));
    assert!(imported.toml.contains("#   "));
}

#[test]
fn proxy_auth_maps_to_basic_and_named_users_to_principals() {
    let (imported, cfg, _) = clean(
        "http_port 3128
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd
auth_param basic realm proxy
acl lan src 10.0.0.0/8
acl auth proxy_auth REQUIRED
acl research proxy_auth alice bob
acl wiki dstdomain .wikipedia.org
acl pypi dstdomain .pypi.org
acl SSL_ports port 443
http_access deny !SSL_ports
http_access deny !auth
http_access allow lan research wiki
http_access allow lan pypi
http_access deny all
",
    );
    let e = &cfg.egress;
    assert_eq!(e.listen, "0.0.0.0:3128");
    assert_eq!(e.auth, "basic");
    assert!(imported.toml.contains("[auth] users"), "{}", imported.toml);
    assert!(imported
        .notes
        .iter()
        .any(|n| n.line == 2 && n.why.contains("add each user")));
    let hosts = |allow: &[edgeguard::config::EgressEntryCfg]| {
        let mut h: Vec<String> = allow.iter().map(|a| a.host.clone()).collect();
        h.sort();
        h
    };
    // Any signed-in user: the default list.
    assert_eq!(hosts(&e.allow), [".pypi.org"]);
    // A named user: its own list, which replaces the default in eggrd, so carries it too.
    let names: Vec<&str> = e.principal.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["alice", "bob"]);
    for p in &e.principal {
        assert_eq!(
            hosts(&p.allow),
            [".pypi.org", ".wikipedia.org"],
            "{}",
            p.name
        );
    }
}

#[test]
fn the_repos_hybrid_pools_squid_conf_imports_with_nothing_unmapped() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("deploy/reference/hybrid-pools/egress/squid.conf");
    let imported = import(&path).expect("imports");
    assert!(
        imported.unmapped.is_empty(),
        "unmapped: {:#?}",
        imported.unmapped
    );
    let (cfg, policy) = load(&imported.toml);
    let e = &cfg.egress;
    assert_eq!(e.listen, "0.0.0.0:3128");
    assert_eq!(e.sources, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
    assert_eq!(e.log_format, EgressLogFormat::Squid);
    // `deny !allowed_ports`, then CONNECT to anywhere from the local nets: every destination,
    // on the two ports.
    assert_eq!(e.ports, [443, 14000]);
    assert_eq!(policy.dest.check(&name("acme.example"), 14000), Ok(()));
    assert_eq!(policy.dest.check(&name("8.8.8.8"), 443), Ok(()));
    assert_eq!(
        policy.dest.check(&name("acme.example"), 80),
        Err(Refusal::Port)
    );
    // Squid allowed CONNECT only: every entry is connect_only, so eggrd refuses plain http://.
    assert!(!e.allow.is_empty());
    assert!(e.allow.iter().all(|a| a.connect_only), "{}", imported.toml);
    assert_eq!(
        policy.dest.check_http(&name("acme.example"), 443),
        Err(Refusal::Method)
    );
    assert_eq!(
        policy.dest.check_http(&name("8.8.8.8"), 14000),
        Err(Refusal::Method)
    );
    assert!(imported
        .notes
        .iter()
        .any(|n| n.why.contains("connect_only = true")));
}

#[test]
fn connect_only_is_per_destination_and_port() {
    // Plain http:// to the docs site on 80 and 443; CONNECT to it and to the API on 443.
    let (_, cfg, policy) = clean(
        "acl lan src 10.0.0.0/8
acl CONNECT method CONNECT
acl docs dstdomain .docs.example
acl api dstdomain api.example
acl SSL_ports port 443
acl web port 80 443
http_access deny CONNECT !SSL_ports
http_access deny !web
http_access allow lan docs
http_access allow CONNECT lan api
http_access deny all
",
    );
    let only: Vec<(&str, bool)> = cfg
        .egress
        .allow
        .iter()
        .map(|a| (a.host.as_str(), a.connect_only))
        .collect();
    assert!(only.contains(&(".docs.example", false)), "{only:?}");
    assert!(only.contains(&("api.example", true)), "{only:?}");
    assert_eq!(policy.dest.check(&name("api.example"), 443), Ok(()));
    assert_eq!(
        policy.dest.check_http(&name("api.example"), 443),
        Err(Refusal::Method)
    );
    assert_eq!(
        policy.dest.check_http(&name("www.docs.example"), 443),
        Ok(())
    );
}

#[test]
fn the_workshops_squid_conf_imports_with_nothing_unmapped() {
    // The course's copy. `workshop/` is not mirrored, so the public repository's checkout has no
    // such file: there the test says it skipped (on stderr, shown with `--nocapture` or when a
    // test fails) and passes. Where `workshop/` is present the file must be too.
    let workshop = Path::new(env!("CARGO_MANIFEST_DIR")).join("workshop");
    let path = workshop.join("04-v07/L6-outbound-acme/squid.conf");
    if !workshop.exists() {
        eprintln!(
            "SKIPPED: {} is absent (workshop/ is not in this checkout)",
            path.display()
        );
        return;
    }
    let imported = import(&path).expect("imports");
    assert!(imported.unmapped.is_empty(), "{:#?}", imported.unmapped);
    load(&imported.toml);
}

#[test]
fn squids_stock_rules_map_with_internal_denies_left_to_public_only() {
    let (imported, cfg, policy) = clean(
        "acl localnet src 0.0.0.1-0.255.255.255
acl localnet src 10.0.0.0/8
acl localnet src fc00::/7
acl SSL_ports port 443
acl Safe_ports port 80
acl Safe_ports port 21
acl Safe_ports port 443
acl Safe_ports port 70
acl Safe_ports port 210
acl Safe_ports port 1025-65535
acl Safe_ports port 280
acl Safe_ports port 488
acl Safe_ports port 591
acl Safe_ports port 777
acl CONNECT method CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost manager
http_access deny manager
http_access allow localhost
http_access deny to_localhost
http_access deny to_linklocal
http_access allow localnet
http_access deny all
http_port 3128
coredump_dir /var/spool/squid
refresh_pattern ^ftp:           1440    20%     10080
refresh_pattern .               0       20%     4320
",
    );
    let e = &cfg.egress;
    // localhost and localnet merged: one client set for every destination.
    assert!(e.sources.iter().any(|i: &String| i == "127.0.0.1/32"));
    assert!(e.sources.iter().any(|i: &String| i == "::1/128"));
    assert!(e.sources.iter().any(|i: &String| i == "10.0.0.0/8"));
    assert!(e.sources.iter().any(|i: &String| i == "0.0.0.1/32"));
    assert!(e.public_only);
    // Anywhere, by CONNECT to 443.
    assert_eq!(e.ports, [443]);
    assert_eq!(policy.dest.check(&name("example.com"), 443), Ok(()));
    let why = |line: usize| {
        imported
            .notes
            .iter()
            .filter(|n| n.line == line)
            .map(|n| n.why.clone())
            .collect::<Vec<_>>()
            .join(" | ")
    };
    assert!(why(18).contains("matches no request"), "{}", why(18));
    assert!(why(21).contains("public_only"), "{}", why(21));
    assert!(why(22).contains("public_only"), "{}", why(22));
    assert!(why(20).contains("narrowed: plain http://"), "{}", why(20));
    assert!(why(26).contains("nothing to carry"), "{}", why(26));
}

const UNMAPPED: &str = "\
http_port 3128
acl lan src 10.0.0.0/8
acl ads url_regex -i /ads/
acl trackers dstdom_regex tracker
acl worktime time MTWHF 08:00-18:00
external_acl_type ldap %LOGIN /usr/lib/squid/ext_ldap_group_acl
acl sites dstdomain .example.com
ssl_bump peek all
deny_info ERR_BLOCKED ads
delay_pools 1
frobnicate on
http_access deny ads
http_access allow lan sites worktime
http_access allow lan sites
http_access deny all
";

#[test]
fn every_line_it_cannot_map_is_listed_with_its_line() {
    let imported = import_text(UNMAPPED).expect("imports");
    let lines: Vec<(usize, &str)> = imported
        .unmapped
        .iter()
        .map(|u| (u.line, u.why.as_str()))
        .collect();
    let at = |n: usize| {
        lines
            .iter()
            .find(|(l, _)| *l == n)
            .unwrap_or_else(|| panic!("line {n} not listed: {lines:#?}"))
            .1
    };
    assert!(at(3).contains("patterns"));
    assert!(at(4).contains("patterns"));
    assert!(at(5).contains("time-of-day"));
    assert!(at(6).contains("external"));
    assert!(at(8).contains("decrypts"));
    assert!(at(9).contains("refusal"));
    assert!(at(10).contains("bandwidth"));
    assert!(at(11).contains("does not know"));
    // A rule using an ACL that is not carried is listed too, with what --partial makes of it.
    assert!(at(12).contains("every request it could"));
    assert!(at(13).contains("nothing"));
    // Each finding names its file.
    assert!(imported
        .unmapped
        .iter()
        .all(|u| u.file.ends_with("squid.conf")));
    assert_eq!(lines.len(), 10, "{lines:#?}");
}

#[test]
fn partial_writes_what_maps_and_never_widens() {
    let imported = import_text(UNMAPPED).expect("imports");
    let (cfg, policy) = load(&imported.toml);
    // `deny ads` (a URL pattern) is taken to match every request it could, so nothing after it
    // passes: narrower than Squid, never wider.
    assert!(cfg.egress.allow.is_empty(), "{}", imported.toml);
    assert_eq!(
        policy.dest.check(&name("www.example.com"), 443),
        Err(Refusal::NotListed)
    );
    assert!(imported
        .toml
        .contains("# Not carried over (imported with --partial):"));

    // Without the deny: the rule with the time ACL is dropped, the plain one kept.
    let imported = import_text(
        "acl lan src 10.0.0.0/8
acl worktime time MTWHF 08:00-18:00
acl sites dstdomain .example.com
acl wiki dstdomain .wikipedia.org
http_access allow lan wiki worktime
http_access allow lan sites
http_access deny all
",
    )
    .unwrap();
    assert_eq!(imported.unmapped.len(), 2);
    let (cfg, _) = load(&imported.toml);
    let hosts: Vec<&str> = cfg.egress.allow.iter().map(|a| a.host.as_str()).collect();
    assert_eq!(hosts, [".example.com"]);
}

#[test]
fn the_cli_fails_on_unmapped_lines_unless_partial() {
    let d = dir();
    let conf = write(&d, "squid.conf", UNMAPPED);
    let bin = env!("CARGO_BIN_EXE_edgeguard");
    let out = std::process::Command::new(bin)
        .args(["egress", "import", conf.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "nothing written");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("squid.conf:8: ssl_bump peek all"), "{err}");
    assert!(err.contains("--partial writes what maps"), "{err}");

    let toml = d.join("out.toml");
    let out = std::process::Command::new(bin)
        .args(["egress", "import", "--partial", "-o"])
        .arg(&toml)
        .arg(&conf)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", out);
    let written = std::fs::read_to_string(&toml).unwrap();
    assert!(written.contains("[egress]"));
    load(&written);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not carried: "), "{err}");

    // A clean one goes to stdout.
    let conf = write(&d, "clean.conf", SUBSET);
    let out = std::process::Command::new(bin)
        .args(["egress", "import"])
        .arg(&conf)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    load(&String::from_utf8(out.stdout).unwrap());

    // A refusal: exit 1, the reason, nothing written.
    let conf = write(
        &d,
        "refused.conf",
        "acl lan src 10.0.0.0/8\nacl bad dstdomain .evil.example\nhttp_access deny bad\n",
    );
    let out = std::process::Command::new(bin)
        .args(["egress", "import"])
        .arg(&conf)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("do not reduce"));
}

#[test]
fn a_deny_before_an_allow_that_it_does_not_overlap_maps_cleanly() {
    let (_, cfg, _) = clean(
        "acl lan src 10.0.0.0/8
acl evil dstdomain .evil.example
acl sites dstdomain .example.com
http_access deny evil
http_access allow lan sites
http_access deny all
",
    );
    assert_eq!(cfg.egress.allow.len(), 1);
    assert_eq!(cfg.egress.allow[0].host, ".example.com");
}

#[test]
fn a_deny_that_cuts_into_a_later_allow_is_refused_with_the_reason() {
    // A name under a listed domain: the list cannot say ".example.com but not ads.example.com".
    let why = refused(
        "acl lan src 10.0.0.0/8
acl ads dstdomain ads.example.com
acl sites dstdomain .example.com
http_access deny ads
http_access allow lan sites
http_access deny all
",
    );
    assert!(why.contains("squid.conf:4: http_access deny ads"), "{why}");
    assert!(why.contains("denies some of the destinations"), "{why}");
    assert!(why.contains(":5"), "names the allow: {why}");

    // Every destination but some.
    let why = refused(
        "acl lan src 10.0.0.0/8
acl ads dstdomain .ads.example
http_access deny ads
http_access allow lan
http_access deny all
",
    );
    assert!(why.contains("every destination but some"), "{why}");

    // Overlapping in two dimensions: some clients, to some of the sites.
    let why = refused(
        "acl lan src 10.0.0.0/8
acl guests src 10.9.0.0/16
acl web dstdomain .example.org
acl ads dstdomain ads.example.org
http_access deny guests ads
http_access allow lan web
http_access deny all
",
    );
    assert!(
        why.contains("more than one way (client and destination)"),
        "{why}"
    );
}

#[test]
fn rules_that_are_not_eggrds_shape_are_refused() {
    // Another client set to another destination.
    let why = refused(
        "acl a src 10.1.0.0/16
acl b src 10.2.0.0/16
acl x dstdomain x.example
acl y dstdomain y.example
http_access allow a x
http_access allow b y
http_access deny all
",
    );
    assert!(why.contains("other clients"), "{why}");

    // Some rules with credentials, some without.
    let why = refused(
        "acl lan src 10.0.0.0/8
acl auth proxy_auth REQUIRED
acl x dstdomain x.example
acl y dstdomain y.example
http_access allow lan auth x
http_access allow lan y
http_access deny all
",
    );
    assert!(why.contains("without credentials"), "{why}");

    // Ending in a deny that does not cover everything: Squid allows the rest.
    let why = refused(
        "acl lan src 10.0.0.0/8
acl x dstdomain x.example
http_access allow lan x
http_access deny !lan
",
    );
    assert!(why.contains("the last rule is a deny"), "{why}");

    // A name list and an address list on one rule's destination.
    let why = refused(
        "acl lan src 10.0.0.0/8
acl x dstdomain x.example
acl net dst 203.0.113.0/24
http_access allow lan x net
http_access deny all
",
    );
    assert!(why.contains("cannot be combined"), "{why}");
}

#[test]
fn include_is_relative_to_the_file_and_findings_name_the_included_file() {
    let d = dir();
    write(
        &d,
        "conf.d/acls.conf",
        "acl lan src 10.0.0.0/8\ninclude more/sites.conf\n",
    );
    write(
        &d,
        "conf.d/more/sites.conf",
        "acl sites dstdomain \"sites.txt\"\nfrobnicate on\n",
    );
    write(
        &d,
        "conf.d/more/sites.txt",
        "# one per line\n.example.com\nfiles.example.org\n",
    );
    let main = write(
        &d,
        "squid.conf",
        "http_port 3128\ninclude conf.d/acls.conf\nhttp_access allow lan sites\nhttp_access deny all\n",
    );
    let imported = import(&main).unwrap();
    assert_eq!(imported.unmapped.len(), 1, "{:#?}", imported.unmapped);
    let u = &imported.unmapped[0];
    assert_eq!(u.line, 2);
    assert!(
        u.file
            .replace('\\', "/")
            .ends_with("conf.d/more/sites.conf"),
        "{}",
        u.file
    );
    let (cfg, _) = load(&imported.toml);
    let mut hosts: Vec<&str> = cfg.egress.allow.iter().map(|a| a.host.as_str()).collect();
    hosts.sort();
    assert_eq!(hosts, [".example.com", "files.example.org"]);
}

#[test]
fn an_include_cycle_or_one_too_deep_is_an_error() {
    let d = dir();
    write(&d, "a.conf", "include b.conf\n");
    write(&d, "b.conf", "include a.conf\n");
    let err = format!("{:#}", import(&d.join("a.conf")).unwrap_err());
    assert!(err.contains("include cycle"), "{err}");

    let d = dir();
    for i in 0..20 {
        write(
            &d,
            &format!("{i}.conf"),
            &format!("include {}.conf\n", i + 1),
        );
    }
    write(&d, "20.conf", "http_port 3128\n");
    let err = format!("{:#}", import(&d.join("0.conf")).unwrap_err());
    assert!(err.contains("levels deep"), "{err}");

    // A missing file is an error, as it is to Squid.
    let d = dir();
    let err = format!(
        "{:#}",
        import(&write(&d, "s.conf", "include nope.conf\n")).unwrap_err()
    );
    assert!(err.contains("nope.conf"), "{err}");
}

fn hosts(cfg: &Config) -> Vec<String> {
    let mut h: Vec<String> = cfg.egress.allow.iter().map(|a| a.host.clone()).collect();
    h.sort();
    h
}

#[test]
fn a_comment_ending_in_a_backslash_does_not_swallow_the_next_line() {
    // Squid skips a comment line whole before it joins continuations: the deny stays a deny.
    let (_, cfg, policy) = clean(
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com blocked.example
acl blocked dstdomain blocked.example
# keep these out \\
http_access deny blocked
http_access allow lan sites
http_access deny all
",
    );
    assert_eq!(hosts(&cfg), [".example.com"]);
    assert_eq!(
        policy.dest.check(&name("blocked.example"), 443),
        Err(Refusal::NotListed)
    );
    // An indented comment is one too.
    let (_, cfg, _) = clean(
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com blocked.example
acl blocked dstdomain blocked.example
   # keep these out \\
http_access deny blocked
http_access allow lan sites
http_access deny all
",
    );
    assert_eq!(hosts(&cfg), [".example.com"]);
}

#[test]
fn a_directive_continues_past_a_comment_and_a_blank_line_as_in_squid() {
    let (imported, cfg, _) = clean(
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com \\
# the second site:

      files.example.org
http_access allow lan sites
http_access deny all
",
    );
    assert_eq!(hosts(&cfg), [".example.com", "files.example.org"]);
    // The directive is at its first line; the next one keeps its own number.
    assert!(
        imported
            .notes
            .iter()
            .any(|n| n.line == 6 && n.why.contains("narrowed")),
        "{:#?}",
        imported.notes
    );
}

#[test]
fn a_directive_continued_past_the_end_of_its_file_is_dropped_and_said() {
    let (imported, cfg, _) = clean(
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com
http_access allow lan sites
acl sites dstdomain .more.example \\
",
    );
    // Squid drops the last line, so `.more.example` is not in `sites`.
    assert_eq!(hosts(&cfg), [".example.com"]);
    assert!(
        imported
            .notes
            .iter()
            .any(|n| n.line == 4 && n.why.contains("Squid drops it")),
        "{:#?}",
        imported.notes
    );
}

#[test]
fn a_rule_uses_the_acls_final_definition_as_squid_does() {
    // Squid's rule holds the ACL; the later `acl bad` line extends it for the deny above too.
    let (_, cfg, policy) = clean(
        "acl lan src 10.0.0.0/8
acl bad dstdomain .evil.example
http_access deny bad
acl bad dstdomain .worse.example
acl sites dstdomain .example.com .worse.example
http_access allow lan sites
http_access deny all
",
    );
    assert_eq!(hosts(&cfg), [".example.com"]);
    assert_eq!(
        policy.dest.check(&name("www.worse.example"), 443),
        Err(Refusal::NotListed)
    );
    // A name not defined above the rule is still not one (Squid refuses that config).
    let imported = import_text(
        "acl lan src 10.0.0.0/8
http_access allow lan later
acl later dstdomain .example.com
http_access deny all
",
    )
    .unwrap();
    assert!(
        imported
            .unmapped
            .iter()
            .any(|u| u.line == 2 && u.why.contains("not defined before this line")),
        "{:#?}",
        imported.unmapped
    );
}

#[test]
fn inside_an_if_block_an_allow_is_dropped_and_a_deny_kept() {
    let imported = import_text(
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com blocked.example
acl blocked dstdomain blocked.example
acl extra dstdomain .extra.example
if ${process_number} = 1
http_access allow lan extra
else
http_access deny blocked
endif
http_access allow lan sites
http_access deny all
",
    )
    .unwrap();
    // Not carried without --partial: the if, the allow inside it, the else and the endif.
    let mut lines: Vec<usize> = imported.unmapped.iter().map(|u| u.line).collect();
    lines.sort();
    assert_eq!(lines, [5, 6, 7, 9], "{:#?}", imported.unmapped);
    // With --partial: whichever way the condition went, the output allows no more than Squid.
    let (cfg, policy) = load(&imported.toml);
    assert_eq!(hosts(&cfg), [".example.com"]);
    assert_eq!(
        policy.dest.check(&name("www.extra.example"), 443),
        Err(Refusal::NotListed)
    );
    assert_eq!(
        policy.dest.check(&name("blocked.example"), 443),
        Err(Refusal::NotListed)
    );
    assert!(imported
        .notes
        .iter()
        .any(|n| n.line == 8 && n.why.contains("kept as a deny")));
}

#[test]
fn an_acl_or_an_include_inside_an_if_block_is_not_carried() {
    let d = dir();
    write(
        &d,
        "more.conf",
        "acl more dstdomain .more.example\nhttp_access allow lan more\n",
    );
    let main = write(
        &d,
        "squid.conf",
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com
acl wide dstdomain .wide.example
if ${process_number} = 1
include more.conf
acl wide dstdomain .wider.example
endif
http_access allow lan sites
http_access allow lan wide
http_access deny all
",
    );
    let imported = import(&main).unwrap();
    let (cfg, _) = load(&imported.toml);
    // The include's allow is dropped; `wide`, extended inside the block, matches nothing.
    assert_eq!(hosts(&cfg), [".example.com"]);
    assert!(imported
        .unmapped
        .iter()
        .any(|u| u.line == 6 && u.why.contains("inside an if/else block")));
    assert!(imported
        .unmapped
        .iter()
        .any(|u| u.file.ends_with("more.conf") && u.line == 2));

    // Unbalanced, as Squid refuses it.
    for (text, why) in [
        ("endif\n", "endif without if"),
        ("else\n", "else without if"),
        ("if true\nhttp_port 3128\n", "without its endif"),
    ] {
        let err = format!("{:#}", import_text(text).unwrap_err());
        assert!(err.contains(why), "{err}");
    }
}

#[test]
fn a_cache_peers_password_never_reaches_stderr_or_the_output() {
    let d = dir();
    let conf = write(
        &d,
        "squid.conf",
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com
cache_peer parent.example parent 3128 0 no-query login=alice:s3cr3t-pw default
cache_peer quoted.example parent 3128 0 no-query \"login=bob:qu0ted s3cr3t-tail\" default
http_access allow lan sites
http_access deny all
",
    );
    let bin = env!("CARGO_BIN_EXE_edgeguard");
    let out = std::process::Command::new(bin)
        .args(["egress", "import"])
        .arg(&conf)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cache_peer parent.example"), "{err}");
    assert!(err.contains("login=<redacted>"), "{err}");
    assert!(!err.contains("s3cr3t"), "{err}");
    assert!(!err.contains("bob:") && !err.contains("qu0ted"), "{err}");
    let toml = d.join("out.toml");
    let out = std::process::Command::new(bin)
        .args(["egress", "import", "--partial", "-o"])
        .arg(&toml)
        .arg(&conf)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let written = std::fs::read_to_string(&toml).unwrap();
    assert!(written.contains("login=<redacted>"), "{written}");
    for text in [written.as_str(), &String::from_utf8_lossy(&out.stderr)] {
        assert!(!text.contains("s3cr3t"), "{text}");
        assert!(!text.contains("alice:"), "{text}");
        assert!(!text.contains("bob:") && !text.contains("qu0ted"), "{text}");
    }
}

#[test]
fn include_patterns_and_lists_are_read_in_squids_order() {
    let d = dir();
    write(
        &d,
        "conf.d/00-acls.conf",
        "acl lan src 10.0.0.0/8\nacl sites dstdomain .example.com blocked.example\n\
         acl blocked dstdomain blocked.example\n",
    );
    // Sorted by name: the deny comes before the allow, so blocked.example is not granted.
    write(&d, "conf.d/a-deny.conf", "http_access deny blocked\n");
    write(&d, "conf.d/b-allow.conf", "http_access allow lan sites\n");
    // Not matched: another suffix, and a hidden file.
    write(&d, "conf.d/c-allow.txt", "http_access allow all\n");
    write(&d, "conf.d/.d-allow.conf", "http_access allow all\n");
    write(&d, "end.conf", "http_access deny all\n");
    write(&d, "port.conf", "http_port 3130\n");
    let main = write(
        &d,
        "squid.conf",
        "include conf.d/*.conf\ninclude port.conf end.conf\n",
    );
    let imported = import(&main).unwrap();
    assert!(imported.unmapped.is_empty(), "{:#?}", imported.unmapped);
    let (cfg, policy) = load(&imported.toml);
    assert_eq!(cfg.egress.listen, "0.0.0.0:3130");
    assert_eq!(hosts(&cfg), [".example.com"]);
    assert_eq!(
        policy.dest.check(&name("blocked.example"), 443),
        Err(Refusal::NotListed)
    );

    // What cannot be expanded is refused, --partial or not: a skipped file could hold a deny.
    for (text, why) in [
        ("include nothing/*.conf\n", "nothing/*.conf"),
        ("include conf.d/*.none\n", "matches no file"),
        ("include */x.conf\n", "a pattern in a directory name"),
        ("include end.conf missing.conf\n", "missing.conf"),
    ] {
        let p = write(&d, "bad.conf", text);
        let e = import(&p).unwrap_err();
        let err = format!("{e:#}");
        assert!(err.contains(why), "{text}: {err}");
        // An error (exit 2), not a list of lines --partial could skip.
        assert!(e.downcast_ref::<Refused>().is_none(), "{err}");
    }
}

/// A file whose name is not UTF-8 is still one glob(3) returns and Squid reads: the deny it holds
/// must be read, in byte order, not skipped (which would leave the later allow wider than Squid).
#[cfg(unix)]
#[test]
fn an_include_pattern_reads_a_file_whose_name_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let d = dir();
    write(
        &d,
        "conf.d/00-acls.conf",
        "acl lan src 10.0.0.0/8\nacl sites dstdomain .example.com blocked.example\n\
         acl blocked dstdomain blocked.example\n",
    );
    // "a-deny-\xff.conf": sorted before b-allow.conf by its bytes.
    let odd = d
        .join("conf.d")
        .join(std::ffi::OsStr::from_bytes(b"a-deny-\xff.conf"));
    std::fs::write(&odd, "http_access deny blocked\n").unwrap();
    write(&d, "conf.d/b-allow.conf", "http_access allow lan sites\n");
    write(&d, "end.conf", "http_access deny all\n");
    let main = write(
        &d,
        "squid.conf",
        "include conf.d/*.conf\ninclude end.conf\n",
    );
    let imported = import(&main).unwrap();
    assert!(imported.unmapped.is_empty(), "{:#?}", imported.unmapped);
    let (_, policy) = load(&imported.toml);
    assert_eq!(
        policy.dest.check(&name("blocked.example"), 443),
        Err(Refusal::NotListed),
        "the deny in the non-UTF-8 file was skipped"
    );
}

#[test]
fn dst_all_is_every_destination() {
    // A deny of `dst all` denies everything after it: no grant is left.
    let (_, cfg, _) = clean(
        "acl lan src 10.0.0.0/8
acl alldst dst all
acl sites dstdomain .example.com
http_access deny alldst
http_access allow lan sites
http_access deny all
",
    );
    assert!(cfg.egress.allow.is_empty(), "{:?}", cfg.egress.allow);
}

#[test]
fn proxy_auth_in_any_case_is_not_carried() {
    let imported = import_text(
        "auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd
acl lan src 10.0.0.0/8
acl auth proxy_auth REQUIRED
acl banned proxy_auth -i alice
acl sites dstdomain .example.com
http_access deny banned
http_access allow lan auth sites
http_access deny all
",
    )
    .unwrap();
    assert!(
        imported
            .unmapped
            .iter()
            .any(|u| u.line == 4 && u.why.contains("any case")),
        "{:#?}",
        imported.unmapped
    );
    // With --partial the deny is taken to match every request it could: nothing is granted,
    // so ALICE is not let through where Squid refused her.
    let (cfg, _) = load(&imported.toml);
    assert!(cfg.egress.allow.is_empty(), "{}", imported.toml);
    assert!(cfg.egress.principal.is_empty());
}

#[test]
fn squid_7s_predefined_connect_acl_is_known() {
    let (_, cfg, policy) = clean(
        "acl lan src 10.0.0.0/8
acl SSL_ports port 443
acl sites dstdomain .example.com
http_access deny CONNECT !SSL_ports
http_access allow lan sites
http_access deny all
",
    );
    assert_eq!(cfg.egress.ports, [443]);
    assert_eq!(policy.dest.check(&name("www.example.com"), 443), Ok(()));
}

#[test]
fn no_rules_is_an_empty_list() {
    let (imported, cfg, _) = clean("http_port 3128\n");
    assert!(cfg.egress.allow.is_empty());
    assert!(imported.toml.contains("allow = []"));
}

#[test]
fn a_wide_port_range_is_narrowed_and_said() {
    let (imported, cfg, _) = clean(
        "acl lan src 10.0.0.0/8
acl sites dstdomain .example.com
http_access allow lan sites
http_access deny all
",
    );
    // No port rule: Squid allowed every port. eggrd lists ports, so 80 and 443 are kept.
    assert_eq!(cfg.egress.ports, [80, 443]);
    assert!(imported
        .notes
        .iter()
        .any(|n| n.line == 3 && n.why.contains("narrowed: it allows 65535 ports")));
}
