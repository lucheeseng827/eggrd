//! `edgeguard egress import squid.conf`: a Squid forward-proxy config as an `[egress]` section
//! (I5, `docs/EGRESS-MODE.md` §4.5).
//!
//! # What it reads
//!
//! - `acl NAME src|dst|dstdomain|port|proxy_auth|method VALUE...`, values from a quoted file
//!   (`"/etc/squid/sites.txt"`) too, and the built-in `all`, `localhost`, `to_localhost`,
//!   `to_linklocal`, `manager` and (Squid 7's) `CONNECT`;
//! - `http_access allow|deny [!]acl...`, in order;
//! - `http_port [address:]port`, which becomes `listen`;
//! - `include FILE...`, each a file or a glob pattern (`conf.d/*.conf`, expanded and sorted as
//!   Squid's glob(3) does), relative to the file that includes it, at most [`MAX_DEPTH`] deep,
//!   and never a file already being read (a cycle is an error). A file named that cannot be read,
//!   or a pattern that matches nothing or has a wildcard in a directory part, is an error, with
//!   `--partial` too: a skipped file could hold a deny;
//! - `auth_param basic ...` (`auth = "basic"`), `access_log ... squid` (`log_format = "squid"`),
//!   and what has nothing to carry (the cache, the process's own files).
//!
//! Every other line, and every value it cannot read, is listed with its file and line
//! ([`Imported::unmapped`]): `url_regex`, `dstdom_regex`, `ssl_bump`, `time`,
//! `external_acl_type`, `deny_info`, delay pools, a parent (`cache_peer`), anything unknown.
//!
//! Lines are read as Squid reads them (`parseOneConfigFile` in Squid's `src/cache_cf.cc`): a
//! line whose first non-blank is `#` is a comment, skipped before continuations are joined, so it
//! never goes on to the next line (`# note \` leaves the next directive a directive) and never
//! ends a directive that goes on past it; a line ending in `\` goes on with the next line that is
//! not a comment or blank; a directive still going on at the end of its file is dropped, as Squid
//! drops it, and noted.
//!
//! An `http_access` rule uses each ACL's final definition: Squid's rule holds the ACL itself, so
//! an `acl` line further down with the same name extends it for the rules above it too.
//!
//! `if`/`else`/`endif` (Squid's conditionals) are not carried, as eggrd's config has none. With
//! `--partial`, a line inside a block, or in a file included from one, is read so that the output
//! is right whichever way the condition went: an allow is dropped (it matches nothing), a deny
//! is kept as a deny (taking requests away only narrows), an ACL defined or extended inside one
//! is not carried (so it narrows wherever it is used), and every other line is not carried.
//!
//! # The reduction: an ordered list to an allow-list
//!
//! Squid takes the first `http_access` rule whose ACLs all match; with none, the opposite of the
//! last rule. eggrd has no deny rules: a request passes when its client is in `sources`, it signed
//! in (with `auth = "basic"`), and its destination and port are on its list. So the rules are
//! reduced to the set of requests Squid allows, and that set must have eggrd's shape.
//!
//! 1. **Each rule is a product.** A request has five dimensions: client address, user, method
//!    (`CONNECT`, or anything else, plain `http://`), destination, port. An ACL constrains one;
//!    a rule's ACLs, all of which must match, intersect per dimension (`!` takes the complement).
//! 2. **An allow rule passes what it matches minus every earlier deny rule.** Split by method
//!    (one part for `CONNECT`, one for plain `http://`), each part has each earlier deny rule
//!    taken out, in order. Against a deny rule, each dimension is *inside* it, *outside* it or
//!    *partly* in it. Any dimension outside: the deny rule does not touch the part. All inside:
//!    the part is denied whole and dropped. Exactly one partly: that dimension loses what the deny
//!    rule covers (`deny !Safe_ports` keeps the safe ports; `deny !auth` asks for credentials).
//!    Two or more partly: refused, as no allow-list says "these clients, those sites, except
//!    when both". A difference eggrd's lists cannot write is refused too: a name list minus a name
//!    under one of its entries (`.example.com` minus `bad.example.com`), or every destination
//!    minus some (`deny bad_sites` before `allow localnet`).
//! 3. **A deny of internal addresses only is already eggrd's.** A deny rule whose destinations are
//!    all ranges `public_only` refuses (`to_localhost`, `to_linklocal`, `dst 10.0.0.0/8`), taken
//!    from a part that lists none of them as a `cidr`, removes nothing eggrd would let through:
//!    `public_only = true` refuses those addresses, for a name that resolves to one too.
//! 4. **The end.** A last rule that is a deny matching every request (`deny all`) is the usual
//!    end and maps cleanly. A last rule that is an allow makes Squid deny the rest, as eggrd does.
//!    A last deny that does not match every request makes Squid allow what no rule matched:
//!    refused, as eggrd cannot allow "everything else".
//! 5. **The parts must have eggrd's shape.** `sources` applies to every destination, so the parts
//!    (with their clients merged where all else is equal) must share one client set: refused
//!    otherwise. `auth` applies to every request, so either every part needs a user or none does:
//!    refused otherwise. Parts for any signed-in user make the default list; a part naming users
//!    goes on each of their `[[egress.principal]]` lists, which also get the default list (eggrd's
//!    principal list replaces the default, so it is copied in).
//! 6. **One list for both methods.** eggrd's list decides `CONNECT` and plain `http://` alike,
//!    except that an entry with `connect_only = true` admits `CONNECT` only. The list is made
//!    from the `CONNECT` parts; each entry's ports that plain `http://` may also use there (inside
//!    a plain part's destination, on its ports) stay an ordinary entry, and the rest become a
//!    `connect_only` entry (noted), so plain `http://` reaches nothing Squid refused it. Plain
//!    `http://` that Squid allowed where `CONNECT` was denied (the stock `deny CONNECT
//!    !SSL_ports` with port 80 allowed) is not carried, as listing it would open tunnels Squid
//!    refused: noted as narrowed.
//!
//! What is narrowed rather than refused, each noted: a destination port set of more than
//! [`MAX_PORTS`] ports (eggrd lists ports one by one) keeps only 80 and 443; `dst` lists
//! addresses for IP-literal destinations only, where Squid also matched the address a name
//! resolved to; the cache manager (`manager`) is nothing eggrd serves. The output never allows a
//! request the Squid config refused.
//!
//! With `--partial`, an ACL that is not carried counts as matching nothing in an allow rule and
//! as matching everything it could in a deny rule, so the partial output narrows, never widens.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::access::Cidr;
use crate::hosts::is_host_name;

/// How deep `include` may go, as Squid allows.
pub const MAX_DEPTH: usize = 16;

/// A destination port set larger than this is narrowed to 80 and 443: eggrd's `ports` lists each
/// port, and a range such as `1025-65535` is not a list to write out.
pub const MAX_PORTS: usize = 64;

/// One line of the Squid config, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The file, as given or as `include` resolved it.
    pub file: String,
    /// Its line number (the first, for a line continued with `\`).
    pub line: usize,
    /// The directive, as written.
    pub text: String,
    /// Why it is not carried, or what changed.
    pub why: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: {}\n    {}",
            self.file, self.line, self.text, self.why
        )
    }
}

/// The `http_access` list does not reduce to an allow-list (the module's doc says when). Never
/// written out, with `--partial` or without.
#[derive(Debug, Clone)]
pub struct Refused(pub Finding);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the http_access rules do not reduce to an allow-list, so nothing was written:\n{}",
            self.0
        )
    }
}

impl std::error::Error for Refused {}

/// What the import came to.
#[derive(Debug, Clone)]
pub struct Imported {
    /// The `[egress]` section (and `[[egress.principal]]` tables), with the notes and the lines
    /// not carried as comments at its top.
    pub toml: String,
    /// Lines that are not carried, each with why. Without `--partial`, any one fails the import.
    pub unmapped: Vec<Finding>,
    /// What changed on the way: narrowed, dropped as meaningless to eggrd, or to be done by hand.
    pub notes: Vec<Finding>,
}

/// Import `path`. `Err` when a file cannot be read, an include cycles or goes too deep, or the
/// rules do not reduce ([`Refused`], which the error downcasts to). Lines it cannot map are in
/// [`Imported::unmapped`]; the caller decides whether they fail it (`--partial`).
pub fn import(path: &Path) -> Result<Imported> {
    let mut directives = Vec::new();
    let mut stack = Vec::new();
    let mut m = Mapper::default();
    read(
        path,
        &path.display().to_string(),
        0,
        false,
        &mut stack,
        &mut directives,
        &mut m.notes,
    )?;
    for d in &directives {
        m.directive(d)?;
    }
    m.finish()
}

// ---------------------------------------------------------------------------------------------
// Reading: lines, continuations, comments, words, include.

#[derive(Debug, Clone)]
struct Directive {
    file: String,
    line: usize,
    text: String,
    /// The directory `include` and a quoted value file are relative to.
    dir: PathBuf,
    words: Vec<Word>,
    /// Inside an `if`/`else`/`endif` block (or a file included from one): whether Squid applies
    /// it depends on the condition, which the import does not decide.
    conditional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Word {
    Plain(String),
    /// `"..."`: in an ACL's values, a file to read them from.
    Quoted(String),
}

impl Word {
    fn text(&self) -> &str {
        match self {
            Word::Plain(s) | Word::Quoted(s) => s,
        }
    }
}

impl Directive {
    fn at(&self, why: impl Into<String>) -> Finding {
        Finding {
            file: self.file.clone(),
            line: self.line,
            text: self.text.clone(),
            why: why.into(),
        }
    }

    fn word(&self, i: usize) -> Option<&str> {
        self.words.get(i).map(Word::text)
    }
}

/// Read `path` into `out`, its includes in place. `conditional`: the file is included from inside
/// an `if` block. What Squid drops without a word (a directive continued past the end of its
/// file) goes into `notes`.
fn read(
    path: &Path,
    shown: &str,
    depth: usize,
    conditional: bool,
    stack: &mut Vec<PathBuf>,
    out: &mut Vec<Directive>,
    notes: &mut Vec<Finding>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("{shown}: included more than {MAX_DEPTH} levels deep");
    }
    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if stack.contains(&key) {
        bail!("{shown}: include cycle (the file includes itself, directly or through another)");
    }
    let raw = std::fs::read(path).with_context(|| format!("reading {shown}"))?;
    let text = String::from_utf8_lossy(&raw);
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    stack.push(key);
    // Squid's own reading (`parseOneConfigFile`, `src/cache_cf.cc`), line by line: everything from
    // the first `\r` goes; leading blanks go; a line that is then empty or starts with `#` is
    // skipped whole, before and apart from any continuation, so a comment never goes on to the
    // next line and never ends a directive that does; a line ending in `\` goes on with the next
    // line Squid keeps, its leading blanks dropped; a directive still going on at the end of its
    // file is dropped.
    let mut pending: Option<(usize, String)> = None;
    // `if` blocks open in this file (Squid keeps them per file, as here).
    let mut open_ifs = 0usize;
    for (i, physical) in text.split('\n').enumerate() {
        let physical = physical.split('\r').next().unwrap_or_default();
        let physical = physical.trim_start_matches(is_squid_space);
        if physical.is_empty() || physical.starts_with('#') {
            continue;
        }
        let (first, mut line) = match pending.take() {
            Some((first, so_far)) => (first, so_far),
            None => (i, String::new()),
        };
        line.push_str(physical);
        if let Some(rest) = line.strip_suffix('\\') {
            pending = Some((first, rest.to_string()));
            continue;
        }
        let trimmed = line.trim_end_matches(is_squid_space);
        let words = split_words(trimmed);
        let keyword = words
            .first()
            .map(Word::text)
            .unwrap_or_default()
            .to_string();
        match keyword.as_str() {
            "if" => open_ifs += 1,
            "else" | "endif" if open_ifs == 0 => bail!(
                "{shown}:{}: {keyword} without if (Squid refuses this config)",
                first + 1
            ),
            "endif" => open_ifs -= 1,
            _ => {}
        }
        let d = Directive {
            file: shown.to_string(),
            line: first + 1,
            text: redact(trimmed),
            dir: dir.clone(),
            words,
            // `if`, `else` and `endif` are inside it too: listed as not carried.
            conditional: conditional || open_ifs > 0 || keyword == "endif",
        };
        if d.word(0) == Some("include") && d.words.len() > 1 {
            // Squid's `parseManyConfigFiles`: each word a file or a glob(3) pattern, in order,
            // each pattern's files sorted; a pattern matching nothing is fatal. A file that is
            // not read is never skipped: a deny in it would be lost.
            for w in &d.words[1..] {
                let pattern = w.text();
                let files = expand_include(&dir, pattern)
                    .with_context(|| format!("{}:{}: include {pattern}", d.file, d.line))?;
                for file in files {
                    let shown_inner = file.display().to_string();
                    // Squid reads an include inside an `if` block only when the block holds, so
                    // what it brings in is as conditional as the line.
                    read(
                        &file,
                        &shown_inner,
                        depth + 1,
                        d.conditional,
                        stack,
                        out,
                        notes,
                    )
                    .with_context(|| format!("{}:{}: include {pattern}", d.file, d.line))?;
                }
            }
            continue;
        }
        out.push(d);
    }
    if let Some((first, so_far)) = pending {
        notes.push(Finding {
            file: shown.to_string(),
            line: first + 1,
            text: redact(so_far.trim_end_matches(is_squid_space)),
            why: "ends in `\\` at the end of its file, so Squid drops it; so does the import"
                .into(),
        });
    }
    if open_ifs > 0 {
        bail!("{shown}: an if without its endif (Squid refuses this config)");
    }
    stack.pop();
    Ok(())
}

/// The files one word of `include` names, in the order Squid reads them. Relative to `dir` (the
/// including file's directory). A word without `*`, `?` or `[` is that file. A pattern is
/// expanded as glob(3) expands it: in its last part only (a pattern in a directory part is an
/// error here, not read), sorted by name, a name starting with `.` only for a pattern that does;
/// no match is an error, as it is fatal to Squid.
fn expand_include(dir: &Path, pattern: &str) -> Result<Vec<PathBuf>> {
    let wild = |s: &str| s.contains(['*', '?', '[']);
    if !wild(pattern) {
        return Ok(vec![dir.join(pattern)]);
    }
    let (parent, last) = match pattern.rsplit_once('/') {
        Some((p, l)) => (dir.join(if p.is_empty() { "/" } else { p }), l),
        None => (dir.to_path_buf(), pattern),
    };
    if pattern.rsplit_once('/').is_some_and(|(p, _)| wild(p)) {
        bail!(
            "{pattern}: a pattern in a directory name is not read by the import (list the \
             directories, or the files)"
        );
    }
    let entries = std::fs::read_dir(&parent)
        .with_context(|| format!("{pattern}: reading {}", parent.display()))?;
    // Names are matched and sorted as raw bytes, as glob(3) sees them: a name that is not UTF-8 is
    // still a file Squid reads, and skipping it could drop a deny it holds.
    let mut names: Vec<(Vec<u8>, std::ffi::OsString)> = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("{pattern}: reading {}", parent.display()))?;
        let name = entry.file_name();
        let raw = name_bytes(&name).with_context(|| {
            format!(
                "{pattern}: {} holds a file name the import cannot read as bytes; rename it, or \
                 list the files",
                parent.display()
            )
        })?;
        if raw.first() == Some(&b'.') && !last.starts_with('.') {
            continue;
        }
        if glob_match(last.as_bytes(), &raw) {
            names.push((raw, name));
        }
    }
    if names.is_empty() {
        bail!("{pattern}: matches no file (Squid refuses this config too)");
    }
    // glob(3) sorts; byte order, as the C locale's collation.
    names.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(names.into_iter().map(|(_, n)| parent.join(n)).collect())
}

/// A file name's bytes as glob(3) sees them: the raw bytes on Unix. Elsewhere a name must be
/// UTF-8, and one that is not is an error rather than skipped (Squid is a Unix program).
#[cfg(unix)]
fn name_bytes(name: &std::ffi::OsStr) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Ok(name.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn name_bytes(name: &std::ffi::OsStr) -> Result<Vec<u8>> {
    name.to_str()
        .map(|s| s.as_bytes().to_vec())
        .ok_or_else(|| anyhow::anyhow!("{name:?} is not UTF-8"))
}

/// fnmatch(3) on one path part: `*`, `?`, `[...]` (with `!` or `^` to negate, and ranges), and
/// `\` quoting the next byte.
fn glob_match(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0, 0);
    // Where the last `*` was, and where in `s` it would next take one more byte from.
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        let step = match p.get(pi) {
            Some(b'*') => {
                star = Some((pi + 1, si));
                pi += 1;
                continue;
            }
            Some(b'?') => Some(pi + 1),
            Some(b'[') => match class(&p[pi..], s[si]) {
                Some((true, len)) => Some(pi + len),
                Some((false, _)) => None,
                // No closing `]`: a literal `[`.
                None => (s[si] == b'[').then_some(pi + 1),
            },
            Some(b'\\') if pi + 1 < p.len() => (p[pi + 1] == s[si]).then_some(pi + 2),
            Some(&c) => (c == s[si]).then_some(pi + 1),
            None => None,
        };
        match step {
            Some(next) => {
                pi = next;
                si += 1;
            }
            None => match star {
                Some((sp, ss)) => {
                    pi = sp;
                    si = ss + 1;
                    star = Some((sp, ss + 1));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// A `[...]` at the start of `p` against `c`: whether it matches, and its length; `None` when it
/// has no closing `]`.
fn class(p: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(p.get(i), Some(b'!' | b'^'));
    if negate {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    loop {
        let lo = *p.get(i)?;
        if lo == b']' && !first {
            return Some((hit != negate, i + 1));
        }
        first = false;
        if p.get(i + 1) == Some(&b'-') && p.get(i + 2).is_some_and(|&b| b != b']') {
            let hi = p[i + 2];
            hit |= lo <= c && c <= hi;
            i += 3;
        } else {
            hit |= lo == c;
            i += 1;
        }
    }
}

/// The line as a finding shows it: from the first option that can carry a credential
/// (`cache_peer ... login=user:password`, and any `name=value` whose name says login, pass,
/// secret, token or key) to the end of the line, replaced, quoted values spanning words included,
/// so no part of it reaches stderr or the output's comments.
fn redact(line: &str) -> String {
    let secret = |key: &str| {
        let key = key.to_ascii_lowercase();
        ["login", "pass", "secret", "token", "key"]
            .iter()
            .any(|s| key.contains(s))
    };
    let words: Vec<&str> = line
        .split(is_squid_space)
        .filter(|w| !w.is_empty())
        .collect();
    if !words
        .iter()
        .any(|w| w.split_once('=').is_some_and(|(k, _)| secret(k)))
    {
        return line.to_string();
    }
    // Everything from the first credential-bearing option to the end of the line goes: with
    // `configuration_includes_quoted_values on`, a quoted value (`"login=alice:first second"`)
    // spans words, so masking word by word would leave its tail. What precedes it (the directive,
    // the peer's host and ports) is kept for the finding to name.
    let mut out = Vec::with_capacity(words.len());
    for w in &words {
        match w.split_once('=') {
            Some((k, _)) if secret(k) => {
                out.push(format!("{k}=<redacted>"));
                out.push("<rest of line redacted>".to_string());
                break;
            }
            _ => out.push(w.to_string()),
        }
    }
    out.join(" ")
}

/// A blank to Squid (`xisspace`): the C locale's `isspace`.
fn is_squid_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// Words split on blanks; `"..."` is one word, quotes removed.
fn split_words(line: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('"') {
            let end = after.find('"').unwrap_or(after.len());
            words.push(Word::Quoted(after[..end].to_string()));
            rest = after.get(end + 1..).unwrap_or("").trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            words.push(Word::Plain(rest[..end].to_string()));
            rest = rest[end..].trim_start();
        }
    }
    words
}

// ---------------------------------------------------------------------------------------------
// The algebra: sets per dimension, and how a set relates to another.

/// How one item relates to another: the same, inside it, around it, apart, or neither of these
/// (a name and an address: whether the name resolves into the range is not known here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rel {
    Same,
    Sub,
    Sup,
    Disjoint,
    Overlap,
}

trait Item: Clone + PartialEq + fmt::Debug {
    fn rel(&self, other: &Self) -> Rel;
}

/// An address range, either family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Net {
    v6: bool,
    base: u128,
    prefix: u8,
}

impl Net {
    fn bits(self) -> u8 {
        if self.v6 {
            128
        } else {
            32
        }
    }

    /// The first `prefix` bits of an address of this family.
    fn mask(self, prefix: u8) -> u128 {
        let bits = u32::from(self.bits());
        if prefix == 0 {
            return 0;
        }
        let full: u128 = if bits == 128 {
            u128::MAX
        } else {
            (1u128 << bits) - 1
        };
        let host = bits - u32::from(prefix);
        let low = if host == 0 { 0 } else { (1u128 << host) - 1 };
        full & !low
    }

    fn from_cidr(c: Cidr) -> Net {
        match c {
            Cidr::V4 { base, prefix } => Net {
                v6: false,
                base: u128::from(base),
                prefix,
            },
            Cidr::V6 { base, prefix } => Net {
                v6: true,
                base,
                prefix,
            },
        }
    }

    fn is_everything(self) -> bool {
        self.prefix == 0
    }

    fn text(self) -> String {
        if self.v6 {
            format!("{}/{}", std::net::Ipv6Addr::from(self.base), self.prefix)
        } else {
            format!(
                "{}/{}",
                std::net::Ipv4Addr::from(self.base as u32),
                self.prefix
            )
        }
    }

    /// Inside a range `public_only` refuses.
    fn is_not_public(self) -> bool {
        super::dest::NOT_PUBLIC.iter().any(|r| {
            Cidr::parse(r)
                .map(Net::from_cidr)
                .is_ok_and(|r| matches!(self.rel(&r), Rel::Same | Rel::Sub))
        })
    }
}

impl Item for Net {
    fn rel(&self, other: &Net) -> Rel {
        if self.v6 != other.v6 {
            return Rel::Disjoint;
        }
        let p = self.prefix.min(other.prefix);
        let m = self.mask(p);
        if self.base & m != other.base & m {
            Rel::Disjoint
        } else if self.prefix == other.prefix {
            Rel::Same
        } else if self.prefix > other.prefix {
            Rel::Sub
        } else {
            Rel::Sup
        }
    }
}

/// A destination: a name (with every name under it, for Squid's `.example.com`), or addresses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum DstItem {
    Name { name: String, sub: bool },
    Net(Net),
}

/// `name` is `domain` or under it.
fn under(name: &str, domain: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

impl Item for DstItem {
    fn rel(&self, other: &DstItem) -> Rel {
        use DstItem::*;
        match (self, other) {
            (Net(a), Net(b)) => a.rel(b),
            (
                Name {
                    name: a,
                    sub: a_sub,
                },
                Name {
                    name: b,
                    sub: b_sub,
                },
            ) => match (a_sub, b_sub) {
                (false, false) if a == b => Rel::Same,
                (false, false) => Rel::Disjoint,
                (false, true) if under(a, b) => Rel::Sub,
                (true, false) if under(b, a) => Rel::Sup,
                (false, true) | (true, false) => Rel::Disjoint,
                (true, true) if a == b => Rel::Same,
                (true, true) if under(a, b) => Rel::Sub,
                (true, true) if under(b, a) => Rel::Sup,
                (true, true) => Rel::Disjoint,
            },
            _ => Rel::Overlap,
        }
    }
}

/// Who signed in: anyone who did, or one user.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum UserItem {
    AnyUser,
    User(String),
}

impl Item for UserItem {
    fn rel(&self, other: &UserItem) -> Rel {
        match (self, other) {
            (UserItem::AnyUser, UserItem::AnyUser) => Rel::Same,
            (UserItem::User(_), UserItem::AnyUser) => Rel::Sub,
            (UserItem::AnyUser, UserItem::User(_)) => Rel::Sup,
            (UserItem::User(a), UserItem::User(b)) if a == b => Rel::Same,
            _ => Rel::Disjoint,
        }
    }
}

/// One dimension's set: everything, or these items. Operations that eggrd's lists cannot write
/// return `None`.
trait Dim: Clone + fmt::Debug {
    fn all() -> Self;
    fn is_empty(&self) -> bool;
    fn subset_of(&self, o: &Self) -> bool;
    fn disjoint(&self, o: &Self) -> bool;
    fn intersect(&self, o: &Self) -> Option<Self>;
    fn subtract(&self, o: &Self) -> Option<Self>;
    fn union(&self, o: &Self) -> Self;
}

#[derive(Debug, Clone, PartialEq)]
enum Set<I> {
    All,
    Of(Vec<I>),
}

impl<I: Item> Set<I> {
    fn of(items: Vec<I>) -> Set<I> {
        Set::Of(normalise(items))
    }
}

/// Without items inside another or repeated.
fn normalise<I: Item>(items: Vec<I>) -> Vec<I> {
    let mut out: Vec<I> = Vec::new();
    for (i, x) in items.iter().enumerate() {
        let covered = items.iter().enumerate().any(|(j, y)| {
            j != i
                && match x.rel(y) {
                    Rel::Sub => true,
                    Rel::Same => j < i,
                    _ => false,
                }
        });
        if !covered {
            out.push(x.clone());
        }
    }
    out
}

impl<I: Item> Dim for Set<I> {
    fn all() -> Self {
        Set::All
    }

    fn is_empty(&self) -> bool {
        matches!(self, Set::Of(v) if v.is_empty())
    }

    fn subset_of(&self, o: &Self) -> bool {
        match (self, o) {
            (_, Set::All) => true,
            (Set::All, Set::Of(_)) => false,
            (Set::Of(a), Set::Of(b)) => a
                .iter()
                .all(|x| b.iter().any(|y| matches!(x.rel(y), Rel::Same | Rel::Sub))),
        }
    }

    fn disjoint(&self, o: &Self) -> bool {
        match (self, o) {
            (Set::All, Set::All) => false,
            (Set::All, Set::Of(v)) | (Set::Of(v), Set::All) => v.is_empty(),
            (Set::Of(a), Set::Of(b)) => a
                .iter()
                .all(|x| b.iter().all(|y| x.rel(y) == Rel::Disjoint)),
        }
    }

    fn intersect(&self, o: &Self) -> Option<Self> {
        match (self, o) {
            (Set::All, x) | (x, Set::All) => Some(x.clone()),
            (Set::Of(a), Set::Of(b)) => {
                let mut out = Vec::new();
                for x in a {
                    for y in b {
                        match x.rel(y) {
                            Rel::Same | Rel::Sub => out.push(x.clone()),
                            Rel::Sup => out.push(y.clone()),
                            Rel::Disjoint => {}
                            Rel::Overlap => return None,
                        }
                    }
                }
                Some(Set::of(out))
            }
        }
    }

    fn subtract(&self, o: &Self) -> Option<Self> {
        match (self, o) {
            (_, Set::All) => Some(Set::Of(Vec::new())),
            (Set::All, Set::Of(b)) => b.is_empty().then_some(Set::All),
            (Set::Of(a), Set::Of(b)) => {
                let mut out = Vec::new();
                for x in a {
                    if b.iter().any(|y| matches!(x.rel(y), Rel::Same | Rel::Sub)) {
                        continue;
                    }
                    if b.iter().all(|y| x.rel(y) == Rel::Disjoint) {
                        out.push(x.clone());
                        continue;
                    }
                    return None;
                }
                Some(Set::Of(out))
            }
        }
    }

    fn union(&self, o: &Self) -> Self {
        match (self, o) {
            (Set::All, _) | (_, Set::All) => Set::All,
            (Set::Of(a), Set::Of(b)) => Set::of(a.iter().chain(b).cloned().collect()),
        }
    }
}

/// Ports 1-65535, as a bit set: every operation is exact.
#[derive(Clone, PartialEq, Eq)]
struct Ports(Vec<u64>);

impl fmt::Debug for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ports({})", self.text())
    }
}

impl Ports {
    fn none() -> Ports {
        Ports(vec![0; 1024])
    }

    fn add_range(&mut self, lo: u16, hi: u16) {
        for p in lo..=hi {
            if p != 0 {
                self.0[p as usize / 64] |= 1 << (p % 64);
            }
        }
    }

    fn has(&self, p: u16) -> bool {
        self.0[p as usize / 64] & (1 << (p % 64)) != 0
    }

    fn count(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    fn list(&self) -> Vec<u16> {
        (1..=u16::MAX).filter(|p| self.has(*p)).collect()
    }

    fn zip(&self, o: &Ports, f: impl Fn(u64, u64) -> u64) -> Ports {
        Ports(self.0.iter().zip(&o.0).map(|(a, b)| f(*a, *b)).collect())
    }

    /// `80, 443, 1025-65535`.
    fn text(&self) -> String {
        let mut out = Vec::new();
        let mut p = 1u32;
        while p <= 65535 {
            if self.has(p as u16) {
                let lo = p;
                while p < 65535 && self.has((p + 1) as u16) {
                    p += 1;
                }
                out.push(if lo == p {
                    format!("{lo}")
                } else {
                    format!("{lo}-{p}")
                });
            }
            p += 1;
        }
        if out.is_empty() {
            "none".into()
        } else {
            out.join(", ")
        }
    }
}

impl Dim for Ports {
    fn all() -> Self {
        let mut p = Ports::none();
        p.add_range(1, u16::MAX);
        p
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }

    fn subset_of(&self, o: &Self) -> bool {
        self.zip(o, |a, b| a & !b).is_empty()
    }

    fn disjoint(&self, o: &Self) -> bool {
        self.zip(o, |a, b| a & b).is_empty()
    }

    fn intersect(&self, o: &Self) -> Option<Self> {
        Some(self.zip(o, |a, b| a & b))
    }

    fn subtract(&self, o: &Self) -> Option<Self> {
        Some(self.zip(o, |a, b| a & !b))
    }

    fn union(&self, o: &Self) -> Self {
        self.zip(o, |a, b| a | b)
    }
}

/// The method: `CONNECT`, plain `http://` (any other method), or both. Bits, so exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Methods(u8);

const CONNECT: u8 = 1;
const PLAIN: u8 = 2;

impl Dim for Methods {
    fn all() -> Self {
        Methods(CONNECT | PLAIN)
    }
    fn is_empty(&self) -> bool {
        self.0 == 0
    }
    fn subset_of(&self, o: &Self) -> bool {
        self.0 & !o.0 == 0
    }
    fn disjoint(&self, o: &Self) -> bool {
        self.0 & o.0 == 0
    }
    fn intersect(&self, o: &Self) -> Option<Self> {
        Some(Methods(self.0 & o.0))
    }
    fn subtract(&self, o: &Self) -> Option<Self> {
        Some(Methods(self.0 & !o.0))
    }
    fn union(&self, o: &Self) -> Self {
        Methods(self.0 | o.0)
    }
}

/// One dimension of a rule: what its ACLs say, or the complement of it (`!acl`).
#[derive(Debug, Clone)]
enum Cons<D> {
    Pos(D),
    Neg(D),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Inside,
    Outside,
    Partly,
}

impl<D: Dim> Cons<D> {
    fn everything() -> Self {
        Cons::Pos(D::all())
    }

    /// Both must hold. `None`: not a set eggrd's lists can write.
    fn and(&self, o: &Cons<D>) -> Option<Cons<D>> {
        match (self, o) {
            (Cons::Pos(a), Cons::Pos(b)) => a.intersect(b).map(Cons::Pos),
            // Everything but `b`: kept as a complement, for the caller to judge.
            (Cons::Pos(a), Cons::Neg(b)) | (Cons::Neg(b), Cons::Pos(a))
                if D::all().subset_of(a) =>
            {
                Some(Cons::Neg(b.clone()))
            }
            (Cons::Pos(a), Cons::Neg(b)) | (Cons::Neg(b), Cons::Pos(a)) => {
                a.subtract(b).map(Cons::Pos)
            }
            (Cons::Neg(a), Cons::Neg(b)) => Some(Cons::Neg(a.union(b))),
        }
    }

    /// Whether `t` is inside this, outside it, or partly in it.
    fn class(&self, t: &D) -> Class {
        let (inside, outside) = match self {
            Cons::Pos(r) => (t.subset_of(r), t.disjoint(r)),
            Cons::Neg(r) => (t.disjoint(r), t.subset_of(r)),
        };
        match (inside, outside) {
            (true, _) => Class::Inside,
            (false, true) => Class::Outside,
            (false, false) => Class::Partly,
        }
    }

    /// `t` without what this covers.
    fn remove_from(&self, t: &D) -> Option<D> {
        match self {
            Cons::Pos(r) => t.subtract(r),
            Cons::Neg(r) => t.intersect(r),
        }
    }

    /// As a plain set, for an allow rule. `None`: a complement eggrd's lists cannot write.
    fn positive(&self) -> Option<D> {
        match self {
            Cons::Pos(d) => Some(d.clone()),
            Cons::Neg(r) => D::all().subtract(r),
        }
    }

    fn is_everything(&self) -> bool {
        match self {
            Cons::Pos(d) => D::all().subset_of(d),
            Cons::Neg(r) => r.is_empty(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// ACLs and rules.

#[derive(Debug, Clone)]
enum Acl {
    /// `all`: every request.
    All,
    Src(Set<Net>),
    Dst(Set<DstItem>),
    Port(Ports),
    User(Set<UserItem>),
    Method(Methods),
    /// The cache manager: nothing eggrd serves.
    Manager,
    /// Not carried; why.
    Unmapped(String),
}

#[derive(Debug, Clone)]
struct Defined {
    /// The ACL type as written (`dstdomain`), so a second line of another type is caught.
    ty: String,
    acl: Acl,
}

/// A rule's ACLs, per dimension.
#[derive(Debug, Clone)]
struct Shape {
    src: Cons<Set<Net>>,
    user: Cons<Set<UserItem>>,
    method: Cons<Methods>,
    dst: Cons<Set<DstItem>>,
    port: Cons<Ports>,
    /// Matches no request eggrd serves (`!all`, `manager`, an ACL not carried in an allow rule).
    never: bool,
}

impl Shape {
    fn everything() -> Shape {
        Shape {
            src: Cons::everything(),
            user: Cons::everything(),
            method: Cons::everything(),
            dst: Cons::everything(),
            port: Cons::everything(),
            never: false,
        }
    }

    fn matches_everything(&self) -> bool {
        !self.never
            && self.src.is_everything()
            && self.user.is_everything()
            && self.method.is_everything()
            && self.dst.is_everything()
            && self.port.is_everything()
    }
}

/// Part of an allow rule, after the deny rules before it: requests eggrd lets through.
#[derive(Debug, Clone)]
struct Term {
    src: Set<Net>,
    user: Set<UserItem>,
    method: Methods,
    dst: Set<DstItem>,
    port: Ports,
    /// The allow rule it came from.
    from: usize,
}

impl Term {
    /// Lets nothing through.
    fn is_empty(&self) -> bool {
        self.src.is_empty()
            || self.user.is_empty()
            || self.method.is_empty()
            || self.dst.is_empty()
            || self.port.is_empty()
    }
}

#[derive(Debug, Clone)]
struct Rule {
    allow: bool,
    shape: Shape,
    /// Index into `Mapper::rules_at`.
    at: usize,
}

#[derive(Default)]
struct Mapper {
    acls: HashMap<String, Defined>,
    /// The `http_access` lines in order, each with the ACL names not defined above it, for
    /// [`Mapper::finish`] to read against the ACLs' final definitions.
    access: Vec<(Directive, Vec<String>)>,
    /// Each `http_access` line, for findings.
    rules_at: Vec<Finding>,
    rules: Vec<Rule>,
    listen: Option<String>,
    listen_at: Option<Finding>,
    log_squid: bool,
    access_log_seen: bool,
    auth_basic: bool,
    unmapped: Vec<Finding>,
    notes: Vec<Finding>,
    /// The files in the order they were first read, to list findings in file order.
    files: Vec<String>,
}

fn builtin(name: &str) -> Option<Acl> {
    let nets = |v: &[&str]| {
        Set::of(
            v.iter()
                .filter_map(|s| Cidr::parse(s).ok().map(Net::from_cidr))
                .collect(),
        )
    };
    Some(match name {
        "all" => Acl::All,
        "localhost" => Acl::Src(nets(&["127.0.0.1/32", "::1/128"])),
        "to_localhost" => Acl::Dst(Set::of(
            nets(&["127.0.0.0/8", "0.0.0.0/32", "::1/128", "::/128"])
                .items()
                .into_iter()
                .map(DstItem::Net)
                .collect(),
        )),
        "to_linklocal" => Acl::Dst(Set::of(
            nets(&["169.254.0.0/16", "fe80::/10"])
                .items()
                .into_iter()
                .map(DstItem::Net)
                .collect(),
        )),
        "manager" => Acl::Manager,
        // Predefined by Squid 7 (`method CONNECT`); older configs define it themselves, which
        // takes the place of this.
        "CONNECT" => Acl::Method(Methods(CONNECT)),
        _ => return None,
    })
}

impl<I: Item> Set<I> {
    fn items(self) -> Vec<I> {
        match self {
            Set::All => Vec::new(),
            Set::Of(v) => v,
        }
    }
}

/// Directives with nothing to carry: eggrd does not cache, and keeps no files of its own.
const NOTHING_TO_CARRY: &[&str] = &[
    "cache",
    "cache_dir",
    "cache_mem",
    "cache_log",
    "cache_store_log",
    "cache_swap_low",
    "cache_swap_high",
    "cache_replacement_policy",
    "memory_replacement_policy",
    "maximum_object_size",
    "minimum_object_size",
    "maximum_object_size_in_memory",
    "memory_pools",
    "refresh_pattern",
    "coredump_dir",
    "pid_filename",
    "logfile_rotate",
    "visible_hostname",
    "cache_effective_user",
    "cache_effective_group",
    "cache_mgr",
    "httpd_suppress_version_string",
    "client_db",
];

/// Why a directive eggrd has no counterpart for is not carried.
fn directive_why(name: &str) -> String {
    let why = match name {
        "ssl_bump"
        | "sslcrtd_program"
        | "sslcrtd_children"
        | "sslproxy_cert_error"
        | "sslproxy_flags"
        | "sslproxy_options"
        | "tls_outgoing_options" => {
            "eggrd never decrypts a tunnel (no TLS interception), so there is nothing to bump"
        }
        "https_port" => "eggrd's egress listener speaks plain HTTP to its clients",
        "deny_info" => {
            "eggrd's refusal is a fixed 403 with X-Eggrd-Egress and a one-line reason; no \
             custom error pages or redirects"
        }
        "external_acl_type" => "eggrd runs no external ACL helpers",
        "delay_pools"
        | "delay_class"
        | "delay_parameters"
        | "delay_access"
        | "delay_initial_bucket_level"
        | "client_delay_pools"
        | "client_delay_parameters"
        | "client_delay_access" => "eggrd does not shape bandwidth (no delay pools)",
        "cache_peer"
        | "cache_peer_access"
        | "never_direct"
        | "always_direct"
        | "prefer_direct"
        | "nonhierarchical_direct" => {
            "a parent proxy: set egress.parent = \"http://[user:pass@]host:port\" by hand \
             (eggrd always goes through it once set, as with never_direct allow all)"
        }
        "url_rewrite_program"
        | "url_rewrite_children"
        | "url_rewrite_access"
        | "store_id_program" => "eggrd does not rewrite URLs",
        "icap_enable" | "icap_service" | "adaptation_access" | "ecap_enable" | "ecap_service" => {
            "eggrd does no content adaptation"
        }
        "http_reply_access" => "eggrd does not filter responses",
        "request_header_access"
        | "reply_header_access"
        | "request_header_replace"
        | "request_header_add" => {
            "eggrd removes the hop-by-hop headers and adds Via; it has no header rules of its own"
        }
        "tcp_outgoing_address" | "tcp_outgoing_tos" | "tcp_outgoing_mark" => {
            "eggrd connects from the address the operating system picks"
        }
        "dns_nameservers" | "dns_v4_first" | "hosts_file" | "positive_dns_ttl"
        | "negative_dns_ttl" => "eggrd uses the system resolver, unchanged",
        "logformat" => {
            "eggrd writes Squid's native line or JSON (egress.log_format), no custom format"
        }
        "shutdown_lifetime" => "set server.drain_timeout by hand",
        "connect_timeout" | "read_timeout" | "client_lifetime" => {
            "set egress.connect_timeout, idle_timeout and max_tunnel_life by hand"
        }
        "if" | "else" | "endif" => {
            "eggrd's config has no conditionals; with --partial, an allow inside the block is \
             dropped, a deny kept as a deny, and any other line in it not carried"
        }
        "include" => "include without a file",
        "icp_port" | "htcp_port" | "snmp_port" | "icp_access" | "htcp_access" | "snmp_access" => {
            "eggrd speaks no ICP, HTCP or SNMP"
        }
        _ => "a directive the importer does not know",
    };
    why.to_string()
}

/// Why a line inside an `if`/`else`/`endif` block is not carried as it is.
const IN_IF: &str = "inside an if/else block: Squid applies it only when the condition holds, \
                     which the import does not decide";

impl Mapper {
    /// An `http_access` line, kept until every `acl` line is read: Squid's rule holds the ACL
    /// itself, so an `acl` line with the same name further down extends it for this rule too.
    /// What must be defined already is the name: Squid refuses a rule naming an ACL not defined
    /// above it, so those names are noted now.
    fn defer_access(&mut self, d: &Directive) {
        let undefined = d
            .words
            .iter()
            .skip(2)
            .map(|w| {
                let t = w.text();
                t.strip_prefix('!').unwrap_or(t)
            })
            .filter(|n| !self.acls.contains_key(*n) && builtin(n).is_none())
            .map(str::to_string)
            .collect();
        self.access.push((d.clone(), undefined));
    }

    fn unmapped(&mut self, d: &Directive, why: impl Into<String>) {
        self.unmapped.push(d.at(why));
    }

    fn note(&mut self, d: &Directive, why: impl Into<String>) {
        self.notes.push(d.at(why));
    }

    fn directive(&mut self, d: &Directive) -> Result<()> {
        if !self.files.contains(&d.file) {
            self.files.push(d.file.clone());
        }
        let name = d.word(0).unwrap_or_default().to_string();
        match name.as_str() {
            "acl" => self.acl(d)?,
            "http_access" => self.defer_access(d),
            "http_port" | "auth_param" | "access_log" if d.conditional => {
                self.unmapped(d, IN_IF.to_string())
            }
            "http_port" => self.http_port(d),
            "auth_param" => self.auth_param(d),
            "access_log" => self.access_log(d),
            n if NOTHING_TO_CARRY.contains(&n) => self.note(
                d,
                "eggrd does not cache and keeps no files of its own: nothing to carry",
            ),
            n => {
                let why = directive_why(n);
                self.unmapped(d, why)
            }
        }
        Ok(())
    }

    fn http_port(&mut self, d: &Directive) {
        if d.words.len() != 2 {
            return self.unmapped(
                d,
                "http_port options (intercept, tproxy, ssl-bump, accel, ...) have no counterpart: \
                 eggrd's egress listener is a plain forward proxy",
            );
        }
        if self.listen.is_some() {
            return self.unmapped(d, "eggrd's egress listener has one address (egress.listen)");
        }
        let raw = d.word(1).unwrap_or_default();
        let listen = if raw.bytes().all(|b| b.is_ascii_digit()) {
            format!("0.0.0.0:{raw}")
        } else {
            raw.to_string()
        };
        match listen.parse::<std::net::SocketAddr>() {
            Ok(addr) if addr.port() != 0 => {
                self.listen = Some(addr.to_string());
                self.listen_at = Some(d.at(""));
            }
            _ => self.unmapped(
                d,
                "not an address:port or a port (a host name is not one: egress.listen binds an \
                 address)",
            ),
        }
    }

    fn auth_param(&mut self, d: &Directive) {
        if d.word(1) != Some("basic") {
            return self.unmapped(
                d,
                "eggrd's proxy authentication is Basic only (egress.auth = \"basic\")",
            );
        }
        self.auth_basic = true;
        if d.word(2) == Some("program") {
            self.note(
                d,
                "Squid's helper checked the passwords; eggrd checks [auth] users (argon2 hashes, \
                 `edgeguard --hash`) and API keys (the user `key`): add each user there",
            );
        }
    }

    fn access_log(&mut self, d: &Directive) {
        if self.access_log_seen {
            return self.unmapped(d, "eggrd writes one access log (stdout)");
        }
        self.access_log_seen = true;
        match d.words.get(1..).unwrap_or_default() {
            [w] if w.text() == "none" => self.note(
                d,
                "eggrd always writes an access line per request; it cannot be turned off",
            ),
            // `access_log <where> [squid]`: the native format.
            [_] => {
                self.log_squid = true;
                self.note(
                    d,
                    "log_format = \"squid\": Squid's native line, on stdout (point the shipper \
                     at the container's output rather than a file)",
                );
            }
            [_, f] if f.text() == "squid" => {
                self.log_squid = true;
                self.note(
                    d,
                    "log_format = \"squid\": Squid's native line, on stdout (point the shipper \
                     at the container's output rather than a file)",
                );
            }
            _ => self.unmapped(
                d,
                "a format other than squid, or an ACL on the log: eggrd writes Squid's native \
                 line or JSON (egress.log_format), every request",
            ),
        }
    }

    fn acl(&mut self, d: &Directive) -> Result<()> {
        let (Some(name), Some(ty)) = (d.word(1), d.word(2)) else {
            self.unmapped(d, "an acl line needs a name and a type");
            return Ok(());
        };
        let (name, ty) = (name.to_string(), ty.to_string());
        let mut values = Vec::new();
        let mut flags = Vec::new();
        // Inside an `if` block the ACL may or may not have these values: it is not carried, so
        // a rule using it narrows (`--partial`), never widens, whichever the condition was.
        let words = if d.conditional {
            &[][..]
        } else {
            &d.words[3..]
        };
        for w in words {
            match w {
                Word::Quoted(file) => {
                    let path = d.dir.join(file);
                    let text = std::fs::read_to_string(&path).with_context(|| {
                        format!("{}:{}: acl values from {}", d.file, d.line, path.display())
                    })?;
                    for line in text.lines() {
                        let line = line.trim();
                        if !line.is_empty() && !line.starts_with('#') {
                            values.extend(line.split_whitespace().map(str::to_string));
                        }
                    }
                }
                Word::Plain(v) if v.starts_with('-') && values.is_empty() => flags.push(v.clone()),
                Word::Plain(v) => values.push(v.clone()),
            }
        }
        let parsed = if d.conditional {
            Acl::Unmapped(format!("acl {name} is defined or extended {IN_IF}"))
        } else {
            self.acl_values(d, &name, &ty, &flags, &values)
        };
        let previous = self.acls.get(&name).cloned();
        let acl = match (previous, parsed) {
            (Some(p), _) if p.ty != ty => {
                Acl::Unmapped(format!("acl {name} was defined as {} before", p.ty))
            }
            (
                Some(Defined {
                    acl: Acl::Unmapped(w),
                    ..
                }),
                _,
            ) => Acl::Unmapped(w),
            (_, Acl::Unmapped(w)) => Acl::Unmapped(w),
            (Some(p), new) => merge(p.acl, new),
            (None, new) => new,
        };
        if let Acl::Unmapped(why) = &acl {
            self.unmapped(d, why.clone());
        }
        self.acls.insert(name, Defined { ty, acl });
        Ok(())
    }

    fn acl_values(
        &mut self,
        d: &Directive,
        name: &str,
        ty: &str,
        flags: &[String],
        values: &[String],
    ) -> Acl {
        let bad_flag = |ok: &[&str]| flags.iter().find(|f| !ok.contains(&f.as_str())).cloned();
        if values.is_empty() && ty != "proxy_auth" {
            return Acl::Unmapped(format!("acl {name} {ty} has no values"));
        }
        match ty {
            "src" | "dst" => {
                if let Some(f) = bad_flag(&["-n"]) {
                    return Acl::Unmapped(format!("the flag {f} has no counterpart"));
                }
                let mut nets = Vec::new();
                let mut all = false;
                for v in values {
                    if v == "all" {
                        all = true;
                        continue;
                    }
                    match parse_net(v) {
                        Ok(n) => nets.extend(n),
                        Err(why) => return Acl::Unmapped(format!("{v}: {why}")),
                    }
                }
                let has_all = |v6: bool| nets.iter().any(|n| n.v6 == v6 && n.is_everything());
                let everything = all || (has_all(false) && has_all(true));
                if ty == "src" {
                    Acl::Src(if everything { Set::All } else { Set::of(nets) })
                } else if everything {
                    // `dst all`: every destination, names included (each resolves into it).
                    Acl::Dst(Set::All)
                } else {
                    self.note(
                        d,
                        "dst lists addresses: eggrd matches them against an IP-literal \
                         destination, where Squid also matched the address a name resolved to \
                         (such names are refused unless listed by name)",
                    );
                    Acl::Dst(Set::of(nets.into_iter().map(DstItem::Net).collect()))
                }
            }
            "dstdomain" => {
                if let Some(f) = bad_flag(&["-i", "-n"]) {
                    return Acl::Unmapped(format!("the flag {f} has no counterpart"));
                }
                let mut items = Vec::new();
                for v in values {
                    let lower = v.to_ascii_lowercase();
                    let (sub, bare) = match lower.strip_prefix('.') {
                        Some(rest) => (true, rest),
                        None => (false, lower.as_str()),
                    };
                    let bare = bare.strip_suffix('.').unwrap_or(bare);
                    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
                        // An address written as a domain: Squid matches it as the URL's host.
                        let n = Net::from_cidr(
                            Cidr::parse(&ip.to_string()).expect("an address is a CIDR"),
                        );
                        items.push(DstItem::Net(n));
                    } else if is_host_name(bare) && !bare.is_empty() {
                        items.push(DstItem::Name {
                            name: bare.to_string(),
                            sub,
                        });
                    } else {
                        return Acl::Unmapped(format!("{v}: not a domain name"));
                    }
                }
                Acl::Dst(Set::of(items))
            }
            "port" => {
                if let Some(f) = bad_flag(&[]) {
                    return Acl::Unmapped(format!("the flag {f} has no counterpart"));
                }
                let mut ports = Ports::none();
                for v in values {
                    let (lo, hi) = v.split_once('-').unwrap_or((v, v));
                    match (lo.parse::<u16>(), hi.parse::<u16>()) {
                        (Ok(lo), Ok(hi)) if lo <= hi && hi > 0 => ports.add_range(lo.max(1), hi),
                        _ => return Acl::Unmapped(format!("{v}: not a port or port range")),
                    }
                }
                Acl::Port(ports)
            }
            "proxy_auth" => {
                if let Some(f) = bad_flag(&["-i"]) {
                    return Acl::Unmapped(format!("the flag {f} has no counterpart"));
                }
                if values.is_empty() {
                    return Acl::Unmapped(format!("acl {name} proxy_auth has no values"));
                }
                if values.iter().any(|v| v == "REQUIRED") {
                    return Acl::User(Set::Of(vec![UserItem::AnyUser]));
                }
                // Squid's `-i` matches the names in any case; eggrd's principal names (and
                // `[auth]` users) match exactly, so a deny of `alice` would miss `ALICE`.
                if !flags.is_empty() {
                    return Acl::Unmapped(
                        "proxy_auth -i matches user names in any case; eggrd matches them exactly"
                            .into(),
                    );
                }
                Acl::User(Set::of(
                    values.iter().map(|v| UserItem::User(v.clone())).collect(),
                ))
            }
            "method" => {
                if values.iter().all(|v| v.eq_ignore_ascii_case("CONNECT")) {
                    Acl::Method(Methods(CONNECT))
                } else {
                    Acl::Unmapped(
                        "a method other than CONNECT: eggrd forwards every method of plain \
                         http:// to a listed destination"
                            .into(),
                    )
                }
            }
            // Squid 3's own definition of the cache manager.
            "proto" | "url_regex" if name == "manager" => {
                self.note(
                    d,
                    "the cache manager: eggrd has none, so rules naming it match nothing",
                );
                Acl::Manager
            }
            "url_regex" | "urlpath_regex" | "dstdom_regex" | "srcdom_regex" => Acl::Unmapped(
                "eggrd's list matches names, not patterns, and a tunnel shows no URL path".into(),
            ),
            "time" => Acl::Unmapped("eggrd has no time-of-day rules".into()),
            "external" => Acl::Unmapped("eggrd runs no external ACL helpers".into()),
            "ssl::server_name"
            | "ssl::server_name_regex"
            | "ssl_error"
            | "at_step"
            | "server_cert_fingerprint"
            | "user_cert"
            | "ca_cert" => Acl::Unmapped(
                "eggrd never decrypts a tunnel (no TLS interception or peeking)".into(),
            ),
            "maxconn" | "max_user_ip" => Acl::Unmapped(
                "eggrd limits tunnels in total (egress.max_tunnels), not per client".into(),
            ),
            other => Acl::Unmapped(format!("acl type {other} has no counterpart")),
        }
    }

    /// One `http_access` line, once every `acl` line is read; `undefined`: the names it uses that
    /// were not defined above it.
    fn http_access(&mut self, d: &Directive, undefined: &[String]) -> Result<()> {
        let at = self.rules_at.len();
        self.rules_at.push(d.at(""));
        let allow = match d.word(1) {
            Some("allow") => true,
            Some("deny") => false,
            _ => {
                self.unmapped(d, "expected http_access allow|deny acl...");
                return Ok(());
            }
        };
        if d.words.len() < 3 {
            self.unmapped(d, "http_access needs at least one acl");
            return Ok(());
        }
        if d.conditional {
            if allow {
                // Narrow, never widen: whether Squid allows it depends on the condition, so it
                // is taken to match nothing. It still counts as the last rule if it is one.
                self.unmapped(
                    d,
                    format!("{IN_IF}; with --partial the rule is taken to match nothing"),
                );
                let mut shape = Shape::everything();
                shape.never = true;
                self.rules.push(Rule { allow, shape, at });
                return Ok(());
            }
            // A deny applied when Squid might not apply it only takes requests away.
            self.note(
                d,
                "a deny inside an if/else block: kept as a deny whether or not the condition \
                 holds, which only narrows",
            );
        }
        let mut shape = Shape::everything();
        let mut missing = Vec::new();
        for w in &d.words[2..] {
            let word = w.text();
            let (neg, name) = match word.strip_prefix('!') {
                Some(n) => (true, n),
                None => (false, word),
            };
            // The ACL's final definition: every `acl` line of the name, above this rule or below.
            let acl = match self.acls.get(name) {
                _ if undefined.iter().any(|u| u == name) => {
                    Acl::Unmapped(format!("acl {name} is not defined before this line"))
                }
                Some(def) => def.acl.clone(),
                None => match builtin(name) {
                    Some(acl) => acl,
                    None => Acl::Unmapped(format!("acl {name} is not defined before this line")),
                },
            };
            let combined = match acl {
                Acl::All if neg => {
                    shape.never = true;
                    Some(())
                }
                Acl::All => Some(()),
                Acl::Manager if neg => Some(()),
                Acl::Manager => {
                    shape.never = true;
                    Some(())
                }
                Acl::Unmapped(why) => {
                    missing.push(format!("{name} ({why})"));
                    // Narrow, never widen: an allow rule with it matches nothing; in a deny
                    // rule it is taken to match every request it could.
                    if allow {
                        shape.never = true;
                    }
                    Some(())
                }
                Acl::Src(s) => and(&mut shape.src, s, neg),
                Acl::Dst(s) => and(&mut shape.dst, s, neg),
                Acl::Port(p) => and(&mut shape.port, p, neg),
                Acl::User(u) => and(&mut shape.user, u, neg),
                Acl::Method(m) => and(&mut shape.method, m, neg),
            };
            if combined.is_none() {
                // Two ACLs of one rule whose meet eggrd's lists cannot write: a name list and an
                // address list both on the destination, or a list minus part of an entry.
                return Err(self.refuse(
                    at,
                    format!(
                        "its acls cannot be combined into one list (at {word}: a name list and \
                         an address list on the destination, or a list minus a part of one of \
                         its entries)"
                    ),
                ));
            }
        }
        if !missing.is_empty() {
            self.unmapped(
                d,
                format!(
                    "uses {}, not carried; with --partial the rule is taken to match {}",
                    missing.join(", "),
                    if allow {
                        "nothing"
                    } else {
                        "every request it could"
                    }
                ),
            );
        }
        self.rules.push(Rule { allow, shape, at });
        Ok(())
    }

    fn finish(mut self) -> Result<Imported> {
        for (d, undefined) in std::mem::take(&mut self.access) {
            self.http_access(&d, &undefined)?;
        }
        let terms = self.reduce()?;
        let toml = self.write(terms)?;
        Ok(Imported {
            toml,
            unmapped: self.unmapped,
            notes: self.notes,
        })
    }

    fn refuse(&self, at: usize, why: impl Into<String>) -> anyhow::Error {
        let mut f = self.rules_at[at].clone();
        f.why = why.into();
        anyhow::Error::new(Refused(f))
    }

    /// Steps 1-4 of the module's doc: the allow rules, minus the deny rules before each.
    fn reduce(&mut self) -> Result<Vec<Term>> {
        let mut terms = Vec::new();
        let mut absorbed = BTreeSet::new();
        let rules = self.rules.clone();
        for (i, rule) in rules.iter().enumerate() {
            if !rule.allow || rule.shape.never {
                if rule.allow {
                    let mut f = self.rules_at[rule.at].clone();
                    f.why = "matches no request eggrd serves (the cache manager, or !all): \
                             nothing to carry"
                        .into();
                    if !self
                        .unmapped
                        .iter()
                        .any(|u| u.line == f.line && u.file == f.file)
                    {
                        self.notes.push(f);
                    }
                }
                continue;
            }
            let s = &rule.shape;
            let src = s.src.positive().ok_or_else(|| {
                self.refuse(rule.at, "an allow for every client except some: eggrd's sources list who may, not who may not")
            })?;
            let user = s.user.positive().ok_or_else(|| {
                self.refuse(rule.at, "an allow for requests without credentials, or for every user but some: eggrd's auth and principal lists name who may")
            })?;
            let dst = match &s.dst {
                Cons::Neg(r) if internal_only(r) => {
                    absorbed.insert(rule.at);
                    Set::All
                }
                c => c.positive().ok_or_else(|| {
                    self.refuse(rule.at, "an allow for every destination except some: eggrd's allow lists destinations, it cannot except some")
                })?,
            };
            let port = s.port.positive().expect("ports are exact");
            let methods = s.method.positive().expect("methods are exact");
            for bit in [CONNECT, PLAIN] {
                if methods.0 & bit == 0 {
                    continue;
                }
                let mut t = Some(Term {
                    src: src.clone(),
                    user: user.clone(),
                    method: Methods(bit),
                    dst: dst.clone(),
                    port: port.clone(),
                    from: rule.at,
                });
                if t.as_ref().is_some_and(Term::is_empty) {
                    continue;
                }
                for deny in rules[..i].iter().filter(|r| !r.allow && !r.shape.never) {
                    let Some(part) = t.take() else { break };
                    t = self.take_out(part, deny, &mut absorbed)?;
                }
                if let Some(t) = t {
                    terms.push(t);
                }
            }
        }
        for at in absorbed {
            let mut f = self.rules_at[at].clone();
            f.why = "denies internal addresses only: egress.public_only = true already refuses \
                     them (for a name that resolves to one too)"
                .into();
            self.notes.push(f);
        }
        match rules.last() {
            None => {
                self.notes.push(Finding {
                    file: String::new(),
                    line: 0,
                    text: "(no http_access rules)".into(),
                    why: "Squid denies every request without rules; so does the output, with an \
                          empty allow list"
                        .into(),
                });
            }
            Some(last) if !last.allow && !last.shape.matches_everything() => {
                return Err(self.refuse(
                    last.at,
                    "the last rule is a deny that does not match every request, so Squid allows \
                     what no rule matched; eggrd allows only what its list names (end the rules \
                     with `http_access deny all`)",
                ));
            }
            _ => {}
        }
        Ok(terms)
    }

    /// Step 2: `t` without what `deny` (an earlier deny rule) covers.
    fn take_out(
        &self,
        t: Term,
        deny: &Rule,
        absorbed: &mut BTreeSet<usize>,
    ) -> Result<Option<Term>> {
        let d = &deny.shape;
        let mut dst_class = d.dst.class(&t.dst);
        if dst_class != Class::Outside {
            if let Cons::Pos(r) = &d.dst {
                if internal_only(r) && !lists_any_of(&t.dst, r) {
                    absorbed.insert(deny.at);
                    dst_class = Class::Outside;
                }
            }
        }
        let classes = [
            ("client", d.src.class(&t.src)),
            ("user", d.user.class(&t.user)),
            ("method", d.method.class(&t.method)),
            ("destination", dst_class),
            ("port", d.port.class(&t.port)),
        ];
        if classes.iter().any(|(_, c)| *c == Class::Outside) {
            return Ok(Some(t));
        }
        let partly: Vec<&str> = classes
            .iter()
            .filter(|(_, c)| *c == Class::Partly)
            .map(|(n, _)| *n)
            .collect();
        let rule = &self.rules_at[t.from];
        let mut t = t;
        match partly.as_slice() {
            [] => return Ok(None),
            [dim] => {
                let cannot = |what: &str| {
                    self.refuse(
                        deny.at,
                        format!(
                            "it denies some of the {what}s that the allow on {}:{} (`{}`) lets \
                             through, and eggrd's list cannot write what is left (a name list \
                             minus a name under one of its entries, every {what} but some, or \
                             a name against an address)",
                            rule.file, rule.line, rule.text
                        ),
                    )
                };
                match *dim {
                    "client" => {
                        t.src = d.src.remove_from(&t.src).ok_or_else(|| cannot("client"))?
                    }
                    "user" => t.user = d.user.remove_from(&t.user).ok_or_else(|| cannot("user"))?,
                    "method" => {
                        t.method = d.method.remove_from(&t.method).expect("methods are exact")
                    }
                    "destination" => {
                        t.dst = d
                            .dst
                            .remove_from(&t.dst)
                            .ok_or_else(|| cannot("destination"))?
                    }
                    _ => t.port = d.port.remove_from(&t.port).expect("ports are exact"),
                }
            }
            dims => {
                return Err(self.refuse(
                    deny.at,
                    format!(
                        "it overlaps the allow on {}:{} (`{}`) in more than one way ({}): \
                         eggrd's allow-list cannot say \"these, except when both\"",
                        rule.file,
                        rule.line,
                        rule.text,
                        dims.join(" and ")
                    ),
                ))
            }
        }
        Ok((!t.is_empty()).then_some(t))
    }

    /// Steps 5 and 6, and the TOML.
    fn write(&mut self, terms: Vec<Term>) -> Result<String> {
        // Clients merged where everything else is equal.
        let mut merged: Vec<Term> = Vec::new();
        for t in terms {
            match merged.iter_mut().find(|m| {
                m.user == t.user && m.method == t.method && m.dst == t.dst && m.port == t.port
            }) {
                Some(m) => m.src = m.src.union(&t.src),
                None => merged.push(t),
            }
        }
        let mut sources: Option<Set<Net>> = None;
        for t in &merged {
            match &sources {
                None => sources = Some(t.src.clone()),
                Some(s) if s.subset_of(&t.src) && t.src.subset_of(s) => {}
                Some(_) => {
                    let first = merged[0].from;
                    let one = &self.rules_at[first];
                    return Err(self.refuse(
                        t.from,
                        format!(
                            "it lets other clients through than the allow on {}:{} (`{}`), to \
                             other destinations: eggrd's sources apply to every destination \
                             (use one eggrd listener per client group)",
                            one.file, one.line, one.text
                        ),
                    ));
                }
            }
        }
        let needs_user = |t: &Term| t.user != Set::All;
        if let (Some(a), Some(b)) = (
            merged.iter().find(|t| needs_user(t)),
            merged.iter().find(|t| !needs_user(t)),
        ) {
            let one = &self.rules_at[a.from];
            return Err(self.refuse(
                b.from,
                format!(
                    "it allows requests without credentials, and the allow on {}:{} (`{}`) needs \
                     them: eggrd's auth applies to every request",
                    one.file, one.line, one.text
                ),
            ));
        }
        let auth = merged.iter().any(needs_user) || (merged.is_empty() && self.auth_basic);
        // Step 6: the list from the CONNECT parts; plain http:// beyond them is not carried.
        let connect: Vec<&Term> = merged.iter().filter(|t| t.method.0 == CONNECT).collect();
        let plain: Vec<&Term> = merged.iter().filter(|t| t.method.0 == PLAIN).collect();
        let covered = |t: &Term, by: &[&Term]| {
            by.iter().any(|c| {
                t.user.subset_of(&c.user) && t.dst.subset_of(&c.dst) && t.port.subset_of(&c.port)
            })
        };
        let mut narrowed_plain = BTreeSet::new();
        for t in &plain {
            if !covered(t, &connect) {
                narrowed_plain.insert(t.from);
            }
        }
        for at in narrowed_plain {
            let mut f = self.rules_at[at].clone();
            f.why = "narrowed: plain http:// that this rule allows where CONNECT was denied is \
                     not carried (eggrd's list decides both, and listing it would open tunnels \
                     Squid refused); add those destinations and ports by hand if wanted"
                .into();
            self.notes.push(f);
        }
        let mut connect_only = BTreeSet::new();
        for t in &connect {
            if !covered(t, &plain) {
                connect_only.insert(t.from);
            }
        }
        for at in connect_only {
            let mut f = self.rules_at[at].clone();
            f.why = "Squid allowed CONNECT here, not plain http:// to all of it: the entries \
                     plain http:// may not use are connect_only = true"
                .into();
            self.notes.push(f);
        }
        // The lists: the default (any signed-in user, or everyone without auth) and each user's,
        // once from the CONNECT parts and once from the plain http:// parts.
        let (connect_default, connect_users) =
            lists(&connect, Some(&mut self.notes), &self.rules_at);
        // What plain http:// may reach only decides which entries are `connect_only`, so its
        // ports are kept whole.
        let (plain_default, plain_users) = lists(&plain, None, &self.rules_at);
        let default = List::split(&connect_default, &plain_default);
        let users: BTreeMap<String, List> = connect_users
            .iter()
            .map(|(n, c)| {
                let p = plain_users.get(n).unwrap_or(&plain_default);
                (n.clone(), List::split(c, p))
            })
            .collect();
        // In the order of the config: by file as first read, then by line.
        let files = self.files.clone();
        let key = |f: &Finding| {
            (
                files
                    .iter()
                    .position(|x| *x == f.file)
                    .unwrap_or(usize::MAX),
                f.line,
            )
        };
        self.notes.sort_by_key(key);
        self.unmapped.sort_by_key(key);
        Ok(self.toml(
            sources.unwrap_or(Set::Of(Vec::new())),
            auth,
            &default,
            &users,
        ))
    }

    fn toml(
        &self,
        sources: Set<Net>,
        auth: bool,
        default: &List,
        users: &BTreeMap<String, List>,
    ) -> String {
        let mut out = String::new();
        out.push_str(
            "# [egress], imported from a Squid config by `edgeguard egress import`.\n\
             # Review it before use: the notes below say what changed on the way.\n",
        );
        let comment = |out: &mut String, title: &str, list: &[Finding]| {
            if list.is_empty() {
                return;
            }
            out.push_str(&format!("#\n# {title}:\n"));
            for f in list {
                let at = if f.line == 0 {
                    String::new()
                } else {
                    format!("{}:{}: ", f.file, f.line)
                };
                out.push_str(&format!(
                    "#   {}{}\n",
                    comment_text(&at),
                    comment_text(&f.text)
                ));
                out.push_str(&format!("#     {}\n", comment_text(&f.why)));
            }
        };
        comment(&mut out, "Notes", &self.notes);
        comment(
            &mut out,
            "Not carried over (imported with --partial)",
            &self.unmapped,
        );
        out.push_str("\n[egress]\nenabled = true\n");
        match &self.listen {
            Some(l) => out.push_str(&format!("listen = {}\n", toml_str(l))),
            None => out.push_str(
                "# No http_port: eggrd's default listen, 127.0.0.1:3128 (loopback only).\n",
            ),
        }
        let src: Vec<String> = match &sources {
            Set::All => vec!["0.0.0.0/0".into(), "::/0".into()],
            Set::Of(nets) => nets.iter().map(|n| n.text()).collect(),
        };
        if src.is_empty() {
            out.push_str("# No rule allows any client: loopback only, as eggrd's default.\n");
        }
        out.push_str(&format!("sources = {}\n", toml_list(&src)));
        if auth {
            out.push_str(
                "# Squid's users are not imported: add each to [auth] users with an argon2 hash\n\
                 # (`edgeguard --hash`), or give workloads an API key (user `key`).\n\
                 auth = \"basic\"\n",
            );
        }
        if self.log_squid {
            out.push_str("log_format = \"squid\"\n");
        }
        out.push_str(
            "# Squid did not refuse internal addresses; eggrd does, unless a cidr entry lists them.\n\
             public_only = true\n",
        );
        let default_ports = default.most_common_ports();
        if let Some(p) = &default_ports {
            out.push_str(&format!(
                "ports = [{}]\n",
                p.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
            ));
        }
        out.push_str(&default.render("allow", default_ports.as_deref()));
        for (name, list) in users {
            out.push_str(&format!(
                "\n[[egress.principal]]\nname = {}\n{}",
                toml_str(name),
                list.render("allow", default_ports.as_deref())
            ));
        }
        out
    }
}

/// `a` and `b`, both holding, written into `slot`. `None`: their meet is not writable.
fn and<D: Dim>(slot: &mut Cons<D>, d: D, neg: bool) -> Option<()> {
    let c = if neg { Cons::Neg(d) } else { Cons::Pos(d) };
    *slot = slot.and(&c)?;
    Some(())
}

/// Two lines of one ACL: their values together.
fn merge(a: Acl, b: Acl) -> Acl {
    match (a, b) {
        (Acl::Src(x), Acl::Src(y)) => Acl::Src(x.union(&y)),
        (Acl::Dst(x), Acl::Dst(y)) => Acl::Dst(x.union(&y)),
        (Acl::Port(x), Acl::Port(y)) => Acl::Port(x.union(&y)),
        (Acl::User(x), Acl::User(y)) => Acl::User(x.union(&y)),
        (Acl::Method(x), Acl::Method(y)) => Acl::Method(x.union(&y)),
        (Acl::Manager, Acl::Manager) => Acl::Manager,
        _ => Acl::Unmapped("its lines are of different kinds".into()),
    }
}

/// A destination set of addresses `public_only` refuses, and nothing else.
fn internal_only(r: &Set<DstItem>) -> bool {
    match r {
        Set::All => false,
        Set::Of(items) => {
            !items.is_empty()
                && items
                    .iter()
                    .all(|i| matches!(i, DstItem::Net(n) if n.is_not_public()))
        }
    }
}

/// `t` has a `cidr` entry (other than a `/0`, which opens no private address) that shares an
/// address with `r`.
fn lists_any_of(t: &Set<DstItem>, r: &Set<DstItem>) -> bool {
    let (Set::Of(t), Set::Of(r)) = (t, r) else {
        return false;
    };
    t.iter().any(|x| match x {
        DstItem::Net(n) if !n.is_everything() => r
            .iter()
            .any(|y| matches!(y, DstItem::Net(m) if n.rel(m) != Rel::Disjoint)),
        _ => false,
    })
}

/// An address, `a.b.c.d/n`, `a.b.c.d/m.m.m.m`, or an IPv4 range `a.b.c.d-e.f.g.h`, as ranges.
fn parse_net(v: &str) -> std::result::Result<Vec<Net>, String> {
    if let Some((lo, hi)) = v.split_once('-') {
        let (Ok(lo), Ok(hi)) = (
            lo.parse::<std::net::Ipv4Addr>(),
            hi.parse::<std::net::Ipv4Addr>(),
        ) else {
            return Err("a range is read for IPv4 addresses only, without a mask".into());
        };
        let (mut lo, hi) = (u64::from(u32::from(lo)), u64::from(u32::from(hi)));
        if lo > hi {
            return Err("a range that ends before it starts".into());
        }
        let mut out = Vec::new();
        while lo <= hi {
            let mut size = if lo == 0 {
                32
            } else {
                lo.trailing_zeros().min(32)
            };
            while size > 0 && lo + (1u64 << size) - 1 > hi {
                size -= 1;
            }
            out.push(Net {
                v6: false,
                base: u128::from(lo),
                prefix: 32 - size as u8,
            });
            lo += 1u64 << size;
        }
        return Ok(out);
    }
    let text = match v.split_once('/') {
        Some((addr, mask)) if mask.contains('.') => {
            let m: std::net::Ipv4Addr = mask.parse().map_err(|_| "not a netmask".to_string())?;
            let m = u32::from(m);
            if m.leading_ones() + m.trailing_zeros() != 32 {
                return Err("a netmask that is not contiguous".into());
            }
            format!("{addr}/{}", m.leading_ones())
        }
        _ => v.to_string(),
    };
    Cidr::parse(&text)
        .map(|c| vec![Net::from_cidr(c)])
        .map_err(|_| "not an address, a CIDR or a range (a host name is not read here)".into())
}

/// The default list (any signed-in user, or everyone without auth) and each user's, from
/// `terms`. `notes`: as [`Entries::add`] takes them.
fn lists(
    terms: &[&Term],
    mut notes: Option<&mut Vec<Finding>>,
    rules_at: &[Finding],
) -> (Entries, BTreeMap<String, Entries>) {
    let mut default = Entries::default();
    let mut users: BTreeMap<String, Entries> = BTreeMap::new();
    for t in terms {
        let names: Vec<&str> = match &t.user {
            Set::All => Vec::new(),
            Set::Of(items) if items.contains(&UserItem::AnyUser) => Vec::new(),
            Set::Of(items) => items
                .iter()
                .filter_map(|u| match u {
                    UserItem::User(n) => Some(n.as_str()),
                    UserItem::AnyUser => None,
                })
                .collect(),
        };
        if names.is_empty() {
            default.add(t, notes.as_deref_mut(), rules_at);
        } else {
            for n in names {
                users
                    .entry(n.to_string())
                    .or_default()
                    .add(t, notes.as_deref_mut(), rules_at);
            }
        }
    }
    // eggrd's principal list replaces the default: copy the default in.
    for list in users.values_mut() {
        list.extend(&default);
    }
    (default, users)
}

/// One list's entries: each destination with its ports.
#[derive(Default, Clone)]
struct Entries(BTreeMap<DstItem, Ports>);

/// The everything entries: any name, and every address of each family.
fn everything_items() -> Vec<DstItem> {
    vec![
        DstItem::Name {
            name: "*".into(),
            sub: false,
        },
        DstItem::Net(Net {
            v6: false,
            base: 0,
            prefix: 0,
        }),
        DstItem::Net(Net {
            v6: true,
            base: 0,
            prefix: 0,
        }),
    ]
}

impl Entries {
    /// `t`'s destinations on its ports; with `notes`, a port set over [`MAX_PORTS`] narrowed to
    /// 80 and 443 and said (without, as the plain `http://` side is kept, which only says where
    /// the entries written may also serve plain `http://`).
    fn add(&mut self, t: &Term, notes: Option<&mut Vec<Finding>>, rules_at: &[Finding]) {
        let mut ports = t.port.clone();
        if let Some(notes) = notes.filter(|_| ports.count() > MAX_PORTS) {
            let mut common = Ports::none();
            common.add_range(80, 80);
            common.add_range(443, 443);
            let kept = ports.intersect(&common).expect("ports are exact");
            let mut f = rules_at[t.from].clone();
            f.why = format!(
                "narrowed: it allows {} ports ({}); eggrd lists ports one by one, so only {} \
                 of them {} kept: add others to `ports` by hand",
                ports.count(),
                ports.text(),
                if kept.is_empty() {
                    "none".to_string()
                } else {
                    kept.text()
                },
                if kept.count() == 1 { "is" } else { "are" }
            );
            if !notes.contains(&f) {
                notes.push(f);
            }
            ports = kept;
        }
        if ports.is_empty() {
            return;
        }
        let items = match &t.dst {
            Set::All => everything_items(),
            Set::Of(items) => items.clone(),
        };
        for i in items {
            let slot = self.0.entry(i).or_insert_with(Ports::none);
            *slot = slot.union(&ports);
        }
    }

    fn extend(&mut self, other: &Entries) {
        for (i, p) in &other.0 {
            let slot = self.0.entry(i.clone()).or_insert_with(Ports::none);
            *slot = slot.union(p);
        }
    }

    /// Its entries as TOML inline tables, `connect_only = true` on each with `connect_only`.
    fn render_entries(&self, out: &mut String, default_ports: Option<&[u16]>, connect_only: bool) {
        for (item, ports) in &self.0 {
            let dest = match item {
                DstItem::Name { name, sub: true } => {
                    format!("host = {}", toml_str(&format!(".{name}")))
                }
                DstItem::Name { name, sub: false } => format!("host = {}", toml_str(name)),
                DstItem::Net(n) => format!("cidr = {}", toml_str(&n.text())),
            };
            let list = ports.list();
            let ports = match default_ports {
                Some(d) if d == list.as_slice() => String::new(),
                _ => format!(
                    ", ports = [{}]",
                    list.iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            let only = if connect_only {
                ", connect_only = true"
            } else {
                ""
            };
            out.push_str(&format!("  {{ {dest}{ports}{only} }},\n"));
        }
    }
}

/// One list as written: entries for both methods, and `connect_only` entries for what Squid let
/// `CONNECT` reach and plain `http://` not.
#[derive(Default)]
struct List {
    both: Entries,
    connect_only: Entries,
}

impl List {
    /// Each `CONNECT` entry's ports, split: those plain `http://` may use there too (the ports of
    /// every plain entry the destination is inside of, `*` holding every name), and the rest,
    /// `connect_only`. A destination only partly inside a plain entry counts as outside it, so
    /// plain `http://` is never given more than Squid gave it.
    fn split(connect: &Entries, plain: &Entries) -> List {
        let mut list = List::default();
        for (item, ports) in &connect.0 {
            let mut plain_ports = Ports::none();
            for (p, pp) in &plain.0 {
                let inside = match (item, p) {
                    (DstItem::Name { .. }, DstItem::Name { name, sub: false }) if name == "*" => {
                        true
                    }
                    _ => matches!(item.rel(p), Rel::Same | Rel::Sub),
                };
                if inside {
                    plain_ports = plain_ports.union(pp);
                }
            }
            let both = ports.intersect(&plain_ports).expect("ports are exact");
            let only = ports.subtract(&plain_ports).expect("ports are exact");
            if !both.is_empty() {
                list.both.0.insert(item.clone(), both);
            }
            if !only.is_empty() {
                list.connect_only.0.insert(item.clone(), only);
            }
        }
        list
    }

    /// The port list most entries share, for `ports`.
    fn most_common_ports(&self) -> Option<Vec<u16>> {
        let mut counts: BTreeMap<Vec<u16>, usize> = BTreeMap::new();
        for p in self.both.0.values().chain(self.connect_only.0.values()) {
            *counts.entry(p.list()).or_default() += 1;
        }
        counts
            .into_iter()
            .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))
            .map(|(p, _)| p)
    }

    fn render(&self, key: &str, default_ports: Option<&[u16]>) -> String {
        if self.both.0.is_empty() && self.connect_only.0.is_empty() {
            return format!("{key} = []\n");
        }
        let mut out = format!("{key} = [\n");
        self.both.render_entries(&mut out, default_ports, false);
        self.connect_only
            .render_entries(&mut out, default_ports, true);
        out.push_str("]\n");
        out
    }
}

/// A TOML basic string.
fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| toml_str(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Text for a `#` comment: one line.
fn comment_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Net {
        Net::from_cidr(Cidr::parse(s).unwrap())
    }

    fn name(n: &str, sub: bool) -> DstItem {
        DstItem::Name {
            name: n.into(),
            sub,
        }
    }

    #[test]
    fn ranges_relate_by_containment() {
        assert_eq!(net("10.0.0.0/8").rel(&net("10.1.0.0/16")), Rel::Sup);
        assert_eq!(net("10.1.0.0/16").rel(&net("10.0.0.0/8")), Rel::Sub);
        assert_eq!(net("10.0.0.0/8").rel(&net("10.0.0.0/8")), Rel::Same);
        assert_eq!(net("10.0.0.0/8").rel(&net("11.0.0.0/8")), Rel::Disjoint);
        assert_eq!(net("0.0.0.0/0").rel(&net("::/0")), Rel::Disjoint);
        assert_eq!(net("::/0").rel(&net("2001:db8::/32")), Rel::Sup);
        assert_eq!(net("0.0.0.0/0").rel(&net("1.2.3.4")), Rel::Sup);
        assert!(net("127.0.0.0/8").is_not_public());
        assert!(net("169.254.169.254").is_not_public());
        assert!(!net("8.8.8.0/24").is_not_public());
        assert!(!net("0.0.0.0/0").is_not_public());
    }

    #[test]
    fn squid_domains_relate_as_squid_matches_them() {
        // `.example.com` is the domain and every name under it, as eggrd's `.example.com`.
        assert_eq!(
            name("a.example.com", false).rel(&name("example.com", true)),
            Rel::Sub
        );
        assert_eq!(
            name("example.com", false).rel(&name("example.com", true)),
            Rel::Sub
        );
        assert_eq!(
            name("badexample.com", false).rel(&name("example.com", true)),
            Rel::Disjoint
        );
        assert_eq!(
            name("a.example.com", true).rel(&name("example.com", true)),
            Rel::Sub
        );
        assert_eq!(
            name("example.com", true).rel(&name("example.org", true)),
            Rel::Disjoint
        );
        assert_eq!(
            name("x", false).rel(&DstItem::Net(net("1.2.3.4"))),
            Rel::Overlap
        );
    }

    #[test]
    fn a_range_becomes_the_fewest_cidrs() {
        let texts = |v: &str| {
            parse_net(v)
                .unwrap()
                .into_iter()
                .map(Net::text)
                .collect::<Vec<_>>()
        };
        assert_eq!(texts("0.0.0.1-0.255.255.255").len(), 24);
        assert_eq!(texts("10.0.0.0-10.0.0.255"), ["10.0.0.0/24"]);
        assert_eq!(texts("10.0.0.1-10.0.0.2"), ["10.0.0.1/32", "10.0.0.2/32"]);
        assert_eq!(texts("0.0.0.0-255.255.255.255"), ["0.0.0.0/0"]);
        assert_eq!(texts("192.168.0.0/255.255.0.0"), ["192.168.0.0/16"]);
        assert!(parse_net("192.168.0.0/255.0.255.0").is_err());
        assert!(parse_net("proxy.example.com").is_err());
    }

    #[test]
    fn set_difference_is_exact_or_refused() {
        let all: Set<DstItem> = Set::All;
        let some = Set::of(vec![name("example.com", true), name("example.org", false)]);
        let bad = Set::of(vec![name("bad.example.com", false)]);
        let org = Set::of(vec![name("example.org", false)]);
        assert!(all.subtract(&bad).is_none(), "every destination but some");
        assert!(
            some.subtract(&bad).is_none(),
            "a domain minus a name under it"
        );
        assert_eq!(
            some.subtract(&org),
            Some(Set::Of(vec![name("example.com", true)]))
        );
        assert_eq!(
            Set::of(vec![name("a.example.com", false)]).subtract(&some),
            Some(Set::Of(Vec::new()))
        );
        assert_eq!(
            some.intersect(&bad),
            Some(Set::Of(vec![name("bad.example.com", false)]))
        );
    }

    #[test]
    fn ports_are_written_as_ranges() {
        let mut p = Ports::none();
        p.add_range(80, 80);
        p.add_range(443, 443);
        p.add_range(1025, 65535);
        assert_eq!(p.text(), "80, 443, 1025-65535");
        assert_eq!(p.count(), 2 + 64511);
        assert_eq!(Ports::none().text(), "none");
    }

    #[test]
    fn words_split_on_blanks_and_quotes_hold_a_file() {
        assert_eq!(
            split_words("acl  sites dstdomain \"/etc/squid/sites.txt\" .x.org"),
            vec![
                Word::Plain("acl".into()),
                Word::Plain("sites".into()),
                Word::Plain("dstdomain".into()),
                Word::Quoted("/etc/squid/sites.txt".into()),
                Word::Plain(".x.org".into()),
            ]
        );
    }

    #[test]
    fn glob_matches_as_fnmatch_does() {
        let m = |p: &str, s: &str| glob_match(p.as_bytes(), s.as_bytes());
        assert!(m("*.conf", "a.conf"));
        assert!(m("*.conf", ".conf"));
        assert!(!m("*.conf", "a.conf.bak"));
        assert!(m("a?c", "abc"));
        assert!(!m("a?c", "ac"));
        assert!(m("[0-9]*.conf", "10-x.conf"));
        assert!(!m("[!0-9]*.conf", "10-x.conf"));
        assert!(m("[]x]", "]"));
        assert!(m("a[", "a["));
        assert!(m("a\\*", "a*"));
        assert!(!m("a\\*", "ab"));
        assert!(m("*a*b*", "xaybz"));
        assert!(!m("*a*b", "xaybz"));
    }

    #[test]
    fn credentials_in_options_are_redacted() {
        assert_eq!(
            redact("cache_peer p parent 3128 0 login=alice:pw  default"),
            "cache_peer p parent 3128 0 login=<redacted> <rest of line redacted>"
        );
        assert_eq!(
            redact("x tls-key=/k sslpassword=pw token=t"),
            "x tls-key=<redacted> <rest of line redacted>"
        );
        // A quoted value spanning words (configuration_includes_quoted_values on): no part of it
        // survives, its tail included.
        let quoted = redact(r#"cache_peer p parent 3128 0 "login=alice:first tailpart" default"#);
        assert_eq!(
            quoted,
            r#"cache_peer p parent 3128 0 "login=<redacted> <rest of line redacted>"#
        );
        assert!(!quoted.contains("first") && !quoted.contains("tailpart"));
        // Nothing to redact: unchanged, spacing included.
        assert_eq!(redact("http_access  allow lan"), "http_access  allow lan");
    }

    #[test]
    fn toml_strings_are_escaped() {
        assert_eq!(toml_str("a\"b\\c\n"), "\"a\\\"b\\\\c\\u000A\"");
    }
}
