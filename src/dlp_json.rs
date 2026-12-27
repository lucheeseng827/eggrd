//! Where a text stands in its JSON, so that redaction leaves JSON behind: it replaces what the strings
//! say, and whole numbers and words, which become strings (`{"card":4111…}` →
//! `{"card":"[REDACTED:credit_card]"}`), but no quotes, commas or brackets.
//!
//! JSON may hold more JSON in a string (a tool call's `arguments`), so what a string says is read as a
//! text of its own, whichever way it is escaped (`\"`, `\u0022`). A text is taken to be JSON when it
//! starts with `{` or `[`, until it says what JSON does not. It may come in pieces, cut anywhere.

use std::ops::Range;

use crate::dlp::Finding;

/// How many strings, one in another, are read as JSON; what is deeper is text. Each doubles the
/// backslashes of a quote, so without an end a small request could ask for a huge one.
const DEEPEST: usize = 4;

/// What stands for a character that means nothing in JSON.
const OTHER: u8 = 0xff;

/// Where a text stands after what it said so far: the text itself, what the string that is open in it
/// says, what the string that is open in that says, and so on.
#[derive(Debug, Clone)]
pub(crate) struct JsonPlace(Vec<Text>);

#[derive(Debug, Clone, Default)]
struct Text {
    /// Whether it is JSON, once it says anything.
    json: Option<bool>,
    /// The last byte that is no white space.
    last: u8,
    /// Whether that is in a number or word that may go on.
    bare: bool,
    /// The escape that its open string is in.
    escape: Option<Escape>,
}

#[derive(Debug, Clone)]
struct Escape {
    /// Where its backslash is, or its first byte in this piece.
    start: usize,
    /// After `\u`: how many digits are to come, and what those before say.
    code: Option<(u8, u32)>,
}

/// A part of a text that says something: what a string holds, a number or word, or text that is no
/// JSON.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Leaf {
    pub(crate) at: Range<usize>,
    /// How many strings it is in, one in another.
    pub(crate) depth: usize,
    /// Whether it is a number or word.
    bare: bool,
}

impl Leaf {
    /// For a number or word, the quote that makes a string of what replaces it: `"`, `\"` within a
    /// string, `\\\"` within a string in that.
    pub(crate) fn quote(&self) -> Option<String> {
        self.bare.then(|| "\\".repeat((1 << self.depth) - 1) + "\"")
    }
}

/// The leaves of a piece that one of `findings` is in.
struct Leaves<'a> {
    findings: &'a [Finding],
    found: Vec<Leaf>,
    /// Where the innermost text starts, as far as it is no JSON.
    from: usize,
    /// The number or word that nothing has followed yet, and whether its start is in this piece.
    word: Option<(Range<usize>, bool)>,
}

impl Leaves<'_> {
    fn push(&mut self, at: Range<usize>, depth: usize, bare: bool) {
        while self.findings.first().is_some_and(|f| f.end <= at.start) {
            self.findings = &self.findings[1..];
        }
        if !at.is_empty() && self.findings.first().is_some_and(|f| f.start < at.end) {
            self.found.push(Leaf { at, depth, bare });
        }
    }
}

impl JsonPlace {
    pub(crate) fn start() -> JsonPlace {
        JsonPlace(vec![Text::default()])
    }

    /// Go over `part` of `text`, the next piece, and return its leaves that `findings` (in order) are
    /// in.
    pub(crate) fn pass(
        &mut self,
        text: &str,
        part: Range<usize>,
        findings: &[Finding],
    ) -> Vec<Leaf> {
        let mut leaves = Leaves {
            findings,
            found: Vec::new(),
            from: part.start,
            word: None,
        };
        for escape in self.0.iter_mut().filter_map(|t| t.escape.as_mut()) {
            escape.start = part.start;
        }
        // A byte order mark says nothing.
        let begins = self.0.len() == 1 && self.0[0].json.is_none();
        let mark = match text[part.clone()].strip_prefix('\u{feff}') {
            Some(rest) if begins => part.len() - rest.len(),
            _ => 0,
        };
        for i in part.start + mark..part.end {
            self.read(0, text.as_bytes()[i], i..i + 1, &mut leaves);
        }
        let depth = self.0.len() - 1;
        match leaves.word.take() {
            Some((at, whole)) => leaves.push(at, depth, whole),
            None if self.0[depth].json != Some(true) => {
                leaves.push(leaves.from..part.end, depth, false);
            }
            None => {}
        }
        leaves.found
    }

    /// The text at `depth` says `c`, which is written `at`.
    fn read(&mut self, depth: usize, c: u8, at: Range<usize>, leaves: &mut Leaves) {
        if depth + 1 == self.0.len() {
            return self.say(c, at, leaves);
        }
        // It is in a string.
        let Some(Escape { start, code }) = self.0[depth].escape.take() else {
            match c {
                b'"' => self.close(depth, at.start, leaves),
                b'\\' => {
                    self.0[depth].escape = Some(Escape {
                        start: at.start,
                        code: None,
                    });
                }
                _ => self.read(depth + 1, c, at, leaves),
            }
            return;
        };
        let code = match (code, c) {
            (None, b'u') => (4, 0),
            (None, _) => {
                let said = match c {
                    b'n' | b'r' | b't' => b' ',
                    b'"' | b'\\' | b'/' => c,
                    _ => OTHER,
                };
                return self.read(depth + 1, said, start..at.end, leaves);
            }
            (Some((left, code)), _) => match (c as char).to_digit(16) {
                Some(digit) => (left - 1, code * 16 + digit),
                None => {
                    // No escape after all.
                    self.read(depth + 1, OTHER, start..at.start, leaves);
                    return self.read(depth, c, at, leaves);
                }
            },
        };
        if let (0, code) = code {
            let said = u8::try_from(code).ok().filter(u8::is_ascii);
            return self.read(depth + 1, said.unwrap_or(OTHER), start..at.end, leaves);
        }
        self.0[depth].escape = Some(Escape {
            start,
            code: Some(code),
        });
    }

    /// The innermost text says `c`, which is written `at`.
    fn say(&mut self, c: u8, at: Range<usize>, leaves: &mut Leaves) {
        let depth = self.0.len() - 1;
        let text = &mut self.0[depth];
        if text.json == Some(false) {
            return;
        }
        if c.is_ascii_whitespace() {
            text.bare = false;
            return;
        }
        if !*text.json.get_or_insert(matches!(c, b'{' | b'[')) {
            return;
        }
        let starts = matches!(text.last, b':' | b'[' | b',')
            && matches!(c, b'-' | b'0'..=b'9' | b't' | b'f' | b'n');
        if (text.bare || starts) && b"-+.0123456789eEtrufalsn".contains(&c) {
            match &mut leaves.word {
                Some((word, _)) => word.end = at.end,
                None => leaves.word = Some((at, !text.bare)),
            }
            text.bare = true;
            text.last = c;
            return;
        }
        let fits = match c {
            b',' | b'}' | b']' => true,
            b'{' | b'[' | b'"' => leaves.word.is_none(),
            b':' => text.last == b'"',
            _ => false,
        };
        let word = leaves.word.take();
        if !fits {
            // No JSON after all: the rest is text, with the number or word before this.
            text.json = Some(false);
            leaves.from = word.map_or(at.start, |(word, _)| word.start);
            return;
        }
        if let Some((word, whole)) = word {
            leaves.push(word, depth, whole);
        }
        text.bare = false;
        text.last = c;
        if c == b'"' {
            leaves.from = at.end;
            self.0.push(Text {
                json: (depth >= DEEPEST).then_some(false),
                ..Text::default()
            });
        }
    }

    /// The string that is open in the text at `depth` ends at `end`.
    fn close(&mut self, depth: usize, end: usize, leaves: &mut Leaves) {
        let innermost = self.0.len() - 1;
        match leaves.word.take() {
            Some((word, _)) => leaves.push(word, innermost, false),
            None if self.0[innermost].json != Some(true) => {
                leaves.push(leaves.from..end, innermost, false);
            }
            None => {}
        }
        self.0.truncate(depth + 1);
    }
}

/// `json` with the quotes in its strings written `\u0022`, as .NET does.
#[cfg(test)]
pub(crate) fn as_dotnet_writes(json: &str) -> String {
    let mut out = String::new();
    let mut chars = json.chars();
    while let Some(c) = chars.next() {
        match (c, chars.as_str().chars().next()) {
            ('\\', Some('"')) => out += "\\u0022",
            ('\\', Some(next)) => out.extend([c, next]),
            _ => {
                out.push(c);
                continue;
            }
        }
        chars.next();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> [Finding; 1] {
        [Finding {
            category: "custom",
            start: 0,
            end: text.len(),
            score: 1.0,
        }]
    }

    /// The leaves of a text: a number or word with how many strings it is in.
    fn leaves(text: &str) -> Vec<(&str, Option<usize>)> {
        let leaves = JsonPlace::start().pass(text, 0..text.len(), &all(text));
        let leaf = |l: &Leaf| (&text[l.at.clone()], l.bare.then_some(l.depth));
        leaves.iter().map(leaf).collect()
    }

    #[test]
    fn the_leaves_of_json_are_what_it_says() {
        let inner = r#"{"a":[1, -2.5e3,null],"s":"x \" 3, [4]","p":"C:\\"}"#;
        let own = [
            ("a", None),
            ("1", Some(0)),
            ("-2.5e3", Some(0)),
            ("null", Some(0)),
            ("s", None),
            (r#"x \" 3, [4]"#, None),
            ("p", None),
            (r"C:\\", None),
        ];
        assert_eq!(leaves(inner), own);
        for write in [str::to_owned, as_dotnet_writes] {
            let mut text = inner.to_owned();
            for depth in 1..=DEEPEST {
                text = write(&serde_json::json!([text, 7, ""]).to_string());
                let found = leaves(&text);
                assert_eq!(found.len(), own.len() + depth);
                for ((said, bare), (own, own_bare)) in found.iter().zip(own) {
                    let mut own = own.to_owned();
                    for _ in 0..depth {
                        let quoted = write(&serde_json::to_string(&own).unwrap());
                        own = quoted[1..quoted.len() - 1].to_owned();
                    }
                    assert_eq!((*said, *bare), (own.as_str(), own_bare.map(|_| depth)));
                }
            }
            // Too deep: text.
            text = serde_json::json!([text]).to_string();
            assert_eq!(leaves(&text)[0].1, None);
            assert!(leaves(&text)[0].0.contains("-2.5e3,null"));
        }
        for (depth, quote) in [r#"""#, r#"\""#, r#"\\\""#].into_iter().enumerate() {
            let (at, bare) = (0..1, true);
            assert_eq!(Leaf { at, depth, bare }.quote().unwrap(), quote);
        }
    }

    /// Any character may be written as `\u` and its code.
    #[test]
    fn a_string_may_escape_anything() {
        let coded =
            |s: &str| -> String { s.chars().map(|c| format!("\\u{:04X}", c as u32)).collect() };
        for text in [r#"{"a": 12}"#, "[\n\t12,true]", r#"["[12]"]"#] {
            let found: Vec<_> = leaves(text).iter().map(|l| (coded(l.0), l.1)).collect();
            let text = format!("[\"{}\"]", coded(text));
            let deeper: Vec<_> = leaves(&text)
                .iter()
                .map(|l| (l.0.to_owned(), l.1.map(|depth| depth - 1)))
                .collect();
            assert_eq!(deeper, found, "{text}");
        }
        // No escapes: text.
        for text in [
            r#"["[1,\u00zz2]"]"#,
            r#"["[1,\u00"]"#,
            r#"["[1,\x2]"]"#,
            r#"["[1,\é2]"]"#,
        ] {
            let found = leaves(text);
            assert!(
                found[1..].iter().all(|l| l.1.is_none()),
                "{text}: {found:?}"
            );
        }
    }

    #[test]
    fn prose_is_one_leaf() {
        for text in [
            "12",
            "call: 12, 13",
            r#""12""#,
            "[see: 12, 13]",
            "[note 1, 12]",
            "[12 13]",
            "[1] see: 12, 13",
            "{name} owes 12",
            "{4111}",
        ] {
            for text in [
                text.to_owned(),
                format!(r#"{{"":"{}"}}"#, text.replace('"', "'")),
            ] {
                let found = leaves(&text);
                let last = found.last().unwrap();
                assert_eq!(last.1, None, "{text}");
                assert!(last.0.contains("12") || last.0.contains("4111"), "{text}");
                assert!(!found.iter().any(|l| l.1.is_some() && l.0 != "1"), "{text}");
            }
        }
    }

    /// Any text at all: what is in no leaf is JSON's punctuation and white space, however it is written
    /// and wherever the text is cut.
    #[test]
    fn nothing_that_a_text_says_is_in_no_leaf() {
        #[rustfmt::skip]
        const PARTS: &[&str] = &[
            "{", "}", "[", "]", ",", ":", "\"", "\"", "\\", "\\\"", "\\\\\\\"", " ", "\\n", "\n",
            "1", "-2.5", "true", "null", "x", "é", "see", "\\u0031", "/", "\\u0022", "\\u0022",
            "\\\\u0022", "\\u005c\\u0022", "\\u005B", "\\u000a", "\\u00", "u0022",
        ];
        /// What is left of `s` when its escapes are read, again and again, and punctuation goes.
        fn says(s: &str) -> String {
            let mut s = s.to_owned();
            for _ in 0..12 {
                let mut out = String::new();
                let mut rest = s.as_str();
                while let Some(i) = rest.find('\\') {
                    out += &rest[..i];
                    rest = &rest[i + 1..];
                    let code = rest.strip_prefix('u').and_then(|r| r.get(..4));
                    if let Some(code) = code.and_then(|c| u32::from_str_radix(c, 16).ok()) {
                        out.extend(char::from_u32(code));
                        rest = &rest[5..];
                    } else if rest.starts_with(['n', 'r', 't']) {
                        rest = &rest[1..];
                    } else if rest.starts_with(['\\', '"']) {
                        out += &rest[..1];
                        rest = &rest[1..];
                    } else if rest.starts_with('u') {
                        // An escape that a quote or the end cuts short.
                        rest = rest[1..].trim_start_matches(|c: char| c.is_ascii_hexdigit());
                    }
                }
                s = out + rest;
            }
            s.retain(|c| !"{}[],:\"\\ \n".contains(c));
            s
        }
        let mut state = 5u64;
        let mut random = |below: usize| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize % below
        };
        for round in 0..20_000 {
            let first = ["[", "{", "[\"[", "[\"[\\u0022", ""][random(5)];
            let text =
                (0..random(12)).fold(first.to_owned(), |t, _| t + PARTS[random(PARTS.len())]);
            // Not within an escape: which part of it is in a leaf depends on what follows.
            let mut cut = random(text.len() + 1);
            while !text.is_char_boundary(cut)
                || text[..cut]
                    .trim_end_matches(|c: char| c.is_ascii_hexdigit())
                    .trim_end_matches('u')
                    .ends_with('\\')
            {
                cut -= 1;
            }
            for at in [0, cut] {
                let mut place = JsonPlace::start();
                let mut found = place.pass(&text, 0..at, &all(&text));
                found.extend(place.pass(&text, at..text.len(), &all(&text)));
                let mut end = 0;
                for l in found
                    .iter()
                    .map(|l| l.at.clone())
                    .chain(std::iter::once(text.len()..text.len()))
                {
                    assert!(end <= l.start, "{round}: {text}");
                    let left = says(&text[end..l.start]);
                    assert_eq!(left, "", "{round}: {text:?} cut at {at}: {found:?}");
                    end = l.end;
                }
            }
        }
    }
}
