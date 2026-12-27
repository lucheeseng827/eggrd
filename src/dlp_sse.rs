//! DLP over a streamed (SSE) LLM answer.
//!
//! A model streams a few characters an event, so a value (`jane.doe@example.com`, a masking
//! placeholder) is usually split over several events, with JSON between the pieces. This reads the
//! events, joins the text each one adds to the same place of the answer (a *channel*: one choice's
//! `content`, one tool call's `arguments`, …), and looks at the joined text.
//!
//! An event goes out, in order, once all of its text is decided: while a value could still be
//! starting in it, it waits, and so does everything after it. What a value's events said is replaced
//! in the event where the value starts and dropped from the others, so the answer keeps its events.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use serde_json::Value;

use crate::dlp::{
    changes, from_json_offsets, with_pieces, without_logprobs, DlpEngine, Finding, MaskMap,
    CONTEXT_HOLD,
};
use crate::dlp_json::JsonPlace;

/// The end of a channel's text that waits for more, in bytes: longer than any signature that has no
/// end of its own.
const HOLD: usize = 256;
/// A value still unfinished after this much text is dealt with as it stands, and so is the rest of
/// it: what waits is bounded.
const HOLD_MAX: usize = 64 * 1024;
/// A channel that got nothing while the others got this much text is taken to be over.
const IDLE_TEXT: usize = 4 * 1024;
/// Lines waiting to go out, in bytes, before every channel is decided as it stands.
const QUEUE_MAX: usize = 1024 * 1024;
/// The longest line read whole; a longer one goes on in parts, each read on its own.
const LINE_MAX: usize = 16 * 1024 * 1024;

/// The string members that carry an answer piece by piece, in the APIs of OpenAI (Chat, Responses
/// and legacy completions), Anthropic, Gemini, Cohere and the servers that copy them.
const TEXT_KEYS: &[&str] = &[
    "content",
    "text",
    "reasoning_content",
    "reasoning",
    "refusal",
    "arguments",
    "partial_json",
    "thinking",
    "delta",
    "completion",
    "transcript",
    "tool_plan",
];

/// What to do with the text.
pub(crate) enum Action {
    /// Count what is found; the bytes pass as they are.
    Report(Arc<DlpEngine>),
    /// Redact what is found (the deterministic families only, never the name model), and leave out
    /// `logprobs`, which say it again: whether a value is there is known only when they are gone.
    Redact(Arc<DlpEngine>),
    /// Put the caller's own values back where the model wrote their placeholders.
    Unmask(MaskMap),
}

/// A replacement of `start..end` of a channel's text.
struct Edit {
    start: usize,
    end: usize,
    with: String,
    /// `with` as it was in the request's JSON, for text that is JSON itself.
    raw: String,
}

/// The text of one place of the answer. Offsets count from the channel's first byte.
struct Channel {
    /// The text from `base` on: some decided text for context, then the undecided.
    buf: String,
    base: usize,
    decided: usize,
    edits: Vec<Edit>,
    /// What the events show by themselves, of the undecided.
    alone: Vec<Finding>,
    /// Where the text stands in its JSON at `decided`, if it is JSON.
    place: JsonPlace,
    /// Do not look again before the text reaches this.
    look_at: usize,
    /// The text seen in the whole stream when this channel last got some.
    seen_at: usize,
    /// The choice and the member this is, to know when the next one starts.
    group: String,
    member: String,
}

impl Default for Channel {
    fn default() -> Channel {
        Channel {
            buf: String::new(),
            base: 0,
            decided: 0,
            edits: Vec::new(),
            alone: Vec::new(),
            place: JsonPlace::start(),
            look_at: 0,
            seen_at: 0,
            group: String::new(),
            member: String::new(),
        }
    }
}

impl Channel {
    fn end(&self) -> usize {
        self.base + self.buf.len()
    }

    fn open(&self) -> bool {
        self.decided < self.end()
    }
}

/// One event's piece of a channel.
struct Piece {
    channel: String,
    pointer: String,
    start: usize,
    text: String,
}

/// A line of the stream, waiting for its text to be decided.
struct Line {
    /// The line as received, its end included. Empty when it is written anew from `json`.
    raw: Vec<u8>,
    /// How long it was when received.
    size: usize,
    pieces: Vec<Piece>,
    /// The event without its text, when it is JSON.
    json: Option<Value>,
}

pub(crate) struct SseDlp {
    action: Action,
    /// The line being received.
    partial: Vec<u8>,
    /// The lines, each with its end, of an event whose JSON is not over yet.
    event: String,
    queue: VecDeque<Line>,
    queued: usize,
    channels: HashMap<String, Channel>,
    text_seen: usize,
    /// Whether the event has had a line that is not JSON: the next one is a new line of its text.
    in_text: bool,
}

impl SseDlp {
    pub(crate) fn new(action: Action) -> SseDlp {
        SseDlp {
            action,
            partial: Vec::new(),
            event: String::new(),
            queue: VecDeque::new(),
            queued: 0,
            channels: HashMap::new(),
            text_seen: 0,
            in_text: false,
        }
    }

    /// Whether the stream only passes through, its values counted.
    pub(crate) fn reports(&self) -> bool {
        matches!(self.action, Action::Report(_))
    }

    /// Whether [`finish`](Self::finish) has something left to do: bytes to return, or text to count.
    pub(crate) fn holds(&self) -> bool {
        !self.partial.is_empty()
            || !self.event.is_empty()
            || !self.queue.is_empty()
            || self.channels.values().any(Channel::open)
    }

    /// Take the next bytes, call `found` with the category of each value found, and return what can
    /// go out (for [`Action::Report`], the caller passes on the bytes it gave).
    pub(crate) fn feed(&mut self, data: &[u8], found: &mut dyn FnMut(&'static str)) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = data;
        if self.partial.last() == Some(&b'\r') && !rest.is_empty() {
            // The last read ended in a `\r`: a line's end, with this `\n` if there is one.
            let n = usize::from(rest[0] == b'\n');
            self.partial.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            let line = std::mem::take(&mut self.partial);
            self.line(line, &mut out, found);
            self.advance(&mut out, found);
        }
        while let Some(n) = line_len(rest) {
            self.partial.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            let line = std::mem::take(&mut self.partial);
            self.line(line, &mut out, found);
            self.advance(&mut out, found);
        }
        self.partial.extend_from_slice(rest);
        if self.partial.len() > LINE_MAX {
            self.whole_event(&mut out, found);
            let part = std::mem::take(&mut self.partial);
            let part = self.whole(part, found);
            self.push(part);
            self.advance(&mut out, found);
        }
        out
    }

    /// Move what is decided to `out`, and if too much still waits, the rest as it stands.
    fn advance(&mut self, out: &mut Vec<u8>, found: &mut dyn FnMut(&'static str)) {
        self.release(out);
        if self.queued > QUEUE_MAX {
            self.close(|_| true, found);
            self.release(out);
        }
    }

    /// The stream ended: decide everything and return the rest.
    pub(crate) fn finish(&mut self, found: &mut dyn FnMut(&'static str)) -> Vec<u8> {
        let mut out = Vec::new();
        let line = std::mem::take(&mut self.partial);
        if !line.is_empty() {
            self.line(line, &mut out, found);
        }
        self.whole_event(&mut out, found);
        self.close(|_| true, found);
        self.release(&mut out);
        out
    }

    fn line(&mut self, raw: Vec<u8>, out: &mut Vec<u8>, found: &mut dyn FnMut(&'static str)) {
        // A comment (a keep-alive) means nothing where it stands, so it does not wait.
        if raw.first() == Some(&b':') {
            let line = self.whole(raw, found);
            out.extend_from_slice(&line);
            return;
        }
        // An event may write its JSON on several `data` lines. A client, too, reads a byte that is no
        // UTF-8 as U+FFFD.
        if let Action::Redact(_) = self.action {
            let line = String::from_utf8_lossy(&raw);
            let begins = || {
                data_payload(line.as_bytes()).is_some_and(|payload| {
                    payload.starts_with(['{', '['])
                        && payload != "[DONE]"
                        && serde_json::from_str::<serde::de::IgnoredAny>(payload).is_err()
                })
            };
            // Until an empty line, or the end of a stream that has none.
            let goes_on = !self.event.is_empty()
                && !line.trim_end_matches(['\r', '\n']).is_empty()
                && data_payload(line.as_bytes()) != Some("[DONE]");
            if goes_on || begins() {
                self.event += &line;
                if self.event.len() > LINE_MAX {
                    self.whole_event(out, found);
                }
                return;
            }
        }
        self.whole_event(out, found);
        self.read_line(raw, out, found);
    }

    /// The event in `event` is over. If its `data` lines make JSON, it is read, and goes out, as one,
    /// and so it is if it was cut off and has `logprobs`: its later lines would not show what they are.
    fn whole_event(&mut self, out: &mut Vec<u8>, found: &mut dyn FnMut(&'static str)) {
        let event = std::mem::take(&mut self.event);
        let (data, other): (Vec<&str>, Vec<&str>) =
            lines(&event).partition(|line| data_payload(line.as_bytes()).is_some());
        let payloads: Vec<&str> = data
            .iter()
            .filter_map(|line| data_payload(line.as_bytes()))
            .collect();
        let joined = payloads.join("\n");
        if event_json(&joined).is_none() && without_logprobs(&joined).is_none() {
            for line in lines(&event) {
                self.read_line(line.as_bytes().to_vec(), out, found);
            }
            return;
        }
        for line in other {
            // The last one of a stream may have no end, and is not the last any more.
            let end = if line.ends_with(['\r', '\n']) {
                ""
            } else {
                "\n"
            };
            self.read_line([line, end].concat().into_bytes(), out, found);
        }
        let last = data[data.len() - 1];
        let end = &last[last.trim_end_matches(['\r', '\n']).len()..];
        let line = format!("data: {}{end}", payloads.join(" "));
        self.read_line(line.into_bytes(), out, found);
    }

    fn read_line(
        &mut self,
        mut raw: Vec<u8>,
        out: &mut Vec<u8>,
        found: &mut dyn FnMut(&'static str),
    ) {
        if raw.iter().all(|b| matches!(b, b'\r' | b'\n')) {
            self.in_text = false;
        }
        if let Action::Redact(_) = self.action {
            if let Some(without) = without_logprobs(&String::from_utf8_lossy(&raw)) {
                raw = without.into_bytes();
            }
        }
        let Some(payload) = data_payload(&raw) else {
            let raw = self.whole(raw, found);
            return self.push(raw);
        };
        if payload == "[DONE]" {
            self.close(|_| true, found);
            return self.push(raw);
        }
        let mut json = event_json(payload);
        let mut texts = Vec::new();
        // The event with its text in place, and what it shows by itself.
        let mut full = String::new();
        let mut alone = Vec::new();
        // Whether the event says all of its text: no other goes on with it.
        let mut all = false;
        match &mut json {
            Some(event) => {
                let (part, kind) = part_and_kind(event);
                let mut channel = format!("{part}{kind}");
                match kind.rsplit(['.', '_', '-']).next().unwrap_or_default() {
                    "stop" | "done" | "end" => {
                        self.close(|key| key.starts_with(&part), found);
                        all = true;
                    }
                    "start" | "added" | "created" | "completed" | "incomplete" | "failed" => {
                        all = true;
                    }
                    // The ping waits its turn, but the connection must not look dead until then.
                    "ping" if !self.queue.is_empty() => out.extend_from_slice(b": ping\n"),
                    _ => {}
                }
                if all {
                    // A channel to itself.
                    channel += &format!("@{}", self.text_seen);
                }
                full = event.to_string();
                take_texts(event, "", &channel, &mut texts);
            }
            None if !payload.is_empty() => {
                if let Action::Report(engine) | Action::Redact(engine) = &self.action {
                    alone.push(engine.scan_stream(payload));
                }
                texts.push(Text {
                    pointer: String::new(),
                    channel: "plain".to_owned(),
                    text: payload.to_owned(),
                });
            }
            None => {}
        }
        if texts.is_empty() {
            // Not a piece of the answer: it is read on its own, as it stands.
            let raw = self.whole(raw, found);
            return self.push(raw);
        }
        let size = raw.len();
        if let Some(event) = &mut json {
            // What else the event says, without the text.
            let around = event.to_string();
            let mut put = |clean: String| match serde_json::from_str::<Value>(&clean) {
                Ok(v) if texts.iter().all(|t| v.pointer(&t.pointer).is_some()) => {
                    *event = v;
                    raw.clear();
                    true
                }
                _ => false,
            };
            match &self.action {
                Action::Unmask(map) => {
                    let clean = map.unmask(&around);
                    if clean != around {
                        put(clean);
                    }
                }
                Action::Report(engine) | Action::Redact(engine) => {
                    let findings = engine.scan_stream(&full);
                    let outside;
                    (outside, alone) = split_findings(&full, &around, &texts, &findings, found);
                    // Names stay when one on the way to a text was a value.
                    if matches!(self.action, Action::Redact(_))
                        && !outside.is_empty()
                        && !put(redact_json(engine, &around, &outside, true))
                    {
                        put(redact_json(engine, &around, &outside, false));
                    }
                }
            }
        }
        let mut pieces = Vec::with_capacity(texts.len());
        let now: Vec<String> = texts.iter().map(|t| t.channel.clone()).collect();
        alone.resize_with(texts.len(), Vec::new);
        for (t, found_alone) in texts.into_iter().zip(alone) {
            self.text_seen += t.text.len();
            let member = t.pointer.rsplit('/').next().unwrap_or_default().to_owned();
            // `delta.reasoning_content`, then `delta.content`: a choice writes one at a time, so what
            // this event leaves out is over. It may write two (`reasoning` and `reasoning_details`).
            let group = match t.channel.find(']') {
                Some(i) => t.channel[..i].to_owned(),
                None => t.channel[..t.channel.len() - member.len().min(t.channel.len())].to_owned(),
            };
            let over: Vec<String> = self
                .channels
                .iter()
                .filter(|(k, c)| {
                    c.open() && c.group == group && c.member != member && !now.contains(k)
                })
                .map(|(k, _)| k.clone())
                .collect();
            self.close(|key| over.iter().any(|o| o == key), found);
            let c = self.channels.entry(t.channel.clone()).or_default();
            if json.is_none() {
                // The lines of one event are lines of its text.
                if self.in_text {
                    c.buf.push('\n');
                }
                self.in_text = true;
            }
            c.group = group;
            c.member = member;
            c.seen_at = self.text_seen;
            let start = c.end();
            c.buf.push_str(&t.text);
            c.alone.extend(found_alone.into_iter().map(|f| Finding {
                start: start + f.start,
                end: start + f.end,
                ..f
            }));
            decide(&self.action, c, all, found);
            pieces.push(Piece {
                channel: t.channel,
                pointer: t.pointer,
                start,
                text: t.text,
            });
        }
        if !self.reports() {
            self.queued += size;
            self.queue.push_back(Line {
                raw,
                size,
                pieces,
                json,
            });
        }
        let idle: Vec<String> = self
            .channels
            .iter()
            .filter(|(_, c)| c.open() && self.text_seen - c.seen_at > IDLE_TEXT)
            .map(|(k, _)| k.clone())
            .collect();
        self.close(|key| idle.iter().any(|i| i == key), found);
    }

    /// Queue a line that waits for nothing but the lines before it.
    fn push(&mut self, raw: Vec<u8>) {
        if self.reports() {
            return; // It went out as it came.
        }
        self.queued += raw.len();
        self.queue.push_back(Line {
            size: raw.len(),
            raw,
            pieces: Vec::new(),
            json: None,
        });
    }

    /// Take the channels `which` picks to be over: nothing more completes a value in them.
    fn close(&mut self, which: impl Fn(&str) -> bool, found: &mut dyn FnMut(&'static str)) {
        for (key, c) in &mut self.channels {
            if c.open() && which(key) {
                decide(&self.action, c, true, found);
            }
        }
    }

    /// A line that is complete in itself, dealt with. It keeps its end, and an event stays JSON.
    fn whole(&self, raw: Vec<u8>, found: &mut dyn FnMut(&'static str)) -> Vec<u8> {
        let text = String::from_utf8_lossy(&raw);
        match &self.action {
            Action::Unmask(map) => match map.unmask(&text) {
                same if same == text => raw,
                restored => restored.into_bytes(),
            },
            Action::Report(engine) | Action::Redact(engine) => {
                let findings = engine.scan_stream(&text);
                if findings.is_empty() {
                    return raw;
                }
                findings.iter().for_each(|f| found(f.category));
                match self.action {
                    Action::Redact(_) => redact_lines(engine, &text, &findings).into_bytes(),
                    _ => raw,
                }
            }
        }
    }

    /// Move the lines at the front of the queue whose text is decided to `out`.
    fn release(&mut self, out: &mut Vec<u8>) {
        while let Some(line) = self.queue.front() {
            let ready = line.pieces.iter().all(|p| {
                self.channels
                    .get(&p.channel)
                    .is_none_or(|c| p.start + p.text.len() <= c.decided)
            });
            if !ready {
                return;
            }
            let line = self.queue.pop_front().expect("the front line");
            self.queued -= line.size;
            self.write(line, out);
        }
        // Nothing waits: a channel with nothing open is only context. Keep a few.
        if self.channels.len() > 64 {
            self.channels.retain(|_, c| c.open());
        }
    }

    fn write(&mut self, line: Line, out: &mut Vec<u8>) {
        let mut changed = line.raw.is_empty();
        let mut texts = Vec::with_capacity(line.pieces.len());
        for p in line.pieces {
            let end = p.start + p.text.len();
            let is_json = match p.pointer.rsplit('/').next() {
                Some("arguments" | "partial_json") => true,
                // `response.function_call_arguments.delta`
                Some("delta") => line
                    .json
                    .as_ref()
                    .and_then(|event| event["type"].as_str())
                    .is_some_and(|kind| kind.ends_with("arguments.delta")),
                _ => false,
            };
            let mut text = String::with_capacity(p.text.len());
            let mut at = p.start;
            if let Some(c) = self.channels.get_mut(&p.channel) {
                for e in c.edits.iter().filter(|e| e.end > p.start && e.start < end) {
                    if e.start >= at {
                        text.push_str(&p.text[at - p.start..e.start - p.start]);
                        text.push_str(if is_json { &e.raw } else { &e.with });
                    }
                    at = at.max(e.end.min(end));
                    changed = true;
                }
                c.edits.retain(|e| e.end > end);
            }
            text.push_str(&p.text[at - p.start..]);
            texts.push((p.pointer, text));
        }
        if !changed {
            return out.extend_from_slice(&line.raw);
        }
        out.extend_from_slice(b"data: ");
        match line.json {
            Some(mut event) => {
                for (pointer, text) in texts {
                    if let Some(v) = event.pointer_mut(&pointer) {
                        *v = Value::String(text);
                    }
                }
                out.extend_from_slice(event.to_string().as_bytes());
            }
            // A plain line has one piece, itself. What replaces a value must not end the line.
            None => texts
                .iter()
                .for_each(|(_, t)| out.extend_from_slice(t.replace(['\r', '\n'], " ").as_bytes())),
        }
        out.push(b'\n');
    }
}

/// A string in a JSON text, without its quotes, or a number.
struct Scalar {
    start: usize,
    end: usize,
    quoted: bool,
    /// Whether it is the name of a member.
    name: bool,
}

/// The strings and numbers of `text`, which holds JSON, in order.
fn scalars(text: &str) -> impl Iterator<Item = Scalar> + '_ {
    let bytes = text.as_bytes();
    let mut at = 0;
    std::iter::from_fn(move || {
        at += bytes[at..]
            .iter()
            .position(|b| matches!(b, b'"' | b'-' | b'0'..=b'9'))?;
        let quoted = bytes[at] == b'"';
        let start = at + usize::from(quoted);
        let mut end = start;
        if quoted {
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1 + usize::from(bytes[end] == b'\\');
            }
            end = end.min(bytes.len());
            at = (end + 1).min(bytes.len());
        } else {
            while end < bytes.len()
                && matches!(bytes[end], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                end += 1;
            }
            at = end;
        }
        let after = bytes[at..].iter().find(|b| !b.is_ascii_whitespace());
        Some(Scalar {
            start,
            end,
            quoted,
            name: quoted && after == Some(&b':'),
        })
    })
}

/// The parts of `findings` that are in `s`, from its start: all of a number, and of a name only what
/// is all in it. `first` is the first finding that may be, for this scalar and for the next.
fn within(findings: &[Finding], first: &mut usize, s: &Scalar) -> Vec<Finding> {
    while findings.get(*first).is_some_and(|f| f.end <= s.start) {
        *first += 1;
    }
    findings[*first..]
        .iter()
        .take_while(|f| f.start < s.end)
        .filter(|f| !s.name || (f.start >= s.start && f.end <= s.end))
        .map(|f| Finding {
            start: if s.quoted {
                f.start.max(s.start) - s.start
            } else {
                0
            },
            end: if s.quoted { f.end.min(s.end) } else { s.end } - s.start,
            ..f.clone()
        })
        .collect()
}

/// What was found in an event as sent, `full`: what is outside its texts, by its place in `around`
/// (the event without them), which is also counted, and what is in each of `texts`.
fn split_findings(
    full: &str,
    around: &str,
    texts: &[Text],
    findings: &[Finding],
    found: &mut dyn FnMut(&'static str),
) -> (Vec<Finding>, Vec<Vec<Finding>>) {
    let mut outside: Vec<Finding> = Vec::new();
    let mut inside = Vec::with_capacity(texts.len());
    if findings.is_empty() {
        return (outside, inside);
    }
    let mut first = 0;
    // The two differ only in the texts, which are taken from `full` in the order it has them.
    for (s, a) in scalars(full).zip(scalars(around)) {
        let mut parts = within(findings, &mut first, &s);
        if let (true, Some(t)) = (a.start == a.end && s.start < s.end, texts.get(inside.len())) {
            from_json_offsets(&t.text, &mut parts);
            inside.push(parts);
            continue;
        }
        for f in parts {
            let f = Finding {
                start: a.start + f.start,
                end: a.start + f.end,
                ..f
            };
            if outside.last().is_none_or(|last| last.end <= f.start) {
                found(f.category);
                outside.push(f);
            }
        }
    }
    (outside, inside)
}

/// Redact what was found in `text`, which holds JSON, so that it still does: within its strings, and a
/// number as a string in its place. The names of members only with `names`.
///
/// A finding over several values is cut into one for each (a name that it only passes over stays), so
/// `mask` shows the end of each here, as it always did, and not only of the last.
fn redact_json(engine: &DlpEngine, text: &str, findings: &[Finding], names: bool) -> String {
    let mut first = 0;
    let parts: Vec<Finding> = scalars(text)
        .flat_map(|s| {
            let mut parts = within(findings, &mut first, &s);
            parts.retain(|_| names || !s.name);
            for f in &mut parts {
                (f.start, f.end) = (s.start + f.start, s.start + f.end);
            }
            parts
        })
        .collect();
    engine.redact(text, &parts)
}

/// Redact what was found in a whole stream, line by line, so that its events stay what they are.
pub(crate) fn redact_lines(engine: &DlpEngine, body: &str, findings: &[Finding]) -> String {
    let mut out = String::with_capacity(body.len());
    let (mut at, mut first) = (0, 0);
    for line in lines(body) {
        let payload = data_payload(line.as_bytes());
        let end = at + line.trim_end_matches(['\r', '\n']).len();
        let start = payload.map_or(at, |p| end - p.len());
        let part = Scalar {
            start,
            end,
            quoted: true,
            name: false,
        };
        let parts = within(findings, &mut first, &part);
        out.push_str(&line[..start - at]);
        let text = &body[start..end];
        if parts.is_empty() {
            out.push_str(text);
        } else if payload.and_then(event_json).is_some() {
            out.push_str(&redact_json(engine, text, &parts, true));
        } else {
            out.push_str(&engine.redact(text, &parts));
        }
        out.push_str(&line[end - at..]);
        at += line.len();
    }
    out
}

/// The event in a `data` line, if it is one in JSON.
fn event_json(payload: &str) -> Option<Value> {
    serde_json::from_str(payload)
        .ok()
        .filter(|v: &Value| v.is_object() || v.is_array())
}

/// Decide as much of the channel's text as can be: all of it when it is `over`, or else up to where
/// a value may still be going on.
fn decide(action: &Action, c: &mut Channel, over: bool, found: &mut dyn FnMut(&'static str)) {
    let from = c.decided - c.base;
    let waits = c.buf.len() - from;
    let over = over || waits > HOLD_MAX;
    // A value that goes on and on is read again only when it has grown by a part of itself: at every
    // event, that would be the square of its length.
    if !over && waits > 4 * HOLD && c.end() < c.look_at {
        return;
    }
    c.look_at = c.end() + waits / 4;
    let mut to = c.buf.len();
    match action {
        Action::Unmask(map) => {
            if !over {
                to = MaskMap::incomplete_tail(&c.buf[from..]).map_or(to, |i| from + i);
            }
            for (start, end, original) in map.placeholders(&c.buf[from..to]) {
                c.edits.push(Edit {
                    start: c.decided + start,
                    end: c.decided + end,
                    with: serde_json::from_str(&format!("\"{original}\""))
                        .unwrap_or_else(|_| original.to_owned()),
                    raw: original.to_owned(),
                });
            }
        }
        Action::Report(engine) | Action::Redact(engine) => {
            let mut findings = engine.scan_text(&c.buf);
            if !c.alone.is_empty() {
                let alone = c.alone.iter().map(|f| Finding {
                    start: f.start.saturating_sub(c.base),
                    end: f.end - c.base,
                    ..f.clone()
                });
                findings = with_pieces(&c.buf, findings, alone);
            }
            let changes = match (action, findings.is_empty()) {
                (Action::Redact(_), false) => {
                    let leaves = c.place.clone().pass(&c.buf, from..to, &findings);
                    changes(&findings, &leaves)
                }
                _ => Vec::new(),
            };
            if !over {
                to = to.saturating_sub(HOLD).max(from);
                while !c.buf.is_char_boundary(to) {
                    to -= 1;
                }
                // Never decide a part of a value.
                let values = findings.iter().chain(changes.iter().map(|c| &c.f));
                while let Some(f) = values.clone().find(|f| f.start < to && f.end > to) {
                    to = f.start.max(from);
                    if to == from {
                        break;
                    }
                }
            }
            let decided = |f: &Finding| f.end > from && f.end <= to;
            let values = findings.iter().filter(|f| decided(f));
            values.for_each(|f| found(f.category));
            for change in changes.iter().filter(|change| decided(&change.f)) {
                let (f, quote) = (&change.f, &change.quote);
                let with = engine.render(change, &c.buf[f.start..f.end]);
                let with = format!("{quote}{with}{quote}");
                c.edits.push(Edit {
                    start: c.base + f.start,
                    end: c.base + f.end,
                    raw: with.clone(),
                    with,
                });
            }
        }
    }
    if let Action::Redact(_) = action {
        c.place.pass(&c.buf, from..to, &[]);
    }
    c.decided = c.base + to;
    let decided = c.decided;
    c.alone.retain(|f| f.end > decided);
    let mut drop = to.saturating_sub(CONTEXT_HOLD);
    while !c.buf.is_char_boundary(drop) {
        drop -= 1;
    }
    c.buf.drain(..drop);
    c.base += drop;
}

/// The part of the answer an event is about (Anthropic's block, a Responses item), and its type. Only
/// a typed event names a part: the `index` of one without a type may number the events.
fn part_and_kind(event: &Value) -> (String, String) {
    match event["type"].as_str() {
        Some(kind) => (
            format!("{}/{}/", event["index"], event["item_id"]),
            kind.to_owned(),
        ),
        None => (String::new(), String::new()),
    }
}

/// A text taken out of an event.
struct Text {
    pointer: String,
    channel: String,
    text: String,
}

/// Take the pieces of the answer out of an event, leaving `""` in their place. An array's element is
/// known by its `index` when it has one, as a choice or a tool call does, or else by its position.
fn take_texts(v: &mut Value, pointer: &str, channel: &str, out: &mut Vec<Text>) {
    match v {
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                let id = item["index"].as_u64().unwrap_or(i as u64);
                take_texts(
                    item,
                    &format!("{pointer}/{i}"),
                    &format!("{channel}[{id}]"),
                    out,
                );
            }
        }
        Value::Object(members) => {
            for (key, value) in members {
                let pointer = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                let channel = format!("{channel}.{key}");
                match value {
                    Value::String(s) if TEXT_KEYS.contains(&key.as_str()) && !s.is_empty() => out
                        .push(Text {
                            pointer,
                            channel,
                            text: std::mem::take(s),
                        }),
                    _ => take_texts(value, &pointer, &channel, out),
                }
            }
        }
        _ => {}
    }
}

/// How long the first line of `text` is with its end: `\n`, `\r\n` or `\r`. `None`: it has no end, or
/// a `\r` that may be half of one.
fn line_len(text: &[u8]) -> Option<usize> {
    let i = text.iter().position(|b| matches!(b, b'\r' | b'\n'))?;
    match (text[i], text.get(i + 1)) {
        (b'\r', None) => None,
        (b'\r', Some(b'\n')) => Some(i + 2),
        _ => Some(i + 1),
    }
}

/// The lines of a whole stream, each with its end.
pub(crate) fn lines(mut body: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        let (line, rest) = body.split_at(line_len(body.as_bytes()).unwrap_or(body.len()));
        body = rest;
        (!line.is_empty()).then_some(line)
    })
}

/// The value of an SSE `data` line, without its line end.
fn data_payload(line: &[u8]) -> Option<&str> {
    let line = std::str::from_utf8(line).ok()?;
    let value = line.trim_end_matches(['\r', '\n']).strip_prefix("data:")?;
    Some(value.strip_prefix(' ').unwrap_or(value))
}

/// The texts a whole SSE body streams, one of each channel: what a scan of a buffered stream reads
/// besides the body itself.
pub(crate) fn joined_texts(body: &str) -> Vec<String> {
    let mut joined: Vec<String> = Vec::new();
    let mut channels: HashMap<String, usize> = HashMap::new();
    let mut in_text = false;
    for line in lines(body) {
        in_text &= !matches!(line, "\n" | "\r\n" | "\r");
        let Some(payload) = data_payload(line.as_bytes()).filter(|p| *p != "[DONE]") else {
            continue;
        };
        let mut texts = Vec::new();
        let mut between = "";
        if let Some(mut event) = event_json(payload) {
            let (part, kind) = part_and_kind(&event);
            take_texts(&mut event, "", &format!("{part}{kind}"), &mut texts);
        } else {
            texts.push(Text {
                pointer: String::new(),
                channel: "plain".to_owned(),
                text: payload.to_owned(),
            });
            between = if in_text { "\n" } else { "" };
            in_text = true;
        }
        for t in texts {
            let i = *channels.entry(t.channel).or_insert(joined.len());
            if i == joined.len() {
                joined.push(String::new());
            }
            joined[i].push_str(between);
            joined[i].push_str(&t.text);
        }
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn joined_text(body: &str) -> String {
        joined_texts(body).join("\n")
    }

    fn engine() -> Arc<DlpEngine> {
        let cfg = crate::config::DlpCfg {
            mode: "redact".into(),
            stream_redact: true,
            national_ids: vec!["my_mykad".into()],
            ..Default::default()
        };
        Arc::new(DlpEngine::build(&cfg).unwrap().unwrap())
    }

    /// One event of an API: `(text) -> data payload`.
    type Shape = fn(&str) -> Value;

    const SHAPES: &[(&str, Shape)] = &[
        (
            "openai chat",
            |t| serde_json::json!({"id":"c","choices":[{"index":0,"delta":{"content":t},"finish_reason":null}]}),
        ),
        (
            "openai reasoning",
            |t| serde_json::json!({"choices":[{"index":0,"delta":{"content":null,"reasoning_content":t}}]}),
        ),
        (
            "openai tool call",
            |t| serde_json::json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":t}}]}}]}),
        ),
        (
            "openai completions",
            |t| serde_json::json!({"choices":[{"index":0,"text":t}]}),
        ),
        (
            "openai responses",
            |t| serde_json::json!({"type":"response.output_text.delta","item_id":"m","output_index":0,"content_index":0,"delta":t}),
        ),
        (
            "anthropic",
            |t| serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":t}}),
        ),
        (
            "anthropic tool use",
            |t| serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":t}}),
        ),
        (
            "cohere tool plan",
            |t| serde_json::json!({"type":"tool-plan-delta","delta":{"message":{"tool_plan":t}}}),
        ),
        (
            "anthropic completions",
            |t| serde_json::json!({"type":"completion","completion":t,"stop_reason":null}),
        ),
        (
            "a type of its own",
            |t| serde_json::json!({"type":"token","content":t}),
        ),
        (
            "gemini",
            |t| serde_json::json!({"candidates":[{"content":{"parts":[{"text":t}],"role":"model"}}]}),
        ),
        ("plain", |t| Value::String(t.to_owned())),
    ];

    fn event(shape: Shape, text: &str) -> String {
        match shape(text) {
            Value::String(plain) => format!("data: {plain}\n\n"),
            v => format!("data: {v}\n\n"),
        }
    }

    /// Run `stream`, given in reads of `read` bytes, and return what came out and what was counted.
    fn run(action: Action, stream: &str, read: usize) -> (String, Vec<&'static str>) {
        let mut sse = SseDlp::new(action);
        let (mut out, mut found) = (Vec::new(), Vec::new());
        for part in stream.as_bytes().chunks(read) {
            out.extend(sse.feed(part, &mut |c| found.push(c)));
        }
        out.extend(sse.finish(&mut |c| found.push(c)));
        assert!(!sse.holds());
        (String::from_utf8(out).unwrap(), found)
    }

    const VALUES: &[(&str, &str)] = &[
        ("mail jane.doe@example.com now", "jane.doe@example.com"),
        ("card 4111 1111 1111 1111 ok", "4111 1111 1111 1111"),
        ("ssn 123-45-6789 ok", "123-45-6789"),
        ("the IC 880101145678 ok", "880101145678"),
    ];

    #[test]
    fn a_value_is_redacted_wherever_the_deltas_split_it() {
        let engine = engine();
        for (api, shape) in SHAPES {
            for (text, value) in VALUES {
                for at in 1..text.len() {
                    let stream = format!(
                        "{}{}data: [DONE]\n\n",
                        event(*shape, &text[..at]),
                        event(*shape, &text[at..])
                    );
                    let (out, found) = run(Action::Redact(engine.clone()), &stream, 7);
                    let said = joined_text(&out);
                    assert!(!said.contains(value), "{api} split at {at}: {said}");
                    assert!(said.contains("[REDACTED:"), "{api} split at {at}: {said}");
                    let (before, after) = text.split_once(value).unwrap();
                    assert!(
                        said.starts_with(before) && said.ends_with(after),
                        "{api} split at {at}: {said}"
                    );
                    assert_eq!(found.len(), 1, "{api} split at {at}: {found:?}");
                    assert!(out.ends_with("data: [DONE]\n\n"));
                }
            }
        }
    }

    #[test]
    fn a_character_a_delta_is_redacted_too() {
        for (api, shape) in SHAPES {
            for (text, value) in VALUES {
                // Far into a long answer, so that the text decided before it is gone.
                let text = format!("{}{text}{}", "né word ".repeat(40), " more".repeat(60));
                let stream: String = text
                    .chars()
                    .map(|c| event(*shape, &c.to_string()))
                    .collect();
                let (out, found) = run(Action::Redact(engine()), &stream, 1000);
                let tag = found.first().map(|c| format!("[REDACTED:{c}]")).unwrap();
                assert_eq!(joined_text(&out), text.replace(value, &tag), "{api}");
                assert_eq!(found.len(), 1, "{api}: {found:?}");
            }
        }
    }

    #[test]
    fn a_clean_stream_keeps_its_bytes() {
        let stream = ": hello\r\n\r\nevent: x\r\nid: 7\r\ndata: {\"choices\": [ {\"index\":0, \"delta\":{\"content\":\"A \\u00e9 \"} } ]}\r\n\r\nretry: 5\ndata:{\"choices\":[],\"usage\":{\"total_tokens\":3}}\n\ndata: [DONE]\n\n";
        for read in [1, 5, 4096] {
            let (out, found) = run(Action::Redact(engine()), stream, read);
            assert_eq!(
                out.replace(": hello\r\n", ""),
                stream.replace(": hello\r\n", "")
            );
            assert!(out.contains(": hello\r\n") && found.is_empty());
        }
    }

    /// Some servers say the reasoning in two members of each event.
    #[test]
    fn a_text_said_in_two_members_at_once_is_read_in_both() {
        let mirrored: &[Shape] = &[
            |t| serde_json::json!({"choices":[{"index":0,"delta":{"content":"","reasoning":t,"reasoning_details":[{"type":"reasoning.text","text":t,"index":0}]}}]}),
            |t| serde_json::json!({"choices":[{"index":0,"delta":{"reasoning":t,"reasoning_content":t}}]}),
        ];
        let mut map = MaskMap::default();
        let ph = map.placeholder_for("email", "alice@example.com");
        for shape in mirrored {
            for at in 1.."mail jane.doe@example.com now".len() {
                let text = "mail jane.doe@example.com now";
                let stream = event(*shape, &text[..at]) + &event(*shape, &text[at..]);
                let (out, _) = run(Action::Redact(engine()), &stream, 64);
                let said = "mail [REDACTED:email] now";
                assert_eq!(joined_text(&out), format!("{said}\n{said}"), "at {at}");
            }
            let text = format!("to {ph} now");
            for at in 1..text.len() {
                let stream = event(*shape, &text[..at]) + &event(*shape, &text[at..]);
                let (out, _) = run(Action::Unmask(map.clone()), &stream, 64);
                let said = "to alice@example.com now";
                assert_eq!(joined_text(&out), format!("{said}\n{said}"), "at {at}");
            }
        }
    }

    /// Text Generation Inference numbers its events with the member that names a block elsewhere.
    #[test]
    fn an_index_that_counts_events_does_not_split_the_text() {
        let stream: String = ["mail jane.d", "oe@exam", "ple.com now"]
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let event =
                    serde_json::json!({"index":i,"token":{"id":i,"text":t},"generated_text":null});
                format!("data:{event}\n\n")
            })
            .collect();
        assert_eq!(joined_text(&stream), "mail jane.doe@example.com now");
        let (out, _) = run(Action::Redact(engine()), &stream, 64);
        assert_eq!(joined_text(&out), "mail [REDACTED:email] now");
    }

    /// The text of an event that says all of it is not taken for the start of the next one's.
    #[test]
    fn a_whole_text_goes_out_at_once_and_joins_nothing() {
        let whole = |t: &str| {
            event(
                |t| serde_json::json!({"type":"response.output_text.done","item_id":"m","text":t}),
                t,
            )
        };
        let mut sse = SseDlp::new(Action::Redact(engine()));
        let first = whole("room 12");
        assert_eq!(sse.feed(first.as_bytes(), &mut |_| ()), first.as_bytes());
        let out = sse.feed(whole("4111 1111 1111 1111").as_bytes(), &mut |_| ());
        assert_eq!(
            joined_text(&String::from_utf8(out).unwrap()),
            "[REDACTED:credit_card]"
        );
        // An escape hides the value from a scan of the bytes, not from one of the text.
        let hidden = whole("jane.doe@example.com").replace('@', "\\u0040");
        let out = sse.feed(hidden.as_bytes(), &mut |_| ());
        assert_eq!(
            joined_text(&String::from_utf8(out).unwrap()),
            "[REDACTED:email]"
        );
    }

    /// A stream held whole comes in one read, however long it is.
    #[test]
    fn a_value_late_in_a_long_body_is_redacted_in_one_read() {
        let chat = SHAPES[0].1;
        let mut stream = event(chat, &"word ".repeat(100)).repeat(QUEUE_MAX / 400);
        assert!(stream.len() > QUEUE_MAX);
        stream += &event(chat, "mail jane.d");
        stream += &event(chat, "oe@example.com now");
        let (out, _) = run(Action::Redact(engine()), &stream, stream.len());
        assert!(joined_text(&out).ends_with("mail [REDACTED:email] now"));
    }

    #[test]
    fn events_without_text_do_not_wait_without_bound() {
        let mut sse = SseDlp::new(Action::Redact(engine()));
        sse.feed(event(SHAPES[0].1, "hi").as_bytes(), &mut |_| ());
        let other = format!("data: {{\"b64\":\"{}\"}}\n\n", "/".repeat(QUEUE_MAX / 4));
        let mut out = 0;
        for _ in 0..8 {
            out += sse.feed(other.as_bytes(), &mut |_| ()).len();
            assert!(sse.queued <= QUEUE_MAX);
        }
        assert!(out > QUEUE_MAX);
        // An event rewritten outside its text counts for what it was.
        let noted = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"x\"}}}}],\"note\":\"bob@example.org{}\"}}\n",
            " y".repeat(1000)
        );
        let mut sse = SseDlp::new(Action::Redact(engine()));
        sse.feed(noted.as_bytes(), &mut |_| ());
        assert_eq!(sse.queued, noted.len());
    }

    #[test]
    fn a_ping_behind_waiting_text_still_keeps_the_connection_alive() {
        let ping = "event: ping\ndata: {\"type\":\"ping\"}\n\n";
        let mut sse = SseDlp::new(Action::Redact(engine()));
        assert_eq!(sse.feed(ping.as_bytes(), &mut |_| ()), ping.as_bytes());
        let block = event(SHAPES[5].1, "Let me look.");
        assert!(sse.feed(block.as_bytes(), &mut |_| ()).is_empty());
        assert_eq!(sse.feed(ping.as_bytes(), &mut |_| ()), b": ping\n");
        assert_eq!(sse.finish(&mut |_| ()), (block + ping).as_bytes());
    }

    #[test]
    fn a_report_counts_once_and_waits_for_the_end_to_do_it() {
        let chat = SHAPES[0].1;
        let stream: String = "mail jane.doe@example.com now"
            .chars()
            .map(|c| event(chat, &c.to_string()))
            .collect();
        let mut sse = SseDlp::new(Action::Report(engine()));
        let mut found = Vec::new();
        sse.feed(stream.as_bytes(), &mut |c| found.push(c));
        assert!(sse.holds());
        sse.finish(&mut |c| found.push(c));
        assert!(!sse.holds());
        assert_eq!(found, ["email"]);
    }

    #[test]
    fn interleaved_choices_are_read_apart() {
        let chat = |i: usize, t: &str| {
            format!(
                "data: {}\n\n",
                serde_json::json!({"choices":[{"index":i,"delta":{"content":t}}]})
            )
        };
        let stream = [
            chat(0, "a jane.d"),
            chat(1, "b 123-4"),
            chat(0, "oe@example.com"),
            chat(1, "5-6789"),
        ]
        .concat();
        let (out, _) = run(Action::Redact(engine()), &stream, 64);
        assert_eq!(joined_text(&out), "a [REDACTED:email]\nb [REDACTED:ssn]");
    }

    #[test]
    fn the_next_part_of_the_answer_does_not_wait_for_the_end() {
        let engine = engine();
        // Reasoning, then the answer, of one choice; and one Anthropic block, then another.
        let reasoning = event(SHAPES[1].1, "thinking about it");
        let answer = event(SHAPES[0].1, "The answer.");
        let mut sse = SseDlp::new(Action::Redact(engine.clone()));
        assert!(sse.feed(reasoning.as_bytes(), &mut |_| ()).is_empty());
        assert_eq!(
            sse.feed(answer.as_bytes(), &mut |_| ()),
            reasoning.as_bytes()
        );
        let block = event(SHAPES[5].1, "Let me look.");
        let stop = "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n";
        let mut sse = SseDlp::new(Action::Redact(engine));
        assert!(sse.feed(block.as_bytes(), &mut |_| ()).is_empty());
        assert_eq!(
            sse.feed(stop.as_bytes(), &mut |_| ()),
            [block.as_bytes(), stop.as_bytes()].concat()
        );
    }

    #[test]
    fn what_waits_is_bounded() {
        let chat = SHAPES[0].1;
        let mut sse = SseDlp::new(Action::Redact(engine()));
        // One unbroken key, for ever.
        sse.feed(event(chat, "the key sk-").as_bytes(), &mut |_| ());
        let (mut sent, mut most) = (0, 0);
        for i in 0..40_000u32 {
            let piece = format!("{:x}", i.wrapping_mul(2_654_435_761));
            sent += piece.len();
            sse.feed(event(chat, &piece).as_bytes(), &mut |_| ());
            let waits: usize = sse.channels.values().map(|c| c.buf.len()).sum();
            assert!(waits <= HOLD_MAX + 1024, "{waits} bytes wait of {sent}");
            most = most.max(waits);
        }
        assert!(sent > 2 * HOLD_MAX && most > HOLD_MAX, "{most} of {sent}");
    }

    #[test]
    fn placeholders_are_restored_wherever_the_deltas_split_them() {
        for (api, shape) in SHAPES {
            let mut map = MaskMap::default();
            let ph = map.placeholder_for("email", "alice@example.com");
            let text = format!("to {ph} <b> now");
            for at in 1..text.len() {
                let stream = event(*shape, &text[..at]) + &event(*shape, &text[at..]);
                let (out, _) = run(Action::Unmask(map.clone()), &stream, 11);
                assert_eq!(
                    joined_text(&out),
                    "to alice@example.com <b> now",
                    "{api} split at {at}"
                );
            }
            // Only a placeholder that may be going on waits.
            let mut sse = SseDlp::new(Action::Unmask(map));
            let clean = event(*shape, "hello there");
            assert_eq!(sse.feed(clean.as_bytes(), &mut |_| ()), clean.as_bytes());
        }
    }

    #[test]
    fn a_restored_value_keeps_the_json_valid() {
        let mut map = MaskMap::default();
        // As the request's JSON had it, escapes and all.
        let ph = map.placeholder_for("name", r#"Ann \"Z\" Lee"#);
        let (out, _) = run(
            Action::Unmask(map.clone()),
            &event(SHAPES[0].1, &format!("Hi {ph}")),
            9,
        );
        assert_eq!(joined_text(&out), r#"Hi Ann "Z" Lee"#);
        let args = event(SHAPES[2].1, &format!("{{\"to\":\"{ph}\"}}"));
        let (out, _) = run(Action::Unmask(map.clone()), &args, 9);
        let args: Value = serde_json::from_str(&joined_text(&out)).unwrap();
        assert_eq!(args["to"], r#"Ann "Z" Lee"#);
        let (out, _) = run(
            Action::Unmask(map),
            &event(
                |t| serde_json::json!({"type":"response.function_call_arguments.delta","item_id":"f","delta":t}),
                &format!("{{\"to\":\"{ph}\"}}"),
            ),
            9,
        );
        let args: Value = serde_json::from_str(&joined_text(&out)).unwrap();
        assert_eq!(args["to"], r#"Ann "Z" Lee"#);
    }

    #[test]
    fn logprobs_do_not_say_what_was_redacted() {
        let said = |t: &str| {
            event(
                |t| serde_json::json!({"choices":[{"index":0,"delta":{"content":t},"logprobs":{"content":[{"token":t}]}}]}),
                t,
            )
        };
        let stream = said("mail jane.d") + &said("oe@example.com now");
        let (out, _) = run(Action::Redact(engine()), &stream, 64);
        assert_eq!(joined_text(&out), "mail [REDACTED:email] now");
        assert!(!out.contains("jane.d") && !out.contains("token"), "{out}");
        assert_eq!(out.matches("\"logprobs\":null").count(), 2);
        // A byte that is no text does not keep them in, and an event cut off does not take the next.
        let mut sse = SseDlp::new(Action::Redact(engine()));
        let mut out = sse.feed(b"data: {\"logprobs\":{\"token\":\"ja\xff\"}}\n\ndata: {\"logprobs\":{\"token\":\"ja\n\n", &mut |_| ());
        out.extend(sse.feed(b"data: {\"a\":1}\n\n", &mut |_| ()));
        out.extend(sse.finish(&mut |_| ()));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "data: {\"logprobs\":null}\n\ndata: {\"logprobs\":null\n\ndata: {\"a\":1}\n\n"
        );
        // Nothing is taken out where nothing is redacted.
        assert_eq!(
            run(Action::Unmask(MaskMap::default()), &stream, 64).0,
            stream
        );
        // On several lines. What is no JSON together stays as it is, and so does what only passes.
        let apart = "data: {\"logprobs\": {\r\ndata:   \"content\": [{\"token\": \"jane.d\"}]\r\n: ping\r\nid: 4\r\ndata: }, \"card\":\r\ndata: 4111111111111111}\r\n\r\n";
        for read in [1, 7, 1000] {
            assert_eq!(
                run(Action::Redact(engine()), apart, read).0,
                ": ping\r\nid: 4\r\ndata: {\"logprobs\": null, \"card\": \"[REDACTED:credit_card]\"}\r\n\r\n"
            );
            assert_eq!(
                run(Action::Unmask(MaskMap::default()), apart, read).0,
                apart
            );
            let note = "data: [1] one\ndata: {two\ndata: three\nid: 4\n\ndata: [DONE]\n\n";
            assert_eq!(run(Action::Redact(engine()), note, read).0, note);
        }
        // Cut off within its `logprobs`, or with a byte that is no text.
        for (broken, want) in [
            (
                &b"data: {\"logprobs\": {\"content\": [\nid: 4\ndata: {\"token\": \"jane.d\"},\n"[..],
                "id: 4\ndata: {\"logprobs\": null\n",
            ),
            (
                &b"data: {\"logprobs\": {\"content\": [\ndata: {\"token\": \"\xff\"},\ndata: {\"token\": \"jane.d\"}]}}\n\n"[..],
                "data: {\"logprobs\": null}\n\n",
            ),
            (
                &b"data: {\"a\":\ndata: 1}\nid: 4"[..],
                "id: 4\ndata: {\"a\": 1}\n",
            ),
        ] {
            let mut sse = SseDlp::new(Action::Redact(engine()));
            let mut out = sse.feed(broken, &mut |_| ());
            out.extend(sse.finish(&mut |_| ()));
            assert_eq!(String::from_utf8(out).unwrap(), want);
        }
        // `[DONE]` does not wait, and a stream may end within an event.
        let mut sse = SseDlp::new(Action::Redact(engine()));
        assert_eq!(sse.feed(b"data: [DONE]\n", &mut |_| ()), b"data: [DONE]\n");
        let broken = b"data: {\"a\":\ndata: [DONE]\n";
        assert_eq!(sse.feed(broken, &mut |_| ()), broken);
        assert_eq!(sse.feed(b"data: {\"a\":\n", &mut |_| ()), b"");
        assert!(sse.holds());
        assert_eq!(sse.finish(&mut |_| ()), b"data: {\"a\":\n");
    }

    /// A tool call's arguments are JSON, so a value may follow an escape.
    #[test]
    fn redacted_arguments_stay_valid_json() {
        for (_, value) in VALUES {
            let args = serde_json::json!({"body": format!("the IC\n{value}\nbye")}).to_string();
            for at in 1..args.len() {
                let stream = event(SHAPES[2].1, &args[..at]) + &event(SHAPES[2].1, &args[at..]);
                let (out, _) = run(Action::Redact(engine()), &stream, 64);
                let out: Value = serde_json::from_str(&joined_text(&out)).unwrap();
                let body = out["body"].as_str().unwrap();
                assert!(body.starts_with("the IC\n[REDACTED:"), "at {at}: {body}");
                assert!(body.ends_with("]\nbye"), "at {at}: {body}");
            }
        }
    }

    #[test]
    fn a_whole_value_outside_the_text_is_still_redacted() {
        let stream = "data: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"content\":[{\"text\":\"jane.doe@example.com\"}]}]}}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}],\"note\":\"bob@example.org\"}\n\n";
        let (out, _) = run(Action::Redact(engine()), stream, 50);
        assert!(!out.contains("jane.doe@") && !out.contains("bob@"), "{out}");
        assert!(out.contains("\"hi\""));
    }

    /// One value does not keep another from being redacted, and the event stays JSON.
    #[test]
    fn a_number_that_reads_as_a_card_is_redacted_with_the_rest() {
        let around = r#""at": 4111111111111111, "note":"bob@example.org","n":[-1.5e3,{"jane@example.com":"x \" 123-45-6789"}]"#;
        for text in [r#""content":"hi""#, r#""role":"assistant""#] {
            let stream = format!(
                "data: {{{around},\"choices\":[{{\"index\":0,\"delta\":{{{text}}}}}]}}\n\n"
            );
            let (out, _) = run(Action::Redact(engine()), &stream, 50);
            let event: Value =
                serde_json::from_str(data_payload(out.trim().as_bytes()).unwrap()).unwrap();
            assert_eq!(event["at"], "[REDACTED:credit_card]");
            assert_eq!(event["note"], "[REDACTED:email]");
            assert_eq!(event["n"][0], -1500.0);
            assert_eq!(event["n"][1]["[REDACTED:email]"], "x \" [REDACTED:ssn]");
        }
    }

    /// The text is still found by the names that lead to it.
    #[test]
    fn a_name_that_leads_to_a_text_stays() {
        let stream = "data: {\"jane@example.com\":{\"text\":\"SSN 123-45-6789\"},\"b\":\"bob@example.org\"}\n\n";
        let (out, _) = run(Action::Redact(engine()), stream, 50);
        let event: Value =
            serde_json::from_str(data_payload(out.trim().as_bytes()).unwrap()).unwrap();
        assert_eq!(event["jane@example.com"]["text"], "SSN [REDACTED:ssn]");
        assert_eq!(event["b"], "[REDACTED:email]");
    }

    /// Whatever a pattern takes, across members or not, what is left is JSON.
    #[test]
    fn a_redacted_event_is_json_whatever_is_found() {
        let json = r#"{"a":"b\"c\\","n": -12.5e+3,"é":[1,"",null,{"d":"\u00e9"}],"t":true}"#;
        let engine = engine();
        let unicode = json.find(r"\u").unwrap();
        let ends: Vec<usize> = (0..=json.len())
            .filter(|i| json.is_char_boundary(*i))
            .collect();
        for &start in &ends {
            for &end in ends.iter().filter(|e| **e > start) {
                let mid_escape = |i: usize| {
                    let run = json[..i].len() - json[..i].trim_end_matches('\\').len();
                    run % 2 == 1 || (1..6).contains(&i.wrapping_sub(unicode))
                };
                if mid_escape(start) || mid_escape(end) {
                    continue; // The scanner takes escapes whole.
                }
                let f = Finding {
                    category: "custom",
                    start,
                    end,
                    score: 1.0,
                };
                let out = redact_json(&engine, json, std::slice::from_ref(&f), true);
                let v = serde_json::from_str::<Value>(&out);
                assert!(v.is_ok(), "{start}..{end}: {out}");
                let out = redact_json(&engine, json, &[f], false);
                let v = serde_json::from_str::<Value>(&out);
                assert!(
                    v.is_ok_and(|v| v.get("é").is_some()),
                    "{start}..{end}: {out}"
                );
            }
        }
    }

    /// A pattern for the bytes as sent, where a backslash is written as two.
    #[test]
    fn a_pattern_with_a_backslash_finds_streamed_text() {
        let engine = DlpEngine::build(&crate::config::DlpCfg {
            mode: "redact".into(),
            custom_patterns: vec![r"C:\\\\secret\\\\\w+".into()],
            ..Default::default()
        });
        let engine = Arc::new(engine.unwrap().unwrap());
        let said = r"see C:\secret\plan now";
        for at in 1..said.len() {
            let stream = event(SHAPES[0].1, &said[..at]) + &event(SHAPES[0].1, &said[at..]);
            let (out, _) = run(Action::Redact(Arc::clone(&engine)), &stream, 64);
            assert_eq!(joined_text(&out), "see [REDACTED:custom] now", "at {at}");
        }
    }

    /// What an event shows by itself is found, whatever the text before it ends in.
    #[test]
    fn a_value_whole_in_one_event_is_not_hidden_by_the_last() {
        let record = |t: &str| event(|t| serde_json::json!({ "text": t }), t);
        for (stream, value) in [
            (
                "data: Name Joe\ndata: 123-45-6789\n\n".to_owned(),
                "123-45-6789",
            ),
            // The word that makes it an ID is on the line before.
            (
                "data: the IC\r\ndata: 880101145678\r\n\r\n".to_owned(),
                "880101145678",
            ),
            (
                record("done") + &record("123-45-6789") + &record("ok"),
                "123-45-6789",
            ),
            (
                record("done") + &record("a\n\"4111 1111 1111 1111") + &record("2"),
                "4111 1111 1111 1111",
            ),
            // The word is in another member.
            (
                event(
                    |t| serde_json::json!({"label":"IC","text":t}),
                    "880101145678",
                ),
                "880101145678",
            ),
        ] {
            let (out, found) = run(Action::Redact(engine()), &stream, 7);
            assert!(!out.contains(value), "{out}");
            assert_eq!(out.matches("[REDACTED:").count(), 1, "{out}");
            assert_eq!(found.len(), 1);
            assert_eq!(run(Action::Report(engine()), &stream, 7).1, found);
        }
    }

    /// Any text, cut anywhere: no value is left, in an event or in what the events join up to, and
    /// what was JSON still is.
    #[test]
    fn no_value_is_left_whatever_the_text_and_the_cuts() {
        const PARTS: &[&str] = &[
            "done",
            " ",
            " ",
            "\n",
            "\\",
            "\\\\",
            "\"",
            "n",
            "é",
            "1",
            "IC ",
            "\\u00e9",
            "C:\\nick",
            "\\n",
            "a.b",
            "123-45-6789",
            "4111 1111 1111 1111",
            "jane@example.com",
            "880101145678",
        ];
        let engine = engine();
        let mut state = 7u64;
        let mut random = |below: usize| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize % below
        };
        let mut redacted = 0;
        for round in 0..3000 {
            let mut said = String::new();
            for _ in 0..1 + random(7) {
                let part = PARTS[random(PARTS.len())];
                // A value once, so that it is clear which one is left.
                if part.len() < 9 || !said.contains(part) {
                    said += part;
                }
            }
            let is_args = random(2) == 0;
            let (shape, said) = match is_args {
                true => {
                    // Numbers too, also in JSON within the arguments.
                    let n = [
                        json!(7),
                        json!(4111111111111111u64),
                        json!([-4111111111111111i64]),
                    ][random(3)]
                    .clone();
                    let args = match random(3) {
                        0 => json!({ "a": said }),
                        1 => json!({ "a": said, "n": n }),
                        _ => json!({ "a": json!({ "a": said, "n": n }).to_string(), "n": n }),
                    };
                    (SHAPES[2].1, args.to_string())
                }
                false => (SHAPES[0].1, said),
            };
            let mut cuts: Vec<usize> = (0..random(6)).map(|_| random(said.len() + 1)).collect();
            cuts.retain(|at| said.is_char_boundary(*at));
            cuts.extend([0, said.len()]);
            cuts.sort_unstable();
            let events: Vec<String> = cuts
                .windows(2)
                .filter(|w| w[0] < w[1])
                .map(|w| event(shape, &said[w[0]..w[1]]))
                .collect();
            let stream = events.concat();
            let (out, found) = run(Action::Redact(Arc::clone(&engine)), &stream, 1 + random(90));
            let values = |text: &str, found: Vec<Finding>| -> Vec<String> {
                found
                    .iter()
                    .map(|f| text[f.start..f.end].to_owned())
                    .collect()
            };
            // Taking one value out may leave what reads as another, so it is these that must be gone.
            let mut there = values(&said, engine.scan_text(&said));
            for e in &events {
                there.extend(values(e, engine.scan_stream(e)));
            }
            let left = |text: &str, found: Vec<Finding>| {
                values(text, found).iter().any(|v| there.contains(v))
            };
            let about = format!("round {round}: {said:?} in\n{stream}gave\n{out}");
            for line in out.lines().filter(|l| !l.is_empty()) {
                let payload = data_payload(line.as_bytes()).unwrap();
                assert!(event_json(payload).is_some(), "{about}");
                assert!(!left(payload, engine.scan_stream(payload)), "{about}");
            }
            let text = joined_text(&out);
            assert!(!left(&text, engine.scan_text(&text)), "{about}");
            if is_args {
                let args = serde_json::from_str::<Value>(&text);
                assert!(args.is_ok(), "{about}");
                let is = args.unwrap()["a"].as_str().map(event_json);
                let was = serde_json::from_str::<Value>(&said).unwrap()["a"]
                    .as_str()
                    .map(event_json);
                assert_eq!(is.map(|v| v.is_some()), was.map(|v| v.is_some()), "{about}");
            }
            // On several `data` lines, the events are the same.
            let written = |line_break: &str| -> String {
                let payload = |e: &String| event_json(data_payload(e.trim_end().as_bytes())?);
                let pretty = events
                    .iter()
                    .map(|e| serde_json::to_string_pretty(&payload(e).unwrap()).unwrap());
                pretty
                    .map(|e| format!("data: {}\n\n", e.replace('\n', line_break)))
                    .collect()
            };
            let read =
                |stream: &str, read: usize| run(Action::Redact(Arc::clone(&engine)), stream, read);
            let on_one = read(&written(" "), 1000);
            assert_eq!(
                read(&written("\ndata: "), 1 + random(90)),
                on_one,
                "{about}"
            );
            let shows = !there.is_empty();
            assert_eq!(shows, !found.is_empty(), "{about}");
            if !shows {
                assert_eq!(out, stream);
            }
            redacted += usize::from(shows);
        }
        assert!((500..2500).contains(&redacted), "{redacted}");
    }

    /// A line may end in `\n`, `\r\n` or `\r`, wherever the reads cut it.
    #[test]
    fn every_line_end_is_one() {
        for end in ["\n", "\r\n", "\r"] {
            let shape = |t: &str| event(SHAPES[0].1, t).replace('\n', end);
            let lines = format!("data: the IC{end}data: 880101145678{end}{end}");
            let stream =
                shape("mail jane.d") + ": ping" + end + &lines + &shape("oe@example.com now");
            assert_eq!(joined_texts(&stream).len(), 2);
            for read in 1..40 {
                let (out, found) = run(Action::Redact(engine()), &stream, read);
                assert_eq!(
                    joined_text(&out),
                    "mail [REDACTED:email] now\nthe IC\n[REDACTED:my_mykad]",
                    "{read}"
                );
                assert_eq!(found.len(), 2);
                assert_eq!(run(Action::Report(engine()), &stream, read).1.len(), 2);
            }
            // The events before the last do not wait for the end.
            let mut sse = SseDlp::new(Action::Redact(engine()));
            let long = shape(&"word ".repeat(200)).repeat(2);
            assert!(!sse.feed(long.as_bytes(), &mut |_| ()).is_empty());
        }
    }

    /// A stream that is only counted passes as it came, so nothing of it is kept but the open text.
    #[test]
    fn a_report_keeps_no_lines() {
        let mut sse = SseDlp::new(Action::Report(engine()));
        let mut found = 0;
        for t in ["jane.d", "oe@example.com", " ok"] {
            sse.feed(event(SHAPES[0].1, t).as_bytes(), &mut |_| found += 1);
            assert!(sse.queue.is_empty() && sse.holds());
        }
        assert!(sse.finish(&mut |_| found += 1).is_empty() && !sse.holds());
        assert_eq!(found, 1);
    }

    /// A number in a tool call's arguments, or in an answer that is JSON, becomes a string, wherever it
    /// is cut.
    #[test]
    fn a_redacted_number_leaves_the_json_of_a_text_valid() {
        let inner = json!({"card": 4111111111111111u64, "ok": [1, 2.5]}).to_string();
        let json = json!({"n": -4111111111111111i64, "in": inner, "ok": 3}).to_string();
        let dotnet = crate::dlp_json::as_dotnet_writes(&json);
        let prose = "[1] card: 4111111111111111, ok".to_owned();
        for (_, shape) in [SHAPES[0], SHAPES[2]] {
            for text in [&json, &dotnet, &prose] {
                for at in 1..text.len() {
                    let stream = event(shape, &text[..at]) + &event(shape, &text[at..]);
                    let (out, found) = run(Action::Redact(engine()), &stream, 64);
                    let out = joined_text(&out);
                    if text == &prose {
                        assert_eq!(out, "[1] card: [REDACTED:credit_card], ok", "{at}");
                        continue;
                    }
                    assert_eq!(found.len(), 2, "{at}");
                    let out: Value = serde_json::from_str(&out).unwrap();
                    assert_eq!(
                        (&out["n"], &out["ok"]),
                        (&json!("[REDACTED:credit_card]"), &json!(3))
                    );
                    let inner: Value = serde_json::from_str(out["in"].as_str().unwrap()).unwrap();
                    assert_eq!(
                        inner,
                        json!({"card": "[REDACTED:credit_card]", "ok": [1, 2.5]})
                    );
                }
            }
        }
    }

    /// The text before a number has long gone out when the number comes.
    #[test]
    fn a_number_far_into_a_text_is_still_known_as_one() {
        let long = "[1, word] ".repeat(300);
        let inner = json!({"a": long, "card": 4111111111111111u64}).to_string();
        let text = json!({"a": long, "in": inner, "n": [4111111111111111u64]}).to_string();
        for size in [7, 50, 700] {
            let pieces: Vec<&[u8]> = text.as_bytes().chunks(size).collect();
            let stream: String = pieces
                .iter()
                .map(|p| event(SHAPES[2].1, std::str::from_utf8(p).unwrap()))
                .collect();
            let (out, found) = run(Action::Redact(engine()), &stream, 900);
            assert_eq!(found.len(), 2);
            let out: Value = serde_json::from_str(&joined_text(&out)).unwrap();
            assert_eq!(out["n"], json!(["[REDACTED:credit_card]"]));
            let inner: Value = serde_json::from_str(out["in"].as_str().unwrap()).unwrap();
            assert_eq!(inner, json!({"a": long, "card": "[REDACTED:credit_card]"}));
        }
    }

    /// A pattern that asks for something after a value does not take the end of the line.
    #[test]
    fn a_line_keeps_its_end() {
        let cfg = crate::config::DlpCfg {
            mode: "redact".into(),
            stream_redact: true,
            custom_patterns: vec![r"EMP-\d+\W".into()],
            ..Default::default()
        };
        let engine = Arc::new(DlpEngine::build(&cfg).unwrap().unwrap());
        let stream = "id: EMP-123\r\n: EMP-124\ndata: {\"a\":1}\n\n";
        let (out, found) = run(Action::Redact(engine), stream, 1000);
        assert_eq!(found.len(), 2);
        assert!(out.contains("id: [REDACTED:custom]\r\n"), "{out}");
        assert!(out.contains(": [REDACTED:custom]\n"), "{out}");
        assert!(out.ends_with("data: {\"a\":1}\n\n"), "{out}");
    }
}
