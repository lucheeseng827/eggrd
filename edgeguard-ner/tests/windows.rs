//! The real tract + tokenizer path, run on the stand-in model in `tests/fixtures` (see its README):
//! `alice` is `B-PER`, `smith` is `I-PER`, everything else is `O`.
#![cfg(feature = "onnx")]

use edgeguard_ner::{NerConfig, NerEngine};

fn engine(max_seq_len: usize, max_windows: usize) -> NerEngine {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    NerEngine::load(NerConfig {
        model_path: format!("{dir}tiny-ner.onnx").into(),
        tokenizer_path: format!("{dir}tiny-tokenizer.json").into(),
        labels: vec!["O".into(), "B-PER".into(), "I-PER".into()],
        max_seq_len,
        max_windows,
    })
    .expect("fixture model loads")
}

/// `n` filler words, then `tail`.
fn filler_then(n: usize, tail: &str) -> String {
    let mut s = "the ".repeat(n);
    s.push_str(tail);
    s
}

#[test]
fn short_text_finds_the_name_at_byte_offsets() {
    let text = "bob met Alice Smith at work";
    let scan = engine(64, 8).try_scan(text).unwrap();
    assert_eq!(scan.windows, 1);
    assert!(!scan.truncated);
    assert_eq!(scan.spans.len(), 1, "{:?}", scan.spans);
    let s = &scan.spans[0];
    assert_eq!(s.label, "PER");
    assert_eq!(&text[s.start..s.end], "Alice Smith");
}

#[test]
fn a_name_past_the_first_window_is_found() {
    // 400 filler tokens, then the name: far past one 32-token window.
    let text = filler_then(400, "then alice smith");
    let scan = engine(32, 0).try_scan(&text).unwrap();
    assert!(scan.windows > 10, "windows: {}", scan.windows);
    assert!(!scan.truncated);
    let names: Vec<_> = scan.spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(names, vec!["alice smith"]);
}

#[test]
fn a_name_on_a_window_edge_is_read_whole() {
    // Window width is 30 content tokens (32 minus [CLS] and [SEP]); the stride is 23. Put the
    // name across every position near the first edge and check it always comes back whole.
    let e = engine(32, 0);
    for lead in 20..34 {
        let text = filler_then(
            lead,
            "alice smith the work the work the work the work the work",
        );
        let names: Vec<_> = e
            .scan(&text)
            .iter()
            .map(|s| text[s.start..s.end].to_string())
            .collect();
        assert_eq!(names, vec!["alice smith"], "with {lead} filler words");
    }
}

#[test]
fn max_windows_reads_the_tail_and_says_it_was_cut() {
    let text = format!("alice {} smith", filler_then(400, ""));
    let scan = engine(32, 2).try_scan(&text).unwrap();
    assert_eq!(scan.windows, 2);
    assert!(scan.truncated);
    let names: Vec<_> = scan.spans.iter().map(|s| &text[s.start..s.end]).collect();
    // The head's `alice` was not read; the tail's `smith` (an I- tag with nothing before it) still
    // starts a span of its own.
    assert_eq!(names, vec!["smith"]);
}

#[test]
fn tokenizer_truncation_in_the_file_is_ignored() {
    // A tokenizer.json with truncation set would hide the tail before windowing ever saw it.
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    let raw = std::fs::read_to_string(format!("{dir}tiny-tokenizer.json")).unwrap();
    let truncating = raw.replace(
        "\"truncation\": null",
        "\"truncation\": {\"direction\": \"Right\", \"max_length\": 16, \"strategy\": \"LongestFirst\", \"stride\": 0}",
    );
    assert_ne!(raw, truncating);
    let tmp = std::env::temp_dir().join(format!("tiny-tok-trunc-{}.json", std::process::id()));
    std::fs::write(&tmp, truncating).unwrap();
    let e = NerEngine::load(NerConfig {
        model_path: format!("{dir}tiny-ner.onnx").into(),
        tokenizer_path: tmp.clone(),
        labels: vec!["O".into(), "B-PER".into(), "I-PER".into()],
        max_seq_len: 32,
        max_windows: 0,
    })
    .unwrap();
    let text = filler_then(100, "alice");
    let found = e.scan(&text);
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(found.len(), 1);
}

/// The same classifier exported with a fixed `[1, 16]` input: every window is padded to 16 tokens,
/// and `max_seq_len` above that is capped to it.
fn fixed_engine(max_seq_len: usize) -> NerEngine {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    NerEngine::load(NerConfig {
        model_path: format!("{dir}tiny-ner-fixed16.onnx").into(),
        tokenizer_path: format!("{dir}tiny-tokenizer.json").into(),
        labels: vec!["O".into(), "B-PER".into(), "I-PER".into()],
        max_seq_len,
        max_windows: 0,
    })
    .expect("fixed-shape fixture loads")
}

#[test]
fn a_fixed_shape_model_gets_padded_windows() {
    let e = fixed_engine(256);
    // Four content tokens, padded to sixteen.
    let text = "bob met Alice Smith";
    let scan = e.try_scan(text).unwrap();
    let names: Vec<_> = scan.spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(names, vec!["Alice Smith"]);
    // A long text is windowed at the model's 16, not the configured 256.
    let text = filler_then(100, "alice smith");
    let scan = e.try_scan(&text).unwrap();
    assert!(scan.windows > 5, "windows: {}", scan.windows);
    let names: Vec<_> = scan.spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(names, vec!["alice smith"]);
}
