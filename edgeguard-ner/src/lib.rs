//! `edgeguard-ner` — the optional ONNX NER layer for EdgeGuard's edge DLP (gateway L3).
//!
//! This crate is the "slow ML half" of the PII detector: the part regex can't do — `person`,
//! `address`, and `org` entities — run by a small **token-classification (BIO) ONNX model**
//! (DeBERTa / BERT / XLM-R NER class) through the **pure-Rust
//! [`tract`](https://github.com/sonos/tract) runtime**. There is deliberately **no `ort`/
//! `libonnxruntime`** dependency: that crate links a C++ shared object and would break EdgeGuard's
//! distroless / static-musl single-binary image. `tract` is pure Rust and links nothing.
//!
//! ## Why a separate crate behind a feature
//!
//! The whole ONNX/tokenizer dependency graph is **optional** and only compiled with the crate's
//! `onnx` feature (which EdgeGuard's top-level `ner` feature enables). Without it, [`NerEngine`] is an
//! *uninhabited* type and [`NerEngine::load`] returns an error — the crate still compiles with zero ML
//! dependencies, so a default workspace build stays lean and fast. EdgeGuard's deterministic regex /
//! gazetteer / entropy fast path is what enforces by default; this is opt-in enrichment.
//!
//! ## Long text: windows
//!
//! A model sees at most `max_seq_len` tokens at once. Longer text is read in **overlapping windows**
//! of that size (a quarter of each window overlaps the next), and each token keeps the prediction
//! from the window where it sat furthest from an edge, so an entity cut by one window's edge is read
//! whole in the next. `max_windows` bounds the cost: past it, the **last** windows are scanned (in a
//! chat request the newest message is last) and [`NerScan::truncated`] says so.
//!
//! ## Contract
//!
//! [`NerEngine::scan`] returns [`NerSpan`]s whose `start`/`end` are **byte offsets into the original
//! input string** (mapped back from the tokenizer's offsets), so the caller can splice them directly
//! into the same redaction pipeline the regex findings use. Special tokens (`[CLS]`/`[SEP]`/padding)
//! are skipped, and the per-span `score` is the softmax probability of the winning class so the caller
//! can threshold low-confidence spans.

use std::path::PathBuf;

/// One detected entity span. `start`/`end` are byte offsets into the original text passed to
/// [`NerEngine::scan`]; `label` is the entity core of the model's label (`PER`, `ORG`, …, with any
/// `B-`/`I-` prefix removed); `score` is the weakest token's winning-class probability in `[0.0, 1.0]`.
#[derive(Debug, Clone, PartialEq)]
pub struct NerSpan {
    pub label: String,
    pub start: usize,
    pub end: usize,
    pub score: f32,
}

/// The result of one [`NerEngine::try_scan`]: the spans, plus what was read to find them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NerScan {
    pub spans: Vec<NerSpan>,
    /// Content tokens in the text (special tokens not counted).
    pub tokens: usize,
    /// Model runs it took.
    pub windows: usize,
    /// The text needed more than `max_windows` windows, so its head was not read.
    pub truncated: bool,
}

/// What [`NerEngine::load`] needs: the ONNX model + HF tokenizer paths, the per-class label list in
/// model id order, the window size, and how many windows one scan may take.
#[derive(Debug, Clone)]
pub struct NerConfig {
    pub model_path: PathBuf,
    pub tokenizer_path: PathBuf,
    /// `labels[class_id]` → label string. Index order must match the model's output classes.
    pub labels: Vec<String>,
    /// Tokens per model run, special tokens included (the model's own limit, often 512).
    pub max_seq_len: usize,
    /// Most windows one scan runs; past it the last windows are kept. `0` means no limit.
    pub max_windows: usize,
}

// ===================================================================================================
// Windowing and BIO decoding: pure, so they are tested without a model.
// ===================================================================================================

/// The start offsets (in content tokens) of the windows that cover `content` tokens, `width` at a
/// time, each overlapping the next by a quarter; and whether `max_windows` cut the head off.
#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
fn plan_windows(content: usize, width: usize, max_windows: usize) -> (Vec<usize>, bool) {
    if content == 0 || width == 0 {
        return (Vec::new(), false);
    }
    if content <= width {
        return (vec![0], false);
    }
    let stride = (width - width / 4).max(1);
    let mut starts = Vec::new();
    let mut s = 0;
    while s + width < content {
        starts.push(s);
        s += stride;
    }
    starts.push(content - width);
    if max_windows > 0 && starts.len() > max_windows {
        let cut = starts.len() - max_windows;
        starts.drain(..cut);
        return (starts, true);
    }
    (starts, false)
}

/// One content token's prediction: class, probability, and how far it sat from a window edge in the
/// window it came from (`-1` = no window read it).
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
struct Slot {
    class: usize,
    score: f32,
    margin: i64,
}

#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
impl Slot {
    const UNREAD: Slot = Slot {
        class: 0,
        score: 0.0,
        margin: -1,
    };
}

/// Fold one window's predictions (`preds[j]` for content token `start + j`) into `slots`. A token
/// keeps the prediction from the window where it was furthest from an edge; the edges of the text
/// itself are not window edges (nothing is missing past them).
#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
fn merge_window(slots: &mut [Slot], start: usize, preds: &[(usize, f32)]) {
    let len = preds.len();
    let total = slots.len();
    for (j, &(class, score)) in preds.iter().enumerate() {
        let left = if start == 0 { i64::MAX } else { j as i64 };
        let right = if start + len >= total {
            i64::MAX
        } else {
            (len - 1 - j) as i64
        };
        let margin = left.min(right);
        if let Some(slot) = slots.get_mut(start + j) {
            if margin > slot.margin {
                *slot = Slot {
                    class,
                    score,
                    margin,
                };
            }
        }
    }
}

/// The entity "core" of a BIO label (`B-PER`/`I-PER` → `PER`), or `None` for the outside tag `O`.
#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
fn entity_core(label: &str) -> Option<&str> {
    let core = label.split_once('-').map(|(_, r)| r).unwrap_or(label);
    if core.eq_ignore_ascii_case("o") || core.is_empty() {
        None
    } else {
        Some(core)
    }
}

/// Turn per-token predictions into entity spans. `offsets[i]` is content token `i`'s byte range in
/// the text. Adjacent tokens merge when the later one is an `I-` (or unprefixed) tag of the same
/// entity; a `B-` tag always starts a new entity. Zero-width tokens and unread tokens end a span.
#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
fn decode_bio(labels: &[String], slots: &[Slot], offsets: &[(usize, usize)]) -> Vec<NerSpan> {
    let mut spans: Vec<NerSpan> = Vec::new();
    let mut cur: Option<NerSpan> = None;
    for (slot, &(s, e)) in slots.iter().zip(offsets) {
        if s == e || slot.margin < 0 {
            spans.extend(cur.take());
            continue;
        }
        let label = labels.get(slot.class).map(String::as_str).unwrap_or("O");
        let begins_new = label.starts_with("B-");
        match entity_core(label) {
            None => spans.extend(cur.take()),
            Some(kind) => match cur.as_mut() {
                Some(c) if !begins_new && c.label == kind => {
                    c.end = e;
                    c.score = c.score.min(slot.score); // weakest token bounds the span's confidence
                }
                _ => {
                    spans.extend(cur.take());
                    cur = Some(NerSpan {
                        label: kind.to_string(),
                        start: s,
                        end: e,
                        score: slot.score,
                    });
                }
            },
        }
    }
    spans.extend(cur);
    spans
}

/// Argmax over `row[..num_labels]` plus the softmax probability of the winning class.
#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
fn argmax_softmax(row: &[f32], num_labels: usize) -> (usize, f32) {
    let row = &row[..row.len().min(num_labels)];
    if row.is_empty() {
        return (0, 0.0);
    }
    let mut best = 0usize;
    let mut max = row[0];
    for (i, &v) in row.iter().enumerate() {
        if v > max {
            max = v;
            best = i;
        }
    }
    let denom: f32 = row.iter().map(|&v| (v - max).exp()).sum();
    let score = if denom > 0.0 { 1.0 / denom } else { 0.0 };
    (best, score)
}

// ===================================================================================================
// Stub backend (no `onnx` feature): the crate compiles with zero ML deps; the type is uninhabited.
// ===================================================================================================

/// The loaded NER model. **Uninhabited** unless the `onnx` feature is built — so without it, no
/// instance can exist, [`NerEngine::load`] always errors, and [`NerEngine::scan`] is statically
/// unreachable.
#[cfg(not(feature = "onnx"))]
pub enum NerEngine {}

#[cfg(not(feature = "onnx"))]
impl NerEngine {
    /// Always an error in a build without the `onnx` feature.
    pub fn load(_cfg: NerConfig) -> anyhow::Result<NerEngine> {
        anyhow::bail!(
            "edgeguard-ner was built without the `onnx` feature; rebuild EdgeGuard with `--features ner`"
        )
    }

    /// Unreachable: `NerEngine` is uninhabited without the `onnx` feature.
    pub fn scan(&self, _text: &str) -> Vec<NerSpan> {
        match *self {}
    }

    /// Unreachable: `NerEngine` is uninhabited without the `onnx` feature.
    pub fn try_scan(&self, _text: &str) -> anyhow::Result<NerScan> {
        match *self {}
    }
}

// ===================================================================================================
// Real backend (`onnx` feature): tract + tokenizers.
// ===================================================================================================

#[cfg(feature = "onnx")]
mod backend {
    use super::{
        argmax_softmax, decode_bio, merge_window, plan_windows, NerConfig, NerScan, NerSpan, Slot,
    };
    use anyhow::{Context, Result};
    use tract_onnx::prelude::*;

    type Plan = SimplePlan<TypedFact, Box<dyn TypedOp>, Graph<TypedFact, Box<dyn TypedOp>>>;

    /// The loaded model: a runnable tract plan, the tokenizer, the id→label list, and limits.
    pub struct NerEngine {
        model: Plan,
        tokenizer: tokenizers::Tokenizer,
        labels: Vec<String>,
        max_seq_len: usize,
        max_windows: usize,
        /// Number of tensor inputs the model expects (2 = ids+mask, 3 = +token_type_ids).
        num_inputs: usize,
        /// The sequence length a model exported with a fixed shape requires: every window is padded
        /// to it (attention mask 0 on the padding). `None` for a dynamic sequence dimension.
        fixed_len: Option<usize>,
        /// The token id padding uses: the tokenizer's own, else its `[PAD]`/`<pad>` token, else 0.
        pad_id: i64,
    }

    impl NerEngine {
        pub fn load(cfg: NerConfig) -> Result<NerEngine> {
            anyhow::ensure!(
                cfg.max_seq_len > 2,
                "max_seq_len must leave room for special tokens (> 2)"
            );
            anyhow::ensure!(!cfg.labels.is_empty(), "labels must be non-empty");
            let mut tokenizer = tokenizers::Tokenizer::from_file(&cfg.tokenizer_path)
                .map_err(|e| anyhow::anyhow!("loading tokenizer {:?}: {e}", cfg.tokenizer_path))?;
            // A tokenizer.json may carry its own truncation (often 512) or padding. Windowing needs
            // every token of the text, unpadded, so both are turned off here; a model that needs a
            // fixed length gets each window padded instead (see `fixed_len`).
            let pad_id = tokenizer
                .get_padding()
                .map(|p| p.pad_id)
                .or_else(|| tokenizer.token_to_id("[PAD]"))
                .or_else(|| tokenizer.token_to_id("<pad>"))
                .unwrap_or(0) as i64;
            tokenizer
                .with_truncation(None)
                .map_err(|e| anyhow::anyhow!("turning off tokenizer truncation: {e}"))?;
            tokenizer.with_padding(None);
            let model = tract_onnx::onnx()
                .model_for_path(&cfg.model_path)
                .with_context(|| format!("loading ONNX model {:?}", cfg.model_path))?
                .into_optimized()
                .context("optimizing ONNX model")?
                .into_runnable()
                .context("making ONNX model runnable")?;
            let num_inputs = model.model().inputs.len();
            let fixed_len = fixed_sequence_len(model.model())?;
            if let Some(fixed) = fixed_len {
                anyhow::ensure!(
                    fixed > 2,
                    "the model takes sequences of {fixed} tokens, too few for text between special tokens"
                );
            }
            Ok(NerEngine {
                model,
                tokenizer,
                labels: cfg.labels,
                max_seq_len: cfg.max_seq_len,
                max_windows: cfg.max_windows,
                num_inputs,
                fixed_len,
                pad_id,
            })
        }

        /// Run the model over `text` and return entity spans with byte offsets into `text`.
        ///
        /// On any model/tokenizer error this returns an empty vec rather than propagating — the
        /// deterministic detectors are the always-on enforcement layer, so a model fault degrades to
        /// "no ML spans this scan" instead of failing the request. Use [`try_scan`](Self::try_scan) to
        /// see the error and how much of the text was read.
        pub fn scan(&self, text: &str) -> Vec<NerSpan> {
            self.try_scan(text).map(|s| s.spans).unwrap_or_default()
        }

        /// Like [`scan`](Self::scan), but returns the error, and how many tokens and windows the scan
        /// took and whether `max_windows` cut it short.
        pub fn try_scan(&self, text: &str) -> Result<NerScan> {
            if text.trim().is_empty() {
                return Ok(NerScan::default());
            }
            let enc = self
                .tokenizer
                .encode(text, true)
                .map_err(|e| anyhow::anyhow!("tokenizing: {e}"))?;
            let ids = enc.get_ids();
            let offsets = enc.get_offsets();
            let special = enc.get_special_tokens_mask();
            let n = ids.len();

            // The special tokens the post-processor put around the text ([CLS] … [SEP], <s> … </s>)
            // go around every window too.
            let lead = special.iter().take_while(|&&s| s == 1).count();
            if lead >= n {
                return Ok(NerScan::default());
            }
            let trail = special[lead..]
                .iter()
                .rev()
                .take_while(|&&s| s == 1)
                .count();
            let content = n - lead - trail;
            // A fixed-shape model caps the window at its own length.
            let seq_len = self
                .fixed_len
                .map_or(self.max_seq_len, |f| f.min(self.max_seq_len));
            let width = seq_len
                .checked_sub(lead + trail)
                .filter(|w| *w > 0)
                .context("max_seq_len leaves no room for text between the special tokens")?;
            let (starts, truncated) = plan_windows(content, width, self.max_windows);

            let mut slots = vec![Slot::UNREAD; content];
            for &start in &starts {
                let len = width.min(content - start);
                let window: Vec<i64> = ids[..lead]
                    .iter()
                    .chain(&ids[lead + start..lead + start + len])
                    .chain(&ids[n - trail..])
                    .map(|&x| x as i64)
                    .collect();
                let preds = self.run_window(&window, lead, len)?;
                merge_window(&mut slots, start, &preds);
            }
            Ok(NerScan {
                spans: decode_bio(&self.labels, &slots, &offsets[lead..lead + content]),
                tokens: content,
                windows: starts.len(),
                truncated,
            })
        }

        /// Run the model on one window and return `(class, probability)` for its `len` content tokens,
        /// which start at position `lead`.
        fn run_window(&self, window: &[i64], lead: usize, len: usize) -> Result<Vec<(usize, f32)>> {
            let real = window.len();
            let seq = self.fixed_len.unwrap_or(real).max(real);
            let mut ids = window.to_vec();
            ids.resize(seq, self.pad_id);
            let mut mask = vec![1i64; real];
            mask.resize(seq, 0);
            let ids_t = tract_ndarray::Array2::from_shape_vec((1, seq), ids)
                .context("shaping input_ids")?
                .into_tensor();
            let mask_t = tract_ndarray::Array2::from_shape_vec((1, seq), mask)
                .context("shaping attention_mask")?
                .into_tensor();
            // Feed inputs in the conventional HF order: input_ids, attention_mask, [token_type_ids].
            let mut inputs: TVec<TValue> = tvec!(ids_t.into(), mask_t.into());
            if self.num_inputs >= 3 {
                let tok_type = tract_ndarray::Array2::from_shape_vec((1, seq), vec![0i64; seq])
                    .context("shaping token_type_ids")?
                    .into_tensor();
                inputs.push(tok_type.into());
            }
            let result = self.model.run(inputs).context("running ONNX model")?;
            // Token-classification output: [1, seq, num_labels].
            let logits = result
                .first()
                .context("NER model returned no outputs")?
                .to_array_view::<f32>()
                .context("reading model logits")?;
            let shape = logits.shape();
            anyhow::ensure!(
                shape.len() == 3 && shape[0] == 1 && shape[1] >= lead + len,
                "unexpected NER output shape {shape:?} (want [1, {seq}, labels])"
            );
            let num_labels = shape[2];
            Ok((lead..lead + len)
                .map(|t| {
                    let row = logits.slice(tract_ndarray::s![0, t, ..]);
                    match row.as_slice() {
                        Some(r) => argmax_softmax(r, num_labels),
                        None => argmax_softmax(&row.to_vec(), num_labels),
                    }
                })
                .collect())
        }
    }

    /// The sequence length of the model's first input (`input_ids`, `[batch, seq]`) when the export
    /// fixed it, `None` when it is symbolic.
    fn fixed_sequence_len(model: &TypedModel) -> Result<Option<usize>> {
        let fact = model
            .input_fact(0)
            .context("reading the model's input_ids shape")?;
        anyhow::ensure!(
            fact.shape.rank() == 2,
            "the model's first input has rank {} (want [batch, seq] input_ids)",
            fact.shape.rank()
        );
        Ok(fact.shape[1].as_i64().and_then(|n| usize::try_from(n).ok()))
    }
}

#[cfg(feature = "onnx")]
pub use backend::NerEngine;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "onnx"))]
    #[test]
    fn load_errors_without_onnx_feature() {
        let r = NerEngine::load(NerConfig {
            model_path: "model.onnx".into(),
            tokenizer_path: "tok.json".into(),
            labels: vec!["O".into()],
            max_seq_len: 256,
            max_windows: 8,
        });
        assert!(r.is_err());
    }

    #[test]
    fn short_text_is_one_window() {
        assert_eq!(plan_windows(10, 32, 8), (vec![0], false));
        assert_eq!(plan_windows(32, 32, 8), (vec![0], false));
        assert_eq!(plan_windows(0, 32, 8), (vec![], false));
    }

    #[test]
    fn windows_overlap_by_a_quarter_and_end_at_the_text_end() {
        let (starts, truncated) = plan_windows(100, 32, 0);
        assert!(!truncated);
        assert_eq!(starts, vec![0, 24, 48, 68]);
        // Every token is in some window, and the last window ends exactly at the end.
        assert_eq!(starts.last().unwrap() + 32, 100);
        for w in starts.windows(2) {
            assert!(w[1] - w[0] <= 24, "gap between windows: {starts:?}");
        }
    }

    #[test]
    fn max_windows_keeps_the_tail() {
        let (starts, truncated) = plan_windows(100, 32, 2);
        assert!(truncated);
        assert_eq!(starts, vec![48, 68]);
    }

    fn labels() -> Vec<String> {
        ["O", "B-PER", "I-PER", "B-ORG", "I-ORG"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    /// Offsets for `n` four-byte words separated by one space: word i is [5i, 5i+4).
    fn offsets(n: usize) -> Vec<(usize, usize)> {
        (0..n).map(|i| (5 * i, 5 * i + 4)).collect()
    }

    #[test]
    fn central_prediction_wins_over_an_edge_one() {
        let mut slots = vec![Slot::UNREAD; 10];
        // Window A covers 0..6 and sees token 5 at its right edge as O.
        merge_window(&mut slots, 0, &[(0, 0.9); 6]);
        // Window B covers 3..10 and sees token 5 two places in as B-PER.
        let mut b = vec![(0usize, 0.9f32); 7];
        b[2] = (1, 0.8);
        merge_window(&mut slots, 3, &b);
        let spans = decode_bio(&labels(), &slots, &offsets(10));
        assert_eq!(
            spans,
            vec![NerSpan {
                label: "PER".into(),
                start: 25,
                end: 29,
                score: 0.8
            }]
        );
    }

    #[test]
    fn bio_merges_continuations_and_splits_on_b() {
        let preds = [(1, 0.9), (2, 0.7), (1, 0.95), (0, 0.9), (3, 0.6), (4, 0.8)];
        let mut slots = vec![Slot::UNREAD; preds.len()];
        merge_window(&mut slots, 0, &preds);
        let spans = decode_bio(&labels(), &slots, &offsets(preds.len()));
        let got: Vec<_> = spans
            .iter()
            .map(|s| (s.label.as_str(), s.start, s.end))
            .collect();
        assert_eq!(got, vec![("PER", 0, 9), ("PER", 10, 14), ("ORG", 20, 29)]);
        assert_eq!(spans[0].score, 0.7, "the weakest token bounds the span");
    }

    #[test]
    fn unread_tokens_are_never_spans() {
        let mut slots = vec![Slot::UNREAD; 6];
        merge_window(&mut slots, 3, &[(1, 0.9), (2, 0.9), (2, 0.9)]);
        let spans = decode_bio(&labels(), &slots, &offsets(6));
        assert_eq!(spans.len(), 1);
        assert_eq!((spans[0].start, spans[0].end), (15, 29));
    }
}
