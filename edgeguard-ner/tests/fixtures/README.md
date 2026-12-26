# Test fixtures

- `tiny-ner.onnx`: a stand-in token classifier, not a trained model. Labels `["O", "B-PER", "I-PER"]`:
  the word `alice` scores `B-PER`, `smith` scores `I-PER`, every other token `O`. Built by
  `make_tiny_ner.py` (the command is in its docstring).
- `tiny-ner-fixed16.onnx`: the same graph exported with a fixed `[1, 16]` input shape, for the
  padding a fixed-shape model needs.
- `tiny-tokenizer.json`: a word-level HuggingFace tokenizer with `[CLS]`/`[SEP]` around the text,
  whose vocabulary gives `alice` id 5 and `smith` id 6.

They exist to test the real tract and tokenizer path (windowing, offsets, BIO decoding) without
shipping model weights.
