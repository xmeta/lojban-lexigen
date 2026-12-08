# Rust-native embedding candidate (not product runtime)

This directory stages dependency-free token pooling for Bekko's reference
profile (384 dimensions, 512 tokens maximum). No model, tokenizer, dictionary,
network access, external library, or product authorization is used by the
tests. The candidate is not registered in the existing Cargo library.
The column-wise mathematical oracle uses synthetic data and does not claim
NumPy, model inference or retrieval parity.

Run from the repository root using the installed Rust compiler:

    rustc --edition=2021 -D warnings --test experiments/rust-embedding/pooling.rs -o pooling-test
    ./pooling-test

On Windows, choose pooling-test.exe and run it directly. CI runs the same
standalone test on Windows and Linux. The existing baseline and historical
source/receipt checks remain unchanged.

## Next dependency choice (candidate only, 2026-12-08 JST)

Public crates.io version metadata and isolated Cargo index resolution (no
crate archives, unpacked crate source, actual model, inference or build):

| Profile | External lock entries | Cargo.lock SHA256 |
|---|---:|---|
| rten =0.28.0, onnx_format only | 32 | 98a7445aa5b4305566ad716fb93fa6a36849873f5b6dfd9901cf653adf28a44f |
| rten =0.28.0 + rten-text =0.28.0 | 49 | dbdf028c99ca765e57ce7cbc962f1cde4db414d96123a565928302f396f8dded |
| rten =0.28.0 + tokenizers =0.23.2, fancy-regex only | 98 | 5baa20b894cc4c5b9d1be042ef0c2e69481751ed9f30bfce6e4fde27aad886e3 |

The exact observed manifests and locks are preserved as metadata/*.toml and metadata/*.lock. They are not active Cargo manifests. All direct defaults were disabled. Counts are distinct package/version lock
entries, including target-specific/build dependencies, not shipped runtime
library counts. Exact counts/locks are observations of the index at the time,
not commitments that a fresh resolution will be identical. The current
product manifest was not touched. No package archive or crate source was
acquired, and these candidates were not compiled.

RTen's direct ONNX support avoids a mandatory Python conversion step.
RTen and rten-text 0.28.0 declare MIT OR Apache-2.0; the Hugging Face
tokenizers 0.23.2 crate declares Apache-2.0. The lighter tokenizer supports
only a subset of tokenizer.json, so it must not replace the reference until
Japanese and model-specific token IDs, masks, truncation and special tokens
agree. Use the engine-only profile first on a synthetic ONNX fixture;
evaluate the lighter tokenizer second, then Hugging Face Rust tokenizers if
required. If an actual model needs an unsupported operator, measure the
required functionality before considering a focused Rust implementation.

Public sources:
- https://crates.io/crates/rten/0.28.0
- https://crates.io/crates/rten-text/0.28.0
- https://crates.io/crates/tokenizers/0.23.2
- https://docs.rs/rten/0.28.0/rten/
- https://docs.rs/rten-text/0.28.0/rten_text/

Pending: actual selected closure license/digest and build-time/native
dependency checks, exact backend API/ONNX operator compatibility, tokenizer
and real vector/retrieval parity, resources, offline execution and product
integration under ADR 0004/0005. No D0, G0, quality or release acceptance
is asserted.
