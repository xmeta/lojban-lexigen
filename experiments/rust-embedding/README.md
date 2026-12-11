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

## RTen adapter and synthetic graph (next candidate)

The dependency-free contract in contract.rs validates single-sequence input
shape (1..512 tokens), binary nonempty masks, nonnegative checked i64-to-i32
conversion, optional token type cardinality, and exact output [1,N,384].
It rejects nonfinite/zero-norm pooled values. The bridge in rten_adapter.rs
uses the RTen 0.28.0 buffer-loading API, not a file path or downloader.
It requires the input census input_ids + attention_mask, with optional
token_type_ids, and a unique rank-3 384-dimensional float output. The
ONNX loader maps INT64 and BOOL to its internal Int32 type, so metadata
validation here is not a proof of the original ONNX element types. A caller
must independently admit model bytes, validate the original graph and bind
the exact tokenizer/model identity. Model size cap 128 MiB is not a complete
memory or execution sandbox. No production binding or automatic model
acquisition is included.

The hand-constructed synthetic_onnx.rs fixture describes a tiny Gather model
with deterministic 384-dimensional rows, a dynamic sequence axis, int64 inputs,
and no third-party weights. It supplies tests for padded pooling, out-of-range
token IDs, wrong output dimensions, extra inputs, unmapped external data and
optional type IDs. RTen-specific compilation and all these runtime tests remain
unexecuted until the selected crate acquisition/execution conditions are met.
The dependency-free contract/pooling tests pass 13/13 locally with rustc 1.100.1.

Candidate manifest rten-probe/Cargo.toml is deliberately outside the root
product. rten-tensor =0.28.0 is already in the engine closure and is declared
directly for tensor layout traits; no new external package is introduced.
Offline Cargo index resolution yielded exactly the same 32 name/version/
registry-SHA256 triples as the engine-only snapshot. New candidate lock SHA256:
5d2a3259cd62b0268a6a90ebc41dd786753ce8607ad23c246ab149490d88d981.
metadata/engine-only-registry-declarations.json records exact version license,
checksum, upstream repository and yanked state from crates.io: 32/32 match,
0 yanked, 31 MIT/Apache-2.0 alternatives and one combined Unicode-3.0
condition (unicode-ident). These are registry declarations, not verification
of actual crate archive license/notice contents or release redistribution rights.
No package archive was acquired or executed for this candidate.

Public RTen API source fixed at tag v0.28.0 commit
96147920a58fd84057826dfd358a227c06d4447b:
https://github.com/robertknight/rten/blob/96147920a58fd84057826dfd358a227c06d4447b/src/model.rs
https://github.com/robertknight/rten/blob/96147920a58fd84057826dfd358a227c06d4447b/src/value.rs
https://github.com/robertknight/rten/blob/96147920a58fd84057826dfd358a227c06d4447b/src/model/onnx_loader.rs

Run the dependency-free gate from the repository root:

    rustc --edition=2021 -D warnings --test experiments/rust-embedding/contract.rs -o contract-test
    ./contract-test

After selected dependencies have been admitted and are available in an
isolated cache, the intended actual engine-only synthetic test is:

    cargo test --locked --offline --manifest-path experiments/rust-embedding/rten-probe/Cargo.toml

The latter is an unexecuted verification step, not a claim of actual RTen
compatibility. Preserve the current product and historical reference tooling.
