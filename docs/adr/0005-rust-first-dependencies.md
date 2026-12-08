# ADR 0005: Rust-first dependency policy

- Date: 2026-12-08 JST
- Status: owner-directed policy; this PR requires ordinary independent review and CI before integration.
- Scope: #134, #1, #50, #55, #56, #59, #65?#70.
- Extends ADR 0004. Does not change quality, security, approval, offline, D0/D1/R0 or release criteria.

## Decision

Prefer the Rust standard library and existing internal Rust code. Where insufficient, evaluate maintained Rust crates at a fixed version with minimal features and an audited, target-specific transitive dependency closure. Adopt a compatible candidate after D0 and correctness/resource checks. If no suitable candidate exists, implement only the necessary functionality in Rust with tests and a reference comparison. Do not replace proven database or cryptographic primitives with unsafe custom implementations merely to eliminate non-Rust code.

The target is a Rust-native offline product with no required Python or external ML runtime. Build-time tooling, independent reference and evaluation tools, OS interfaces and temporary non-Rust exceptions are distinct from shipped runtime dependencies. Keep historical evidence and reference tools; do not promote a Rust FFI wrapper around a non-Rust runtime to pure Rust. Record exceptions, their scope, justification and exit conditions.

## Initial migration

- NumPy: standard Rust for small vector operations and attention-mask mean/L2 pooling; ndarray only if larger tensor operations actually require it (no external BLAS). The new embedding_pool module is a candidate primitive, not a selected provider.
- Bekko a8m: compare tract and RTen with minimal CPU features; verify real ONNX operator/opset, dtype, dynamic shape and external-data support and numerical/retrieval parity when authorized. If needed, implement only missing model-specific operations.
- Qwen3-0.6B: evaluate Candle CPU/quantized GGUF; verify local-only assets, exact model/tokenizer/chat template, constrained output, memory, latency and quality. No automatic model acquisition.
- Tokenizers/safetensors: prefer direct Rust APIs, disable unnecessary training, C/C++ regex, network and native acceleration features; verify actual selected versions and model-specific behavior.
- Product orchestration: migrate required Python entrypoints to typed Rust commands/services with user consent, freshness, admission, recovery and transaction semantics preserved. Keep independent reference paths.
- SQLite: rusqlite with bundled SQLite C remains an explicit temporary exception. Evaluate Turso Database only after FTS5/BM25/SQL, existing file, locking, atomicity, crash recovery and exact retrieval compatibility tests; no blanket database rewrite.

Public candidate sources (not pinned or accepted): https://github.com/huggingface/candle , https://github.com/sonos/tract , https://github.com/robertknight/rten , https://github.com/rust-ndarray/ndarray , https://github.com/huggingface/tokenizers , https://github.com/tursodatabase/turso/blob/main/COMPAT.md .

## Acceptance

Inventory release/build/reference dependencies separately for Windows/Linux and check actual features, native libraries, build scripts and network access. Lock only selected dependencies and verify applicable rights under ADR 0004. Require synthetic positive/negative/boundary tests and independent reference comparisons, then authorized real model measurements and existing independent quality gates. No test144 exposure, unauthorized asset acquisition or distribution. Preserve SQLite operations, user consent, offline behavior and all formal thresholds. Implement as xmeta, independently review as metasquare-jp, require exact-head CI and main regression before formal integration. See #134.

The first primitive uses no new Cargo dependency. Standalone synthetic Rust tests do not establish actual model compatibility, complete runtime migration, formal quality, G0 or release acceptance.

## Source pin migration

The historical 16-file Q manifest SHA256 4a03adc6267b30e37478c4fb87ed2ef702af1759407337e28adcdfacd6ae4946 remains evidence for its original source revision only (see Slice R). The current build-source manifest includes the new embedding module and updated lib.rs, 17 files, SHA256 10adc07c7fc833ef757f01d0a98fac9dee23d6bc2c4da1506401e41226931d72. J pins and the historical evidence are unchanged; prior build/lookup receipts are not evidence for this new source set. A new authorized build and new receipt are required. The existing exclusive output directory must not be overwritten.
