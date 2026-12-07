# Windows offline public-core build observation (2026-12-07)

**Scope:** one internal Windows x86_64 build/test observation of the public Rust core at exact main `e9778238bf806df22afa3917e4dac3e3b6f1caca` (tree `a20278d86d37963747964715403453eb5a52ca40`). This is not a release, legal authorization, G0 acceptance, or formal quality result. Same-host bit-for-bit reproducibility is verified below; cross-host reproducibility is not.

## Source identity

A previously prepared deterministic public-core archive was checked against the current main tree. All 17 included paths match the current main Git blob, local Git blob, SHA256, and byte count. The archive contains only Cargo manifest/lock, Rust source and tests; it contains no model, tokenizer, dictionary, private Rust asset, or third-party crate payload.

- Source bytes: 202,916
- Deterministic archive: 204,790 bytes
- Archive SHA256: `acf43f26a421b9e342ca048605f2fd51805affa15065651a587d4c8af49ed35f`
- Cargo.lock SHA256: `07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde`
- Cargo.toml SHA256: `eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61`

| Path | Git blob SHA1 | SHA256 | Bytes |
|---|---|---|---:|
| `Cargo.lock` | `c1ddd32565162b2d52720429fbcf7e47bf6c24e2` | `07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde` | 11,144 |
| `Cargo.toml` | `4bf15c62c23ea84860e426ceee0dcd840c8962bd` | `eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61` | 230 |
| `src/context_search.rs` | `3e145b83168348f82fee7f66bfae9ed21fce074a` | `c85f7f5648cc6dfb7d2aa3a43aa8dfab33e87ac54d91a7821673a4888f46d483` | 4,684 |
| `src/dev_retrieval.rs` | `5b29d0d411a75f2963538ad9b3de5a9954495169` | `d4f362c0c3427c18da2c4c1c531f54d13fc0acf051995569ee85ce3a471a96b8` | 5,704 |
| `src/eval.rs` | `5856866f80cd4c84c9f6a96f38790dbd9a7ee85b` | `aca6116a127948b78ea89b49c636e64e5a8ba7dfb10fb8a1df0019122bd94723` | 20,931 |
| `src/lib.rs` | `997901c939f240bafa87beb4c83c922bb8f4012f` | `744d07b0ce61fedcb73bf932ff1d29aab4e3b0559a18939801cdbc1a50978b44` | 202 |
| `src/main.rs` | `ccb712890825dc85cee9052e051d326dad41300d` | `56b4ba887090a1dbd170e27d67382f9385bfcac2b97bfbd1ed55e227bf2b82e0` | 13,916 |
| `src/model_retrieval.rs` | `d6eceea2271bb82307130c70d90fafb59e600d47` | `161ded6d9bf95c73649c84c0ec0489207283891e572cad3a46be68743ae7c0dd` | 10,394 |
| `src/morph.rs` | `decec385c4c86ccbc52792fda3e3d510ae2af99b` | `81d2fdcfbb24d4ff518922a6c396813d86b9ffc21df2cd32fe812da26f6e3bc6` | 17,327 |
| `src/retrieval.rs` | `9c4a08ec955be49c1180dedea653dd4732aa762c` | `8ac159085ce24c50ecac086da171c293717ad4f4b18b4516cd589ff5ca7b2e1e` | 5,634 |
| `src/semantic.rs` | `c5c5db7c7353decd4655d6c88eff9ebbf6486136` | `fda3283c958a92c066f4e22fd25e76d0069e2dcca41229d0fc4c5e0cb190f52e` | 25,806 |
| `src/semantic_detail.rs` | `61969ec136326d7b2a4d7c464a9e52e6b62b2950` | `07d0f51064104e295c087247f129acf863ae5a95a9f360f62d54603757723d8d` | 5,224 |
| `src/sqlite_vectors.rs` | `15ec026d25d63813d6f6b5b84f4bb193eef5d344` | `8c05132bc1b4053dd204aa2ee66f03b78ad69158ab47d157d3036cb02c603c39` | 9,292 |
| `src/store.rs` | `30c27039c2b355726fb66e9bc4e9cd1e65d55d15` | `da12afd6f1787939b396929c0efd426a5a75557e857ce8d7034eae33d7ef1270` | 40,813 |
| `tests/cli.rs` | `b83a80c3beb0953c73e5fc91db58cfb8b00df0c5` | `23b80135b6791fbe7935f0dd4539a7a8dee0fbe412e31a2b2850dfa02913ecda` | 13,417 |
| `tests/product_public_fixture.rs` | `3714bfb3fdf7acb00ced939e935db3f4d8603e3f` | `b930553ac541a9354b67ba5a673589ea5f7adfcafdf6b84d54f510d50141d7e0` | 6,424 |
| `tests/resident_lookup.rs` | `79d1003410cc28e5f5fd9aefde0007360bbabc02` | `903dff620193ac49e5c2c87a7131c24444f28f33bb45a6876c414276e7560d92` | 11,774 |

## Environment

- Windows 11 Pro x64, build 26300
- Target: `x86_64-pc-windows-msvc`
- Cargo 1.100.1; rustc 1.100.1; LLVM 23.1.5
- All Cargo build/test/clippy commands used `--offline`; no dependency downloads occurred.

## Results

| Command | Result | Detail |
|---|---|---|
| `cargo test --locked --offline --jobs 1` | PASS | 42/42 (21 unit, 2 CLI, 15 public fixture, 4 resident lookup); compile profile 98 s |
| `cargo clippy --locked --offline --all-targets --jobs 1 -- -D warnings` | PASS | 15.52 s; no warnings |
| `cargo build --release --locked --offline --jobs 1` | PASS | optimized release build 103 s |
| `cargo test --release --locked --offline --jobs 1` | PASS | 42/42; release test compile 60 s |

The deterministic release executable is `target-repro-a/release/lexigen.exe`, 3,225,600 bytes, SHA256 `62bb983087590f0870b34ed80a621c71904680ac17a6b0da56f56d3a42a7736a`. It remains private to the scratch build directory and is not published or distributed. It remains in the private scratch build directory and is not published or distributed.

The CLI integration tests use disposable synthetic rows and synthetic embedding vectors. They exercise import, lookup, context retrieval, dev retrieval, hybrid retrieval, missing-store fail-closed behavior, and read-only output parity. Unit tests cover approval/store transaction behavior. These tests do not use the real LLG dictionary or real models and do not prove real Japanese lexical quality.

## Dependency metadata caveat

A separate `cargo metadata --locked --offline --format-version 1` attempt failed because the local cache lacks `bumpalo v3.20.4` and offline mode correctly refused a network request. The Windows host build/test graph did not require that crate and completed successfully. This does **not** establish a complete all-target lock closure, full SBOM, native linkage inventory, or notice completeness. No attempt was made to fetch the missing crate.

## Explicit non-claims and remaining gates

- No real dictionary, model, tokenizer, embedding, private Rust asset, wheel payload, or test144 was read or executed.
- No model inference, real product E2E, formal performance benchmark, or independent language evaluation was run.
- No Linux build, Linux offline installation, installed ABI check, or cross-host binary reproducibility comparison was performed.
- No full dependency closure, native/link SBOM, third-party archive notice audit, publisher trust chain, or redistribution permission was established.
- Project license remains unselected by the owner; no distribution is authorized.
- G0 remains 0/8. `gold_set_count=0`, `freeze=false`, `freeze_allowed=false`, `formal_gate=false`, `formal_g0_accepted=false`.

This evidence records a useful internal Windows public-core build/test milestone only. It must not be used to close #1, #61, #65 or to claim formal v0.1 completion.

## Same-host bit-for-bit reproducibility follow-up

Two default MSVC release builds in independent target directories had the same size (3,225,600 bytes) but different hashes: `48c71bf21941bb955fa6b4b4381fe9ef41e61ddd5cfcc3aa7bfd91b7a9b043e4` and `2f7c30b451fb25f854e2d6e1a2c0aa449647fb3ae580c4def771c03ec71b5f0b`. Exactly 24 bytes differed: offsets 248–249, 2821172–2821173, 2821200–2821201, 2821228–2821229, and 2822348–2822363. These are PE COFF/debug timestamps and the PDB GUID, not source or dependency differences.

Rebuilding with `RUSTFLAGS="-C link-arg=/Brepro"` and `SOURCE_DATE_EPOCH=0` in two independent target directories produced byte-identical executables:

| Target | Build time | Bytes | SHA256 |
|---|---:|---:|---|
| `target-repro-a` | 114 s | 3,225,600 | `62bb983087590f0870b34ed80a621c71904680ac17a6b0da56f56d3a42a7736a` |
| `target-repro-b` | 91 s | 3,225,600 | `62bb983087590f0870b34ed80a621c71904680ac17a6b0da56f56d3a42a7736a` |

The `/Brepro` binary also passed the release test suite 42/42; its hash remained unchanged after tests. This establishes bit-for-bit reproducibility only on the same Windows host, with the same compiler/linker, source path, and cached dependencies. It does not establish Linux or cross-host reproducibility.
