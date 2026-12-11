# ADR 0006: Frozen evidence lineage and a versioned live closure

- Date: 2026-12-11 JST
- Status: proposal; requires ordinary independent review and CI before adoption. No pin, receipt or test is changed by this ADR.
- Scope: #139, #69, #134, #1. Extends ADR 0005 ("migrate current source pins deliberately … never treat historical receipts as evidence for the new product").
- Does not change quality, security, approval, offline, D0/D1/R0 or release criteria.

## Problem

Production Rust sources (src/lib.rs, main.rs, store.rs, …) are pinned by byte hash in at least 17 tools plus tools/native_product_q_source.sha256, rust.yml and the 161-file managed source capsule (docs/evidence/product-managed-source-capsule-v1-20261207.json, BASE 5be864b). These checks read the **live working tree**. Any change to a pinned file therefore either fails CI (#138 run 48129761506, #139 run 48246946820) or forces an in-place repin of historical evidence, which silently turns old receipts into claims about new code.

#138 avoided the conflict by isolating the feature in experiments/concept. That does not work for #139 or for product integration, whose purpose is to change the production library.

## Options

| | Option | Result |
|---|---|---|
| A | Keep isolating every change in experiments/ | Product never integrates; D1 CLI stays outside the product. Rejected as an end state. |
| B | Repin in place (what the reverted #138 revisions did) | Cascades through ~90 files; historical receipts then attest code they never saw. Rejected. |
| C | Frozen lineage verified at a frozen commit, plus a new live closure | Chosen. |

## Decision (Option C)

1. **FREEZE_REF.** Record one commit SHA, the main tip immediately before the first PR that changes a pinned production file. Everything that exists at FREEZE_REF is the frozen lineage: sources, tools, capsule v1, Q manifest, receipts and the current rust.yml steps.
2. **Frozen job.** The existing pin/test steps run unmodified in a job that checks out FREEZE_REF (fetch-depth sufficient to reach it). Tools resolve ROOT from their own path, so no frozen file is edited and no hash changes. This job states only what it proves: the historical evidence is internally consistent at FREEZE_REF. It says nothing about the live tree and is never cited as evidence for it.
3. **Live closure v2.** A new manifest (docs/evidence/product-live-closure-v2-<date>.json) lists the live production sources by git blob and SHA-256 with a schema-versioned scope string, plus a small new verifier and its tests. It is generated from a committed LF tree and verified in CI against the checkout. Legacy v1 manifests are never rewritten.
4. **Live job.** Runs on the PR checkout: cargo fmt, clippy -D warnings, cargo test --locked --offline, the live-closure verifier, and the new Rust-native product tests. Features move from Python orchestration to Rust under this job (ADR 0005), each with version-matched tests and receipts.
5. **Lineage record.** The live closure names FREEZE_REF and the v1 capsule digest as its predecessor, and states that no v1 receipt applies to live bytes.
6. **Guard.** CI fails if a PR changes a file listed in the frozen lineage without also updating the live closure; frozen steps never run against the PR tree.

## Migration plan

1. This ADR reviewed and merged.
2. One PR: add FREEZE_REF, split rust.yml into frozen and live jobs (frozen steps byte-identical, only the checkout ref differs), add the live-closure verifier with negative tests. No src change.
3. Rebase #139 onto it: its src changes are covered by the live closure v2; Cargo tests become the live gate.
4. Integrate concept (experiments/concept) into the product CLI under the same live job.

## Risks and checks

- Reaching FREEZE_REF in CI requires history; verify shallow-clone behaviour and runner time before merging step 2. If the full checkout is too slow, fetch the single commit by SHA.
- Frozen steps pass vacuously if the ref is wrong: the job must assert HEAD equals the recorded SHA and print it.
- A frozen job that always passes can mask rot. Keep it read-only and run it on every PR until retirement is decided by a later ADR.
- Windows/Linux line endings: manifests are generated from committed LF blobs, as before.
- This does not prove the live product is correct; it only keeps evidence honest. Quality, G0 and release gates are unchanged.

## Not decided

Retirement of the frozen job, publishing of artifacts, and when legacy Python entrypoints may be removed.
