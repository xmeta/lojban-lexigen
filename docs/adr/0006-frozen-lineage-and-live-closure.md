# ADR 0006: Frozen evidence lineage and a versioned live closure

- Date: 2026-12-11 JST (revision 2, after two independent reviews)
- Status: proposal; requires ordinary independent review and CI before adoption. No pin, receipt, workflow or test is changed by this ADR.
- Scope: #139, #69, #134, #1. Extends ADR 0005, which says to migrate "current source pins and dependent evidence deliberately with new version-matched tests and receipts; never treat historical receipts as evidence for the new product".
- Does not change quality, security, approval, offline, D0/D1/R0 or release criteria. No gate that exercises live code is dropped (see Coverage).

## Problem

Production Rust sources (src/lib.rs, main.rs, store.rs, …) are pinned by byte hash. At least ten tools/*.py embed live src hashes or blob ids directly (run_product_v2_official, run_product_v3_official, verify_g0_runtime_acceptance, several synthetic fts/indexed/readonly-stage/lexical tools; about fourteen counting Cargo pins). Others enforce them indirectly through tools/native_product_q_source.sha256, the 161-file capsule docs/evidence/product-managed-source-capsule-v1-20261207.json (BASE 5be864b), read_fixed calls, rust.yml pin blocks and evidence JSON/markdown. Most of these read the live working tree (a few also compare against a fixed ref). Changing a pinned file therefore fails CI (#139 run 48246946820: source_pin_mismatch; #138 run 48129761506: REJECTED in managed-entry preparation, consistent with the capsule pin though the log prints no mismatch message) or forces an in-place repin, which turns old receipts into claims about new code. The reverted #138 revisions repinned dozens of files (83 changed files besides the feature).

#138 avoided this by isolating the feature in experiments/concept. That cannot work for #139 or product integration.

## Options

| | Option | Result |
|---|---|---|
| A | Keep isolating every change in experiments/ | Product never integrates. Rejected as an end state. |
| B | Repin in place | Cascades through dozens of files and rewrites what receipts attest. Rejected. |
| C | Frozen lineage checked at a frozen commit, plus a live closure | Chosen. The direct embedders are themselves lineage; they move to frozen-only so the cascade stops. |

## Decision (Option C)

1. **FREEZE_REF** is the main tip that the step-2 migration PR is based on (currently cdd7e45), recorded in that PR; the PR asserts main has not moved. It is not "before the first src PR": step 2 is the one that introduces the mechanism.
2. **Lineage (mechanical).** At FREEZE_REF, lineage is the least set containing: every file under .github/workflows/; every file named in the capsule or Q manifest; and every tracked file whose SHA-256 or git blob id appears in any file already in the set (computed to a fixed point by a small standard-library script). Everything else, and every new file, is outside lineage. The result is frozen-lineage-v1.json (path, blob, SHA-256, plus the script's output so reviewers can reproduce it). Unpinned documentation edits stay free.
3. **Frozen workflow.** frozen-lineage.yml contains the job steps of FREEZE_REF's rust.yml and of the other lineage workflows (g0-policy-v2, g0-manifest-census), checked out at FREEZE_REF at the workspace root (cwd-relative tools require that; ref=<full SHA> fetches one commit, no history). Declared differences are an explicit allowlist: workflow/check name, triggers, the checkout `ref`, an added step asserting HEAD == FREEZE_REF, and a toolchain pin (below). A verifier compares the step lists against FREEZE_REF byte for byte apart from the allowlist. Because workflow, verifier and manifest come from the PR head, this catches drift, not a deliberate author; code review of changes to these files (CODEOWNERS or equivalent) is the backstop and is stated as such.
4. **Live closure v2.** Created in the same step-2 PR, initially listing the lineage files that live code uses with their unchanged blobs and SHA-256, a schema-versioned scope string and the predecessor (FREEZE_REF, v1 capsule digest). Legacy manifests are never rewritten. No v1 receipt applies to live bytes.
5. **Guard.** On pull_request the diff base is the merge base with main; on push it is github.event.before (first parent for merges). A lineage file that is changed or deleted must appear in the live closure with its new blob and SHA-256, or be removed with a stated reason; a byte change to the closure alone does not satisfy it. Live workflow edits are governed by the coverage table (rule 6), whose step names the verifier checks.
6. **Coverage (gates are not loosened).** Step 2 contains a table classifying every step of every lineage workflow as frozen-only (hash-checks old receipts and fixed ledgers, for example g0_lock_audit.py against the fixed jbotci ledger and the direct src embedders) or live (re-pinned against the live closure and run on the PR tree). Live at minimum: cargo fmt, clippy -D warnings, test --locked --offline; every step that exercises target/debug/lexigen (product_cli_public_e2e, ja ranking and native session, prepare_llg_ja_draft --binary, --public-cli-test, adoption and chain v2 e2e); and every step that binds live Cargo.toml/Cargo.lock or live src (selected dependency graph, runtime acceptance source check, project private boundary, admission ledger v3, g0-policy-v2). A PR that changes src or Cargo.* must pass all live steps. Live steps move to a new live.yml so ordinary live edits do not touch the frozen workflow.
7. **Required check.** One always-run job, frozen-gate, computes whether the frozen job is needed, runs it when it is, fails if it ran and failed, and writes "not required: <reason>" or "passed" to the summary so a skip is never reported as a pass. The branch-protection required check is frozen-gate. The frozen job is needed only when a lineage file, frozen-lineage.yml or FREEZE_REF changes; weekly and push-to-main runs also execute it. Its check name states: "historical evidence; not evidence for this PR head".

## Running policy

An environment-only failure (toolchain, network, wheel host, runner memory) is a failure, rerun once by a person, never skipped or counted as success. The frozen workflow pins the toolchain version that passed at FREEZE_REF (recorded from the last green run) as a declared allowlist deviation, so new lints do not make the frozen job rot. Retirement or repair is a later ADR; frozen steps are not edited in place. This honours ADR 0004 §5 (old evidence is kept without becoming a dependency of ordinary new work) because ordinary live changes do not trigger the frozen job.

## Migration plan

1. This ADR reviewed and merged.
2. One PR with no src change: FREEZE_REF, frozen-lineage-v1.json and its generator, frozen-lineage.yml, live.yml, closure v2, workflow verifier, guard, coverage table, frozen-gate. Negative tests for the generator, verifier and guard. Measure runtime and flake before making the check required.
3. Rebase #139 onto it.
4. Integrate concept into the product CLI under the live job.

## Risks and tensions

- Bespoke infrastructure grows (ADR 0004 §3): keep the generator, verifier and guard small, standard library only, with negative tests; prefer git and sha256sum.
- Not hermetic: crates and the NumPy wheel are downloaded; unshare and 3 GiB memory are required. Runtime and flake rate are measured in step 2.
- A green frozen check is not live evidence; its name and the review template say so.
- Not verified here: that the frozen workflow passes at FREEZE_REF today, its runtime, the fixed-point lineage size, branch-protection behaviour with this gate.

## Not decided

Retirement of the frozen job, artifact publishing, removal of legacy Python entrypoints.
