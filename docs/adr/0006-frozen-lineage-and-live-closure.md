# ADR 0006: Frozen evidence lineage and a versioned live closure

- Date: 2026-12-11 JST (revised after independent review of the first draft)
- Status: proposal; requires ordinary independent review and CI before adoption. No pin, receipt, workflow or test is changed by this ADR.
- Scope: #139, #69, #134, #1. Extends ADR 0005 ("migrate current source pins deliberately … never treat historical receipts as evidence for the new product").
- Does not change quality, security, approval, offline, D0/D1/R0 or release criteria. Every gate that exercises the live binary or lock stays a gate for live code (see Coverage).

## Problem

Production Rust sources (src/lib.rs, main.rs, store.rs, …) are pinned by byte hash. Nine tools embed the live hashes directly (for example run_product_v2_official.py, run_product_v3_official.py, verify_g0_runtime_acceptance.py, the synthetic fts/indexed/readonly-stage tools); more enforce them indirectly via tools/native_product_q_source.sha256, the 161-file capsule docs/evidence/product-managed-source-capsule-v1-20261207.json (BASE 5be864b), read_fixed('src/store.rs', …) in the operation boundary tools, and rust.yml pin blocks (17 or more files counting indirect pins). Hashes are also embedded in docs/evidence JSON (g0-runtime-configuration, g0-project-private-boundary, g0-python-manifest-tree) and docs/G0_SOURCE_AUDIT.md. These checks read the **live working tree**. Changing a pinned file therefore fails CI (#139 run 48246946820: source_pin_mismatch; #138 run 48129761506 failed in the managed-entry preparation with REJECTED, consistent with the capsule pin but the log prints no mismatch message) or forces an in-place repin, which turns old receipts into claims about new code. The reverted #138 revision repinned 89 files.

#138 avoided this by isolating the feature in experiments/concept. That cannot work for #139 or product integration.

## Options

| | Option | Result |
|---|---|---|
| A | Keep isolating every change in experiments/ | Product never integrates. Rejected as an end state. |
| B | Repin in place | Cascades through dozens of files; historical receipts then attest code they never saw. Rejected. |
| C | Frozen lineage verified at a frozen commit, plus a live closure | Chosen. |

## Decision (Option C)

1. **FREEZE_REF.** One commit SHA: the main tip immediately before the first PR that changes a pinned production file. Recorded in docs/evidence/frozen-lineage-v1.json.
2. **Lineage definition (machine-readable).** frozen-lineage-v1.json lists, with git blob and SHA-256 at FREEZE_REF, every file under src/, tests/, tools/, docs/evidence/, plus Cargo.toml, Cargo.lock and .github/workflows/. Documentation outside docs/evidence is not lineage. New files are not lineage. The file is generated from the committed LF tree and is itself pinned.
3. **Frozen workflow.** A separate workflow file frozen-lineage.yml whose steps are the current rust.yml steps with the single change of checking out FREEZE_REF at the workspace root (default working directory; cwd-relative tools require this). Because steps always come from the PR head, a verifier job in the live workflow compares frozen-lineage.yml with FREEZE_REF's rust.yml modulo that one checkout line and fails on any other difference. The frozen job asserts HEAD equals FREEZE_REF and prints it. The check is named "frozen-lineage (historical evidence; not evidence for this PR head)". ref=<full SHA> fetches one commit; no history is needed (rust.yml already does this for a fixed SHA).
4. **Live closure v2.** docs/evidence/product-live-closure-v2-<date>.json lists the live files that the lineage pinned and that live code uses, by git blob and SHA-256, with a schema-versioned scope string and the predecessor (FREEZE_REF, v1 capsule digest). Legacy manifests are never rewritten. No v1 receipt applies to live bytes.
5. **Guard.** A live-job step computes the PR diff against the merge base with main (pull_request) or the previous commit (push to main). For each lineage file changed or deleted, the same PR must list that path in the live closure with its new blob and SHA-256 (or remove it with a stated reason). Edits to rust.yml are covered by rule 3 and the live-workflow coverage table. Byte changes to the closure alone do not satisfy the guard.
6. **Coverage (gates are not loosened).** The first migration PR contains a table mapping every rust.yml step to frozen-only (historical, hash-checks old receipts) or live (re-pinned against the live closure and run on the PR tree). Steps that exercise the live binary (product_cli_public_e2e, ja ranking and native session, prepare_llg_ja_draft --binary, --public-cli-test, adoption and chain v2 e2e) and the Cargo.lock/notices audit are live steps. The Cargo gates (fmt, clippy -D warnings, test --locked --offline) are live. A PR that changes src or Cargo.lock must pass all live steps; no step may be moved to frozen-only without a reason in the table.
7. **Other workflows.** g0-policy-v2, g0-manifest-census, concept-candidate and rust-embedding-candidate are classified in the same table; the default is live with explicit re-pinning.

## Running policy

The frozen job runs on pushes to main, weekly, and on PRs that touch .github/workflows/, the lineage file or FREEZE_REF; a lightweight always-run gate reports whether it was required so a path filter never makes a required check disappear. It is not a condition for ordinary live changes (ADR 0004 §5: old evidence is kept without becoming a mandatory dependency of new work). An environment-only failure (toolchain, network, wheel host, runner memory) is reported as failure, rerun once by a person, and never skipped or counted as success. If the frozen job rots, retire or repair it by a later ADR; do not edit frozen steps in place.

## Migration plan

1. This ADR reviewed and merged.
2. One PR with no src change: add frozen-lineage-v1.json, frozen-lineage.yml, the workflow-identity verifier, the guard and the coverage table; live steps re-pinned only where the table says. Negative tests for the verifier and guard.
3. Rebase #139 onto it.
4. Integrate concept into the product CLI under the live job.

## Risks and tensions

- Bespoke infrastructure grows (ADR 0004 §3). Keep the verifier and guard small, standard library only, with negative tests; prefer git/sha256sum over custom parsers.
- Not hermetic: floating stable toolchain, crates and the NumPy wheel are downloaded, unshare and 3 GiB memory are required. Measure runner time and flake rate in step 2 before making the frozen check required; decide toolchain pinning there (a pin in frozen-lineage.yml would be a stated deviation from FREEZE_REF's rust.yml).
- A green frozen check is not live evidence; its name and the review template must say so.
- Not verified here: that the frozen workflow passes at FREEZE_REF today, its runtime, branch-protection settings.

## Not decided

Retirement of the frozen job, artifact publishing, removal of legacy Python entrypoints.
