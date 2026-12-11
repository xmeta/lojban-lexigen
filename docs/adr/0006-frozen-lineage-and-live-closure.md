# ADR 0006: Frozen evidence lineage and a versioned live closure

- Date: 2026-12-11 JST (revision 5, after four independent reviews)
- Status: proposal; requires ordinary independent review and CI before adoption. No pin, receipt, workflow or test is changed by this ADR.
- Scope: #139, #69, #134, #1. Extends ADR 0005, which says to migrate "current source pins and dependent evidence deliberately with new version-matched tests and receipts; never treat historical receipts as evidence for the new product".
- Does not change quality, security, approval, offline, D0/D1/R0 or release criteria. No gate that exercises live code is dropped (see Coverage).

## Problem

Production Rust sources (src/lib.rs, main.rs, store.rs, …) are pinned by byte hash. Exactly ten tools/*.py embed current src hashes or blob ids (sixteen counting Cargo.toml/Cargo.lock pins); others enforce them indirectly through tools/native_product_q_source.sha256, the 161-file capsule docs/evidence/product-managed-source-capsule-v1-20261207.json (BASE 5be864b), read_fixed calls, rust.yml pin blocks and evidence files. Most read the live working tree. Changing a pinned file therefore fails CI (#139 run 48246946820: source_pin_mismatch; #138 run 48129761506: REJECTED in managed-entry preparation, consistent with the capsule pin though the log prints no mismatch message) or forces an in-place repin, which turns old receipts into claims about new code. The reverted #138 revisions changed 83 files after the feature commit.

A measurement on cdd7e45 (531 tracked files) shows why a "closure of everything hash-referenced" definition fails: following hash references to a fixed point reaches 453 files, because rust.yml and two historical census files reference most of the repo. Lineage must therefore be defined by role, not by reachability.

#138 avoided the conflict by isolating the feature in experiments/concept; that cannot work for #139 or product integration.

## Options

| | Option | Result |
|---|---|---|
| A | Keep isolating every change in experiments/ | Product never integrates. Rejected as an end state. |
| B | Repin in place | Cascades through dozens of files and rewrites what receipts attest. Rejected. |
| C | Run the frozen checks only at a frozen commit; protect frozen evidence from edits; pin live code in a new closure | Chosen. Old tools that pin old sources are never run on the live tree, so the cascade stops. |

## Decision (Option C)

1. **FREEZE_REF** is the main tip the step-2 migration PR is based on (cdd7e45 at the time of writing; the step-2 PR records the actual SHA). It is recorded in that PR, which asserts main has not moved.
2. **Frozen evidence set (by role, small).** The files that exist under docs/evidence/ at FREEZE_REF (listed in frozen-lineage-v1.json, with blob ids), including the capsule, plus tools/native_product_q_source.sha256 (the Q manifest), frozen-lineage-v1.json and frozen-lineage.yml themselves. After step 2 those listed paths must not be modified or deleted; files added later (new versioned evidence, the live closure) are outside the set. docs/adr/** is not in the set: ADR status and supersession edits stay allowed. Living evidence that is rewritten in place today (for example g0-admission-blockers.json, g0-policy-decisions-v2) must from then on be versioned into new files. Source and tools files are not in this set; they may change freely and pin themselves through the live closure (rule 5) when a live step needs them. Stale historical tools left in the tree are frozen-only and are never run against the live tree.
3. **Frozen workflow.** frozen-lineage.yml contains the steps of FREEZE_REF's rust.yml, g0-policy-v2.yml and g0-manifest-census.yml, executed on a checkout of FREEZE_REF at the workspace root (cwd-relative tools require that; ref=<full SHA> fetches one commit, no history). Because it checks out FREEZE_REF, its result does not depend on the PR diff; it is evidence only that the historical record is still internally consistent and runnable. Declared differences from the originals are an explicit allowlist: workflow/check name, triggers, the checkout `ref`, an added step asserting HEAD == FREEZE_REF, and a new toolchain-pin step (rust.yml today only runs `rustup component add`; the pinned version is recorded in frozen-lineage.yml itself). A verifier compares step lists to FREEZE_REF's files byte for byte outside the allowlist. Workflow, verifier and manifest come from the PR head, so this catches drift, not a deliberate author; code review of these files is the stated backstop. No CODEOWNERS file or review template exists today and every commit is by one author, so step 2 creates both; until independent human review is available the backstop is the owner's own review and must be described that way.
4. **Triggers.** The frozen job runs on push to main and weekly, and on any PR that touches frozen-lineage.yml, frozen-lineage-v1.json, the lineage verifier or FREEZE_REF (such changes are made only through a later ADR or an owner-reviewed change such as a toolchain-pin update); It is not triggered by ordinary src, tools or documentation changes, which keeps old evidence from becoming a dependency of new work (ADR 0004 §5). A weekly or main failure opens an issue assigned to the development owner.
5. **Live closure v2** (docs/evidence/product-live-closure-v2.json, a fixed path, edited in place; it is not part of the frozen set): the files live steps read (src, Cargo.*, selected tools and tests) by blob and SHA-256, a scope string, and the predecessor (FREEZE_REF, v1 capsule digest). A live verifier fails if a listed file differs from the closure; a PR that changes such a file updates the closure in the same PR. Live-classified checks take their expected values only from the closure or from newly versioned evidence files outside the frozen set; they never read a frozen evidence file for a live expectation (for example a live admission-ledger or dependency-graph check writes its own versioned ledger rather than comparing with docs/evidence/g0-admission-ledger-v3-20261208.json). The step-2 PR creates it from the tree as that PR leaves it. No v1 receipt applies to live bytes.
6. **Coverage (gates are not loosened).** The step-2 PR contains a table classifying every step of every workflow. Frozen-only: steps that hash old receipts and fixed ledgers (for example g0_lock_audit.py against the fixed jbotci ledger), the direct src embedders including tools/verify_g0_runtime_acceptance.py, and indirect enforcers such as native_product_build.py --self-test, which reads the Q manifest (it failed in #139 run 48246946820). The table must also trace which live --binary steps reach Q-manifest verification (for example through product_native_user_adoption sources()) and reclassify or version them; the live tree gets a new small tools/verify_live_closure.py instead of an edited embedder. Live (new live.yml, run on the PR tree): cargo fmt, clippy -D warnings, test --locked --offline; every step that exercises target/debug/lexigen (product_cli_public_e2e, ja ranking and native session, prepare_llg_ja_draft --binary, --public-cli-test, adoption and chain v2 e2e); and steps that bind live Cargo.* or src (selected dependency graph, project private boundary, admission ledger v3, g0-policy-v2 policy checks), re-pinned to the closure. concept-candidate.yml and rust-embedding-candidate.yml are live and unchanged. A PR that changes src or Cargo.* must pass every live step.
7. **Required checks.** live (all live jobs), guard (append-only rule 2 plus closure consistency) and frozen-gate. frozen-gate always runs with `if: always()`, has no path filter, computes whether the frozen job was needed, and fails on any result other than success when it was (failure, cancelled, timed out, or skipped while needed); otherwise it reports "not required: <reason>". Its logic also comes from the PR head, so the same review backstop applies. Branch protection is currently absent on main; enabling these required checks is an owner (admin) settings change and is listed in the migration plan, not assumed.
8. **Naming.** The frozen check is named "frozen-lineage (historical evidence; not evidence for this PR head)".

## Running policy

An environment-only failure (toolchain, network, wheel host, runner memory) is a failure, rerun once by a person, never skipped or counted as success. Frozen steps are not edited in place, and editing native_product_build.py or product_native_decision_replay.py (tools whose repin started the #138 cascade) is treated as a lineage change, enforced by review only (listed in the review template; no automatic guard); repair or retirement is a later ADR. The step-2 PR creates the frozen set and moves workflows; the guard applies to every PR after it.

## Migration plan

1. This ADR reviewed and merged.
2. One PR with no src change: CODEOWNERS and the review template, FREEZE_REF, frozen-lineage-v1.json, frozen-lineage.yml and verifier, live.yml, tools/verify_live_closure.py, closure v2, guard, coverage table, negative tests for each. Measure frozen and live runtime and flake before requiring them.
3. Owner enables branch protection with the required checks (live, guard, frozen-gate).
4. Rebase #139 onto it.
5. Integrate concept into the product CLI under the live jobs.

## Risks and tensions

- Bespoke infrastructure grows (ADR 0004 §3): keep the verifier, guard and closure verifier small, standard library only, with negative tests; prefer git and sha256sum.
- Not hermetic: crates and the NumPy wheel are downloaded; unshare and 3 GiB memory are required.
- A green frozen check is not live evidence; its name and the review template say so.
- Not verified here: that the frozen workflow passes at FREEZE_REF today, its runtime, behaviour of the required checks on this repository.

## Not decided

Retirement of the frozen job, artifact publishing, removal of legacy Python entrypoints.
