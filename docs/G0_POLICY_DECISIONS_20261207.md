# G0 policy decisions: 2026-12-07

## Decision record

This addendum records two project-owner directions for the G0 rights audit:

1. The project's own code is to be released under **MIT**.
2. Training-data payloads are **not** to be published or redistributed. Model publication is assessed against the model artifacts and their applicable licenses; the absence of training-data redistribution permission is not, by itself, a blocker for publishing a trained model.

This is a project policy record, not legal advice and not a grant of third-party rights.

## Project code license

- Selected SPDX license: `MIT`.
- Decision status: owner-selected.
- Copyright holder: `xmeta`, explicitly confirmed by the project owner.
- Repository implementation status: applied in this PR.
- Root `LICENSE` contains the full MIT text and `Copyright (c) 2026 xmeta`.
- `Cargo.toml` remains byte-identical to its historical pinned manifest. It intentionally does not gain a `license` field in this change because the fixed native Q-source manifest and downstream v1 source-pin chain bind its exact bytes. The crate is also marked `publish = false`.
- The v2 validator checks the exact LICENSE and unchanged Cargo manifest Git blob SHA-1 and raw SHA-256; it explicitly confirms the Cargo metadata field remains absent rather than claiming it was applied.
- This authorizes distribution of **project-owned code only** under MIT. It does not include third-party dependencies, dictionaries, models, private assets, or any other separately licensed material.
- Other embedded or per-file copyright notices have not been independently inventoried; this is recorded as an explicit residual, not silently treated as complete.
- Third-party dependencies, dictionaries, model weights, tokenizers and other external assets are not relicensed by this decision.

The project-owner's SPDX choice and copyright-holder notation are now fixed and applied to the repository root. Cargo package metadata is intentionally left unchanged to preserve historical source pins; the root MIT license is the applied project-code license.

## Training data and model publication

Training-data payload publication is out of scope and is not planned. Consequently:

- Do not require a right to redistribute the training datasets as a prerequisite for distributing a model artifact.
- Do not treat a legacy `training_data_rights_verified = false` field as an independent model-publication blocker.
- Continue to record dataset provenance and known license obligations as provenance information.
- A specifically identified term that expressly restricts the model artifact or its distribution remains relevant and must be evaluated; this is different from requiring redistribution rights to the dataset itself.
- Do not bundle, expose or publish the training-data payloads.

Model artifacts remain subject to their own rights and integrity checks. Evaluate separately:

- weights and any shards;
- tokenizer files and vocabulary/merges;
- configuration and required auxiliary files;
- the exact base checkpoint and its applicable license chain;
- ONNX or other converted artifacts;
- quantized artifacts, if any;
- execution/use rights versus redistribution/publication rights;
- exact repository revision, file identity, payload digest and conversion lineage.

A model-card declaration or pinned public LICENSE is useful evidence, but does not prove that an uninspected local payload matches the declared repository artifact. This policy does not authorize any model download, execution or redistribution.

## Current candidate state

The v2 evidence record covers Qwen3 0.6B/1.7B/4B and Bekko a8m/a25m.

- Public model-card/LICENSE metadata is pinned in the referenced v1 evidence.
- No model weights, tokenizer payloads or ONNX payloads were accessed for this update.
- Exact payload integrity is therefore unverified.
- Execution and redistribution decisions remain unknown/unauthorized.
- Qwen's selected FP32 path has no conversion/quantization artifact identified in the existing runtime evidence.
- Bekko's ONNX conversion lineage and exact consumed base checkpoint revisions remain unresolved.

The v2 validator verifies the live project MIT files and reports model policy blockers without turning training-data redistribution rights into a blanket model-publication gate. It never sets `model_distribution_authorized`, `model_execution_authorized` or `formal_g0_accepted` to true.

## Supersession and unchanged gates

This addendum supersedes only these interpretations in the older G0 evidence:

- "Project owner has not selected an explicit code license" - replaced by "MIT selected and applied to project-owned code; other embedded/per-file notices are not independently inventoried".
- "Training-data redistribution rights are unverified" - this is provenance context, not a standalone model-publication gate when dataset payloads are not distributed.

It does **not** supersede or waive:

- third-party wheel license/archive/NOTICE/execution/redistribution checks;
- dictionary field-level use and redistribution rights;
- model artifact, tokenizer, base-checkpoint and conversion rights;
- selected dependency closure/SBOM;
- runtime resource and offline acceptance;
- common authorized dictionary snapshot comparison;
- formal independent evaluation or any other G0 gate.

Historical v1 evidence and validators remain byte-identical. The v2 policy is an additive interpretation layer. The Project License gate is satisfied for project-owned code only; all unrelated G0 blockers remain. G0 remains BLOCKED, `freeze_allowed=false`, and `formal_g0_accepted=false`.

