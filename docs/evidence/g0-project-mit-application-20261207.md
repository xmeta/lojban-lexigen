# G0 project MIT application — 2026-12-07

The project owner selected MIT for project-owned code and explicitly confirmed `xmeta` as the copyright-holder notation.

- Root `LICENSE` contains the full MIT text and `Copyright (c) 2026 xmeta`.
  - Git blob: `996cc71c5e392751442b279556ffb343e272669f`
  - SHA-256: `31ac8b78b67bd9f77ce5d1644dc1a01ca76853ddbbf06831dcf24ef4d6c89e57`
- The root MIT notice authorizes distribution of project-owned code only.
- Third-party dependencies, dictionaries, models, private assets and separately licensed materials are excluded and are not relicensed by this decision.
- Other embedded/per-file copyright notices have not been independently inventoried; this remains an explicit residual.

`Cargo.toml` is intentionally unchanged and retains its historical exact pin (Git blob `4bf15c62c23ea84860e426ceee0dcd840c8962bd`, SHA-256 `eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61`). Adding a Cargo `license` field would invalidate the fixed 16-file native Q source manifest and multiple downstream v1 source-pin chains. The package remains `publish = false`; the applied root MIT license is authoritative for project-owned source code. The G0 policy validator verifies the unchanged manifest pin and explicitly confirms that Cargo's optional license metadata field is absent.

## Current-tree route inventory

The active MIT-aware v3 public route census is pinned to:

- Base commit: `9efe3c9e914d9bac9e36f73dc52b2b1506182a7c`
- Base tree: `64492ab8a13d41f9c0238809dad754131eaa3508`
- 26 fixed sources, including the new root `LICENSE` and unchanged `Cargo.toml`.

The v2 route sources remain byte-identical historical evidence. The v3 census is diagnostic only and does not authorize operations, external asset distribution, or production use.
