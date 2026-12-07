# G0 project MIT application and active route inventory — 2026-12-07

## Project-owned code license

The project owner selected MIT and explicitly confirmed `xmeta` as the copyright-holder notation.

- Root `LICENSE`: full MIT text, `Copyright (c) 2026 xmeta`
  - Git blob: `996cc71c5e392751442b279556ffb343e272669f`
  - SHA-256: `31ac8b78b67bd9f77ce5d1644dc1a01ca76853ddbbf06831dcf24ef4d6c89e57`
- `Cargo.toml`: `[package].license = "MIT"`
  - Git blob: `f681fde18d75829e365b4e0d0df7380a1aa81441`
  - SHA-256: `3feca513a8ee652d0ac2b22f832daa1f0ea438ef7aacb69b1309498911a6628e`

The versioned G0 policy validator checks both exact file identities and parses Cargo package metadata. The grant applies to project-owned code only. It does not relicense third-party dependencies, dictionaries, models, private assets, or other separately licensed materials. Embedded/per-file notice inventory has not been independently audited and remains an explicit residual.

## Versioned public route inventory

Changing Cargo metadata changes a source pin in the previous v2 route census. The v2 source and tests remain byte-identical as historical evidence. The active current-tree inventory is therefore v3:

- Source base commit: `17a49acae7d524420def0e8a8768f7afad824a58`
- Base tree: `5602efc0d337a6b2ab9fd910a892fb025cf8d6ba`
- Fixed route source count: 26
- Newly bound sources: root `LICENSE` and updated `Cargo.toml`
- The v3 inventory remains diagnostic only; it does not authorize operation, execution, distribution of external assets, or production use.

CI runs the v3 official inventory/admission and v3 public synthetic workflow while preserving the historical v2 sources and pins.
