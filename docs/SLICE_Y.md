# Slice Y — Fail-closed database open modes

## Goal

Prevent a misspelled or missing dictionary path from being silently turned into a new empty SQLite store by a product command. An empty-store abstain must not be confused with a lookup over an imported dictionary snapshot.

## Contract

- import is the only product CLI operation that intentionally uses Store::open and may create/initialize a database.
- Read-only database commands (lookup, propose, lookup-resident, context-candidates, compose, compose-multi, analyze, analyze-index, dev-retrieve, validate-eval-db, history, export-approved, index-input, build-index, hybrid, hybrid-sqlite) open an existing current-format store through the appropriate read-only Store method. Missing or uninitialized stores fail without creation or migration. The Store read-only connections include SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI. The W/X URI contract is specifically lookup, history, and export-approved; context-candidates and dev-retrieve retain Path.is_file prechecks and require ordinary filesystem paths, so URI input is not claimed for those commands.
- Mutating commands (approve, approve-multi, edit-approved, revoke-approved) use Store::open_existing: READ_WRITE/URI flags without SQLITE_OPEN_CREATE. Existing schema migrations remain shared with Store::open; a missing path is never created by a mutation command.
- Morphology-only commands do not open a dictionary.

## Public regression coverage

- The CLI integration matrix invokes every database-consuming non-import command with a distinct missing path and asserts nonzero exit plus no created file.
- A pre-existing schema-version-0 SQLite file is byte-for-byte unchanged after read-only lookup rejects it.
- A portable relative immutable file URI test sets the subprocess working directory to the temporary store directory, compares lookup/history/export output with the plain-path result, and asserts DB bytes remain unchanged. The public Linux CLI E2E exercises the production absolute file: URI built from the POSIX database path. The Python parent-side read-only check separately uses Path.as_uri(). Direct Windows UNC database paths are unverified and are not claimed.
- The existing explicit import integration test continues to create and populate a new store.

## Evidence boundary

These are public synthetic CLI/SQLite regressions. They do not constitute a real dictionary, model inference, W/X adoption, rights, offline deployment, quality, or performance acceptance. Formal thresholds, gold0, freeze_allowed=false, and all release gates remain unchanged. Issue #9 remains OPEN.


## Historical source pin boundary

Y changes src/main.rs and src/store.rs, both members of the historical fixed J/Q source set. The existing J/Q ELF/source hashes and downstream R/V/W/X pin bundles remain immutable historical evidence; they do not attest this new source revision. The R follow-up now fixes a new 16-file Q source manifest (`tools/native_product_q_source.sha256`, SHA256 `4a03adc6267b30e37478c4fb87ed2ef702af1759407337e28adcdfacd6ae4946`) against main `3b3bdb5b27ec34d0ee71f11e508e8b9b5f78c71a`, and separates historical J verification under `.local-slice-j/build-source` from the current root. This prepares a new Q build but is not a build receipt: R build/lookup and fresh downstream pins remain pending. Current resource limits block execution; no probe, WSL launch, build, or real Q run is performed here.


V/W/X code-pin compatibility is now addressed by the follow-up implementation: V uses the historical J source snapshot, W accepts the exact three-file Y source delta, and X binds the revised W SHA. This is not a real V/W/X replay or adoption receipt; all actual execution gates remain unchanged.
