# Slice Y — Fail-closed database open modes

## Goal

Prevent a misspelled or missing dictionary path from being silently turned into a new empty SQLite store by a product command. An empty-store abstain must not be confused with a lookup over an imported dictionary snapshot.

## Contract

- import is the only product CLI operation that intentionally uses Store::open and may create/initialize a database.
- Read-only database commands (lookup, propose, lookup-resident, context-candidates, compose, compose-multi, analyze, analyze-index, dev-retrieve, validate-eval-db, history, export-approved, index-input, build-index, hybrid, hybrid-sqlite) open an existing current-format store through the appropriate read-only Store method. Missing or uninitialized stores fail without creation or migration.
- Mutating commands (approve, approve-multi, edit-approved, revoke-approved) use Store::open_existing: READ_WRITE/URI flags without SQLITE_OPEN_CREATE. Existing schema migrations remain shared with Store::open; a missing path is never created by a mutation command.
- Morphology-only commands do not open a dictionary.

## Public regression coverage

- The CLI integration matrix invokes every database-consuming non-import command with a distinct missing path and asserts nonzero exit plus no created file.
- A pre-existing schema-version-0 SQLite file is byte-for-byte unchanged after read-only lookup rejects it.
- The existing explicit import integration test continues to create and populate a new store.

## Evidence boundary

These are public synthetic CLI/SQLite regressions. They do not constitute a real dictionary, model inference, W/X adoption, rights, offline deployment, quality, or performance acceptance. Formal thresholds, gold0, freeze_allowed=false, and all release gates remain unchanged. Issue #9 remains OPEN.
