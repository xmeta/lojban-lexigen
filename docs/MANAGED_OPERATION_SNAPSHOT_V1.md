# Managed operation snapshot v1 (D1 follow-up)

This change builds on PR #137's reviewed synthetic native session. It is
not a release, a G0 acceptance, or an external authorization grant.

The new production Rust library methods bind a logical SQLite state digest
to `BEGIN IMMEDIATE` before adoption, editing, or revocation. The digest
covers schema, senses, snapshots/membership, approval evidence, all history
(including revoked entries), and the FTS5 shadow-table state. The snapshot
query and the guarded operation do not create or migrate a database.
Existing operation validation, unique morphology, collision checks, revision
checks, and transaction rollback remain in the same native store. Guarded
adoption rejects an existing ID even if the proposed value matches; guarded
editing rejects a no-op rather than claiming another revision.

`reviewed_compose` consolidates native composition. The existing multi-root
CLI continues to refuse generation whenever native search returns a hit.
The trusted reviewed route checks row membership, raw exact matches, all
native search hits (21st-hit guard), current state digest, collision and
unique decomposition inside one read snapshot. It is not itself a Japanese
normalizer, a full-census ranker, an identity check or an authority boundary.
The #137 adapter remains responsible for normalized exact evidence, complete
census, explicit dismissal, one-use consent, and live admission. Its CI-only
bridge now calls these same Rust functions. The new public read-only
`operation-snapshot` command returns only a logical state fingerprint; the
guarded writes and reviewed override are not exposed as an untrusted CLI
command. The real managed dispatcher remains closed until genuine authority
exists. No actual user database, model or dictionary is opened here.

## Verification and limitations

- `rustfmt --check`, Python AST parsing, existing dependency-free Rust wire
  helper and the source-only `tools/test_operation_snapshot_sql.py` oracle
  can be run without downloading dependencies or building Cargo locally.
- The Rust regression checks stale snapshots across two real SQLite
  connections, invalid morphology, replay/no-op, history after revocation,
  FTS-only changes and missing-store rejection. The revised #137 integration
  tests run the real native code in existing CI. These new Rust tests have
  not been executed locally. The stdlib SQLite oracle is not a substitute.
- The fingerprint is not a physical file identity, FTS integrity proof,
  authenticity, durable capability, or anti-ABA proof for arbitrary malicious
  database replacement. A real adapter still needs the file/custodian binding,
  actual source authorization, operation-specific authenticated consent and
  denial on unknown transaction outcomes. Hashing cost is unmeasured.
- Existing Q/source-capsule pins and historical receipts remain untouched.
  This draft intentionally isolates the product source change from the
  previously passing #137 HEAD. Changes to `src/lib.rs`, `src/main.rs` and
  `src/store.rs` require an explicit new live product source manifest and
  separation from historical capsules before the full baseline can pass.
  PR #138 modifies those same files and has an observed historical capsule
  conflict. Do not merge either variant over the other blindly or repin old
  receipts as evidence of new code. Resolve source lineage in a coordinated
  follow-up and rerun exact-HEAD CI and independent review.

No new dependency, Cargo manifest change, third-party payload, actual
inference, benchmark, distribution, or formal evaluation is introduced.
