# Owned synthetic edit/revoke external request preparation and managed v3

Base: 0f897c22b89a6239d982a5506d2ff9fafed25882 (#116 merge). Previous fixed sources remain byte-identical. Public source and owned disposable synthetic fixture only.

| Path | Git blob SHA1 | SHA256 |
|---|---|---|
| tools/product_external_request_prepare_v2.py | 6b4ba71f849ff9d607ee471ef0ac9bc374452841 | 6119a9e9863355c8ec97438f2977205496755df3ce09b0e0dabbd54f422c02e0 |
| tools/test_product_external_request_prepare_v2.py | 07f881acd1ed0ed1f973bb80c752a8ec491a6dd9 | 4e64cc7a7aef6d4bd175b963c38be0debcc15f0c4cfe1bf385470ee5a2581c96 |
| tools/run_product_managed_entry_v3.py | 28938208a1c210ea16e54aef5009a6cf99c11d6b | cfee55ee4a38924729289fbe0c6f213d43d74a1ab6ccaac27755e057d4fd420a |
| tools/test_product_managed_entry_v3.py | b41c50e4ee9fbbb547f6bc18e798f8ad0d28b106 | e0aafa748f3e5df6458151afb1e7e970c1f2c909128b0f2b1630f21c91f548c5 |

## Executable boundary

Run `python -I -B -S tools/run_product_managed_entry_v3.py prepare-external-edit` or `prepare-external-revoke`. The query, existing candidate dismissal, generated candidate selection, explicit synthetic setup consent and execution request follow fixed v7. Only the initial adoption is dispatched to the real owned disposable synthetic SQLite service. The target edit/revoke then has its own packet, explicit consent and separate preparation request. Edit takes a new definition. The target mutation is never dispatched.

The versioned preparation module captures the exact v1 prepare source before compile, uses its actual pinned v7/auth loader, independently repeats fixed stage/baseline/receipt checks, checks live revision one against the owned custodian, reconstructs the actual command/approval/review/G0 bindings, and invokes the fixed independent witness. While holding the existing same-owner RLock, it compares marker and SQLite file digests, file identity/size/mtime/ctime and live history/lookup before and after target preparation. No arbitrary path, caller-provided prior history, owner/callback injection or target execution route in the CLI. The final export is after owned fixture closure. The request is not a resumable live operation or an authorization. The field target_service_invoked=false means the target mutation/apply is not invoked; read-only service checks do occur, as does the separate explicitly consented synthetic setup write. On an uncertain setup error the CLI conservatively denies, does not retry or claim rollback.

Managed v3 adds exactly two routes; the unchanged v2 CLI owns all prior non-inspect routes. New source-only capsule has 166 fixed files, no binaries or actual payloads; inspect reports 11 routes. New source bytes and previous capsule pins are rechecked before and after the child. Legacy physical direct access remains possible. No distribution or OS/global isolation claim. Existing adopt-only prepare remains available unchanged.

## Actual Windows tests

- Direct preparation 4/4, 106.563 s, exit 0. Both actual revision-one edit and revoke preparations preserve fixture bytes and live revision, and their actual proof is independently accepted as consistent but BLOCKED by the fixed authorization intake (unverified structural envelope only). Coherently repinned operation swap rejected. Explicit setup and target refusals; closed route argument/DB path denial.
- Managed v3 3/3, 80.862 s, exit 0. Both actual managed edit/revoke preparations, inspect source/route census, invalid arguments, existing word priority through unchanged v2 delegation, tampered new prepare source rejected before execution.
- Initial direct suite exposed Windows stat/fstat ctime representation mismatch; corrected by comparing path ctime to path ctime and descriptor ctime to descriptor ctime, retaining identity and byte checks. Final suite passed. No prior source edits.

This bounded version supports exactly one actual synthetic setup adoption followed by one denied target request at revision one. It does not provide persistent pending requests, multiple target revisions, external signing, independently authenticated live state, durable replay, recovery after custodian loss, actual assets, rights, runtime or production execution. All eight G0 gates remain BLOCKED, gold=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No protected payloads, dependency downloads, Cargo, inference, benchmark, test144 or rights contact. Hosted mandatory CI and independent review are separate.
