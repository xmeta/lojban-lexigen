# G0 synthetic projection content lineage v2

Base: `c1b12072f5029a69d450a9b18fd32d266be44552`, tree `a47def9149016331650c89d0aff0c1dbd82ab1bc`.

## Scope and fixed sources

The prior stage receipt binds metadata and claims, not actual projection bytes or row derivation. This version validates its synthetic metadata lineage, then parses the four constructed JSON artifacts with the fixed existing projection parser. Each selected row must be an exact canonical parent row (including missing/null/empty and numeric type); each omitted known row must be undefined or have a retained alternative for its word. The per-ID disposition binds both artifacts and both stage pins. Unknown and raw excluded counts cannot drift. No actual dictionary, comparison, producer authentication, permission or production operation is established.

| New file | Git blob | SHA-256 |
| --- | --- | --- |
| `tools/g0_synthetic_projection_content_lineage_v2.py` | `12a0f322599eee96835defbd4ab59750b3e496a9` | `525c097ba7c81c8d50f5a2f197447368da537117ca7be04851add6b2929307d0` |
| `tools/test_g0_synthetic_projection_content_lineage_v2.py` | `05e53b2e3ef00e44bb628808108c077d801a2843` | `85e724c70c0fc6cdb8a77645f772d24ca48d2790e33de97f82f3a49cc55cde3c` |

Inherited sources (unchanged):

- `g0_common_snapshot_receipt.py`: blob `f3ea6f0c660e4ade98961d7868e08d527211a29b`, SHA-256 `93125d598a82ab15eb345e27e5e09aaa74d319c0a9f21f7497576a243ef26cb9`.
- `g0_common_snapshot_stage_lineage.py`: blob `bd181588f34c19660ebdaf5ff3ef396394037fa8`, SHA-256 `0f8e11ed909a1afa4c5428746278b45631e728e6e7d3e85e5d9460717f45c25f`.
- `g0_snapshot_audit.py`: blob `02da22a9c52fda539747a93747793d68da742bf5`, SHA-256 `b79f593dd30355785852a8646c78b6a7473c1db7951df5dd218adb914e0dd618`.

## Executed validation

Windows local: `python -I -B -S tools/test_g0_synthetic_projection_content_lineage_v2.py`: 9/9 PASS, 2.494 s, exit 0. Includes coherent repinning accepted by the legacy metadata validator but denied by the new content validator: replacement ID, changed definition/notes/rafsi/numeric representation, parent replacement, omission census drift, disappearing unique word, per-ID disposition mutations, rights escalation, duplicate JSON, actual CLI and source tampering. Both arms: four known parent rows, two selected, one undefined, one not selected, one unknown and one raw excluded count-only observation. The fixture does not prove any actual producer selection policy or real dictionary row lineage.

Only a fixed constructed public synthetic fixture is accepted by the CLI. No arbitrary dictionary path is accepted. Trusted Python and fixed repository sources are assumed; this is not an OS isolation boundary. G0 remains 0/8; gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No wheel payload, private Rust, raw dictionary, model/tokenizer, test144, dependency download, Cargo, inference, benchmark or contact used.
