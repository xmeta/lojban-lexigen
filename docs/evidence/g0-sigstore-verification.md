# G0: Sigstore / PyPI Publish Attestation verification

Observation date: 2026-12-06 (verification time pinned to `2026-12-06T00:00:00Z`)

## Scope and inputs

This verification uses only retained public JSON evidence and the fixed wheel-lock summary. It does not open, read, hash, install, extract, or execute any wheel payload, model payload, private asset, or `numpy-native-extracted` directory.

- Fixed wheel lock SHA-256: `22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab`
- Locked wheels: 35, total 241,117,600 bytes
- PyPI-hosted wheels: 34; PyTorch external-index wheel: 1
- Retained PEP 740 Publish Attestations: 14 new bundles plus the previously retained NumPy bundle (15 total)
- Official TUF source: [`sigstore/root-signing`](https://github.com/sigstore/root-signing), commit `c704a1a4b08a35e3c5d6d6a15af8117e4d8daa43`

## TUF metadata result

The verifier uses securesystemslib/OLPC canonical JSON. In particular, embedded PEM newlines are emitted literally; ordinary `json.dumps()` canonicalization is not sufficient for the newer root metadata. TUF key IDs are treated as opaque identifiers and are not recomputed.

- Root metadata versions 1 through 16: previous-root and new-root signature thresholds satisfied for every rotation.
- Official bootstrap version: root 10. Its metadata is expired as current metadata, and is used only as the documented historical bootstrap from which the chain advances.
- Current root: version 16, unexpired at the observation time; expiry `2027-04-22T19:27:31Z`.
- Timestamp: version 853, expiry `2026-12-12T07:19:50Z`.
- Snapshot: version 166, expiry `2036-10-04T08:51:19Z`.
- Targets: version 14, expiry `2036-05-09T09:00:52Z`.
- The timestamp → snapshot → targets path is version-consistent. The signed targets metadata binds `trusted_root.json` at 6,787 bytes and SHA-256 `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`.
- All retained TUF metadata files also match the expected Git blob IDs in the pinned official root-signing repository tree.
- Root versions 12–14 contain extra signatures that do not verify, but the required old/new thresholds are still met (v12: 3/3; v13: 4/3 old and 5/3 new; v14: 4/3 old and 4/3 new). These are recorded as invalid extras rather than silently ignored.

### Trust-anchor qualification

The root-1 self-signature and the complete root-1 → root-16 signature chain verify mathematically. The official Sigstore installation documentation identifies root 10 as the bootstrap root, and the official root-signing project documents the June 2021 public root-signing ceremony.

However, the examined sources did not provide a separately authenticated digest or external quorum signature that independently pins the exact root-1 bytes/key set to that ceremony. The GitHub commit used to compare official repository blobs is unsigned; a Git blob match is not itself a trust anchor. Consequently, TUF signature and metadata-chain results remain conditional, and this report does **not** increment the formal independent cryptographic verification count.

## PEP 740 attestation result

For all 15 retained bundles, the following mathematical checks passed:

1. in-toto statement parsing and PEP 740 Publish Attestation predicate identification;
2. exactly one subject and SHA-256 equality with the fixed wheel lock;
3. Fulcio leaf/intermediate/root certificate signature path and certificate validity at Rekor integrated time;
4. GitHub OIDC issuer, SAN, Build Signer URI, source repository URI/digest/ref, workflow filename, and run invocation URI consistency;
5. DSSE P-256/SHA-256 signature verification;
6. Rekor entry payload-hash and verifier-certificate binding;
7. Rekor Signed Entry Timestamp verification;
8. Rekor v1 shard-local Merkle inclusion proof verification;
9. Rekor signed checkpoint verification.

The top-level Rekor `logIndex` is the global index used by the Signed Entry Timestamp. `inclusionProof.logIndex` is the shard-local index used by the Merkle path. They are distinct fields and are not required to be equal.

The Fulcio OID extension values `.8` through `.24` are DER UTF8String values and are decoded as DER, not by stripping a fixed prefix. OID `.15` is the source repository identifier, not a workflow run ID. The run ID and attempt are parsed from the signed Run Invocation URI in OID `.21`.

### Counted status

| Measure | Result |
|---|---:|
| Conditional mathematical attestation verification | 15/15 |
| Formal independent cryptographic verification | **0** |
| PyPI Publish Attestations | 15/34 |
| SLSA Build Provenance bundles | 0 |

## Guarantees not established by PEP 740

- PEP 740 Publish Attestation is not SLSA Build Provenance; these bundles do not provide a resolved dependency closure or a complete buildType/source-to-artifact proof.
- The OIDC source-repository digest/ref are signed publisher claims. They do not independently prove the exact source checkout or the complete build process.
- NumPy's attested source repository is `numpy/numpy-release` (release orchestration), not `numpy/numpy`; the PEP 740 claim does not identify the actual NumPy source checkout commit.
- `filelock`, `packaging`, and NumPy use mutable branch refs, although immutable commit digests are also present in their certificates.
- The `tqdm` certificate identifies `test.yml`; that workflow identity alone does not establish a publish/build workflow.
- The Rekor `envelopeHash` claim is retained but not reconstructed from the simplified PyPI envelope representation. DSSE payload hash, signature, verifier certificate, SET, Merkle proof, and checkpoint are verified separately.
- Fulcio CT SCT signatures and complete RFC 5280 policy/path processing are not part of this verifier; only the recorded certificate path signatures, CA constraints, issuer linkage, and validity window are checked.

## Rights and execution gates remain unchanged

Cryptographic provenance is not a copyright grant, archive notice inspection, or permission to execute/redistribute the artifact. No wheel archive or `RECORD` was inspected.

- Actual archive notice audit: **0/35**
- Execution permission: **0/35**
- Redistribution permission: **0/35**

## Reproduction

The offline verifier and synthetic negative tests are:

- `tools/verify_g0_sigstore_tuf.py`
- `tools/verify_g0_pypi_attestations.py`
- `tools/test_g0_sigstore_verification.py`

Run in an already authorized environment with the required cryptography library available (observed version 48.0.0). Do not install dependencies or acquire wheel payloads for this verification. The retained public input directories are local and are not included in this commit. Explicitly pinned time is for historical reproduction, not a claim of current metadata freshness.

```bash
python -B -m unittest discover -s tools -p 'test_g0_sigstore_verification.py' -v
python -B tools/verify_g0_sigstore_tuf.py --tuf-dir .g0-wheel-rights-research-20261206/sigstore-tuf --now 2026-12-06T00:00:00Z
python -B tools/verify_g0_pypi_attestations.py --provenance-dir .g0-pypi-provenance-20261205/collection/provenance --numpy-provenance .g0-pypi-provenance-20261205/numpy-2.3.5-provenance.json --summary docs/evidence/g0-fixed-wheel-lock-projection.json --tuf-dir .g0-wheel-rights-research-20261206/sigstore-tuf --now 2026-12-06T00:00:00Z
```

All 12 synthetic tests passed in the existing environment. The tests cover invalid TUF/DSSE signatures, an expired certificate window, a mismatched subject digest, a tampered Merkle sibling, fixed lock row mutation, trusted-root second-read mismatch, excess Merkle siblings and malformed DER. They do not contribute to any attestation verification count. The 35-row projection and exact 15-subject set are separately pinned, and the TUF trust root is checked against the verified target bytes before use. There are 15 root rotations (versions 1 through 16).

Machine-readable results:

- `docs/evidence/g0-sigstore-tuf-verification.json`
- `docs/evidence/g0-pypi-attestation-crypto-verification.json`
