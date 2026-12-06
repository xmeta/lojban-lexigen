"""Synthetic negative tests for the offline Sigstore/TUF verification tools."""
from __future__ import annotations

import base64
import hashlib
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from verify_g0_pypi_attestations import (
    check_lock_rows,
    check_subject_matches_lock,
    checked_trusted_root,
    decode_der_utf8string,
    pae,
    time_window_valid,
    verify_dsse_signature,
    verify_merkle_inclusion,
)
from verify_g0_sigstore_tuf import canonical_json, verify_role


class SigstoreVerificationTests(unittest.TestCase):
    def test_olpc_canonical_json_keeps_pem_newlines_literal(self) -> None:
        self.assertEqual(canonical_json({"pem": "line1\nline2"}), b'{"pem":"line1\nline2"}')

    def test_der_utf8string_valid_and_invalid_length(self) -> None:
        self.assertEqual(decode_der_utf8string(b"\x0c\x03abc"), "abc")
        with self.assertRaises(ValueError):
            decode_der_utf8string(b"\x0c\x04abc")
        with self.assertRaises(ValueError):
            decode_der_utf8string(b"\x0c")
        with self.assertRaises(ValueError):
            decode_der_utf8string(b"\x0c\x81\x03abc")

    def test_tuf_role_accepts_threshold_signature(self) -> None:
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_point = private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        key_id = "test-key"
        key = {
            "keytype": "ecdsa-sha2-nistp256",
            "scheme": "ecdsa-sha2-nistp256",
            "keyval": {"public": public_point.hex()},
        }
        signed = {"_type": "root", "version": 1}
        signature = private_key.sign(canonical_json(signed), ec.ECDSA(hashes.SHA256())).hex()
        metadata = {"signed": signed, "signatures": [{"keyid": key_id, "sig": signature}]}
        trusted = {"signed": {"keys": {key_id: key}, "roles": {"root": {"keyids": [key_id], "threshold": 1}}}}
        self.assertTrue(verify_role(metadata, trusted, "root")["satisfied"])

    def test_tuf_role_rejects_tampered_signature(self) -> None:
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_point = private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        key_id = "test-key"
        key = {
            "keytype": "ecdsa-sha2-nistp256",
            "scheme": "ecdsa-sha2-nistp256",
            "keyval": {"public": public_point.hex()},
        }
        signed = {"_type": "root", "version": 1}
        signature = bytearray(private_key.sign(canonical_json(signed), ec.ECDSA(hashes.SHA256())))
        signature[-1] ^= 1
        metadata = {"signed": signed, "signatures": [{"keyid": key_id, "sig": bytes(signature).hex()}]}
        trusted = {"signed": {"keys": {key_id: key}, "roles": {"root": {"keyids": [key_id], "threshold": 1}}}}
        self.assertFalse(verify_role(metadata, trusted, "root")["satisfied"])

    def test_dsse_signature_accepts_valid_signature(self) -> None:
        private_key = ec.generate_private_key(ec.SECP256R1())
        payload = b'{"subject":[]}'
        signed = private_key.sign(pae(b"application/vnd.in-toto+json", payload), ec.ECDSA(hashes.SHA256()))
        verify_dsse_signature(private_key.public_key(), base64.b64encode(signed).decode("ascii"), payload)

    def test_dsse_signature_rejects_tampered_signature(self) -> None:
        private_key = ec.generate_private_key(ec.SECP256R1())
        payload = b'{"subject":[]}'
        signed = bytearray(private_key.sign(pae(b"application/vnd.in-toto+json", payload), ec.ECDSA(hashes.SHA256())))
        signed[-1] ^= 1
        with self.assertRaises(Exception):
            verify_dsse_signature(private_key.public_key(), base64.b64encode(signed).decode("ascii"), payload)

    def test_expired_certificate_window_is_rejected(self) -> None:
        start = datetime(2025, 1, 1, tzinfo=timezone.utc)
        end = datetime(2025, 1, 2, tzinfo=timezone.utc)
        after_expiry = datetime(2025, 1, 3, tzinfo=timezone.utc)
        self.assertFalse(time_window_valid(start, end, after_expiry))
        self.assertTrue(time_window_valid(start, end, datetime(2025, 1, 1, 12, tzinfo=timezone.utc)))

    def test_wrong_subject_digest_is_rejected(self) -> None:
        lock = {"demo.whl": {"lock_sha256": "a" * 64, "lock_size_bytes": 123}}
        self.assertEqual(check_subject_matches_lock("demo.whl", "a" * 64, lock)["lock_size_bytes"], 123)
        with self.assertRaises(ValueError):
            check_subject_matches_lock("demo.whl", "b" * 64, lock)

    def test_fixed_public_lock_rows_reject_mutation(self) -> None:
        path = Path(__file__).resolve().parents[1] / "docs/evidence/g0-fixed-wheel-lock-projection.json"
        rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
        self.assertEqual(len(check_lock_rows(rows)), 35)
        rows[0]["lock_sha256"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "projection mismatch"):
            check_lock_rows(rows)

    def test_trusted_root_second_read_must_match_authenticated_target(self) -> None:
        raw = b'{"x":1}'
        target = {"length": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        self.assertEqual(checked_trusted_root(raw, target), {"x": 1})
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            checked_trusted_root(b'{"x":2}', target)

    def test_merkle_proof_rejects_superfluous_sibling(self) -> None:
        body = b"single leaf"
        leaf = hashlib.sha256(b"\x00" + body).digest()
        sibling = hashlib.sha256(b"extra").digest()
        bogus_root = hashlib.sha256(b"\x01" + sibling + leaf).digest()
        proof = {"logIndex": 0, "treeSize": 1, "hashes": [base64.b64encode(sibling).decode("ascii")], "rootHash": base64.b64encode(bogus_root).decode("ascii")}
        self.assertFalse(verify_merkle_inclusion(body, proof))

    def test_bad_merkle_inclusion_proof_is_rejected(self) -> None:
        leaf_data = b"leaf-0"
        leaf1 = hashlib.sha256(b"\x00" + leaf_data).digest()
        leaf2 = hashlib.sha256(b"\x00" + b"leaf-1").digest()
        leaf3 = hashlib.sha256(b"\x00" + b"leaf-2").digest()
        left = hashlib.sha256(b"\x01" + leaf1 + leaf2).digest()
        root = hashlib.sha256(b"\x01" + left + leaf3).digest()
        proof = {
            "logIndex": 0,
            "treeSize": 3,
            "hashes": [base64.b64encode(leaf2).decode("ascii"), base64.b64encode(leaf3).decode("ascii")],
            "rootHash": base64.b64encode(root).decode("ascii"),
        }
        self.assertTrue(verify_merkle_inclusion(leaf_data, proof))
        bad_proof = dict(proof)
        bad_sibling = bytearray(leaf2)
        bad_sibling[0] ^= 1
        bad_proof["hashes"] = [base64.b64encode(bad_sibling).decode("ascii"), proof["hashes"][1]]
        self.assertFalse(verify_merkle_inclusion(leaf_data, bad_proof))


if __name__ == "__main__":
    unittest.main()
