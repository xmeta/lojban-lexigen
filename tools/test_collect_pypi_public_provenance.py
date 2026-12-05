#!/usr/bin/env python3
"""Synthetic unit tests for Fulcio OID normalization; not provenance evidence."""
import unittest

from collect_pypi_public_provenance import normalize_fulcio_claims


ROOT = "1.3.6.1.4.1.57264.1."


class FulcioOidNormalizationTests(unittest.TestCase):
    def test_signer_build_config_and_source_repository_are_distinct(self):
        claims = {
            ROOT + "9": "https://signer.example/reusable.yml@v2",
            ROOT + "10": "signer-digest-aaa",
            ROOT + "12": "https://source.example/project",
            ROOT + "13": "source-digest-bbb",
            ROOT + "14": "refs/tags/v1.2.3",
            ROOT + "18": "https://source.example/project/.github/workflows/publish.yml@v1.2.3",
            ROOT + "19": "build-config-digest-ccc",
            ROOT + "21": "https://github.com/source/project/actions/runs/123/attempts/2",
        }

        result = normalize_fulcio_claims(claims)

        self.assertEqual(result["build_signer_uri"], claims[ROOT + "9"])
        self.assertEqual(result["build_signer_digest"], claims[ROOT + "10"])
        self.assertEqual(result["build_config_uri"], claims[ROOT + "18"])
        self.assertEqual(result["build_config_digest"], claims[ROOT + "19"])
        self.assertEqual(result["workflow_ref"], claims[ROOT + "18"])
        self.assertEqual(result["workflow_commit"], claims[ROOT + "19"])
        self.assertEqual(result["source_repository_uri"], claims[ROOT + "12"])
        self.assertEqual(result["source_repository_digest_claimed"], claims[ROOT + "13"])
        self.assertEqual(result["source_repository_ref"], claims[ROOT + "14"])
        self.assertEqual(result["run_invocation_uri"], claims[ROOT + "21"])
        self.assertNotEqual(result["build_signer_uri"], result["workflow_ref"])
        self.assertNotEqual(result["build_signer_digest"], result["workflow_commit"])
        self.assertNotEqual(result["source_repository_digest_claimed"], result["workflow_commit"])

    def test_legacy_github_oids_are_source_repository_claims(self):
        claims = {
            ROOT + "2": "push",
            ROOT + "3": "legacy-source-digest",
            ROOT + "4": "Publish",
            ROOT + "5": "owner/repository",
            ROOT + "6": "refs/tags/v1.0",
        }

        result = normalize_fulcio_claims(claims)

        self.assertEqual(result["build_trigger"], "push")
        self.assertEqual(result["source_repository_digest_claimed"], "legacy-source-digest")
        self.assertEqual(result["source_repository_ref"], "refs/tags/v1.0")
        self.assertEqual(result["legacy_github_workflow_name"], "Publish")
        self.assertEqual(result["legacy_github_workflow_repository"], "owner/repository")
        self.assertIsNone(result["workflow_ref"])
        self.assertIsNone(result["workflow_commit"])
        self.assertIsNone(result["build_signer_uri"])
        self.assertIsNone(result["build_signer_digest"])


if __name__ == "__main__":
    unittest.main()
