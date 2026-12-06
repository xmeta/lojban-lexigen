"""Independent synthetic mutations of public Torch metadata evidence."""
import copy
import unittest
import verify_g0_torch_rc_public_metadata as v

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = v.read_pinned(v.ROOT, v.EVIDENCE, v.RAW)
        cls.projection = v.read_pinned(v.ROOT, v.PROJECTION, v.PROJECTION_PIN, lf=True)
        cls.prior = v.read_pinned(v.ROOT, v.PRIOR, v.PRIOR_PIN, lf=True)

    def mutation(self, change):
        doc = copy.deepcopy(self.doc)
        change(doc)
        with self.assertRaises(ValueError):
            v.semantic(doc, self.projection, self.prior)

    def test_positive(self):
        self.assertEqual(v.verify()["publisher_checksum_matches"], 2)
        self.assertFalse(v.verify()["actual_build_source_verified"])

    def test_duplicate_key(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            v.parse(b'{"a":1,"a":2}')

    def test_nonfinite(self):
        with self.assertRaisesRegex(ValueError, "non-finite"):
            v.parse(b'{"a":NaN}')

    def test_bool_version(self):
        self.mutation(lambda d: d.update(schema_version=True))

    def test_lock_digest(self):
        self.mutation(lambda d: d["lock"].update(sha256="a"*64))

    def test_wrong_run(self):
        self.mutation(lambda d: d["rc_run"].update(id=1))

    def test_wrong_head(self):
        self.mutation(lambda d: d["rc_run"].update(head_sha="0"*40))

    def test_wrong_job(self):
        self.mutation(lambda d: d["rc_run"]["selected_jobs"][0].update(id=1))

    def test_job_step_claim(self):
        self.mutation(lambda d: d["rc_run"]["selected_jobs"][2].update(returned_step_count=1))

    def test_all_pages_claim(self):
        self.mutation(lambda d: d["rc_run"].update(all_job_pages_verified=True))

    def test_recipe_pin(self):
        self.mutation(lambda d: d["source_pins"][0].update(sha256="a"*64))

    def test_head_url(self):
        self.mutation(lambda d: d["head_observations"][1].update(url=d["head_observations"][2]["url"]))

    def test_body_read(self):
        self.mutation(lambda d: d["head_observations"][1].update(body_read=True))

    def test_redirect(self):
        self.mutation(lambda d: d["head_observations"][0].update(redirect_followed=True))

    def test_content_size(self):
        self.mutation(lambda d: d["head_observations"][0].update(content_length=1))

    def test_checksum(self):
        self.mutation(lambda d: d["head_observations"][1].update(publisher_checksum_sha256="a"*64))

    def test_r2_checksum_inference(self):
        self.mutation(lambda d: d["head_observations"][0].update(publisher_checksum_sha256=v.DIGEST))

    def test_rc_time(self):
        self.mutation(lambda d: d["head_observations"][1].update(last_modified="Fri, 20 Mar 2026 04:25:21 GMT"))

    def test_etag_as_sha(self):
        self.mutation(lambda d: d["observed_association"].update(etag_is_sha256_proof=True))

    def test_step_success_inference(self):
        self.mutation(lambda d: d["observed_association"].update(rc_upload_step_success_verified=True))

    def test_actual_build_promotion(self):
        self.mutation(lambda d: d["formal"].update(actual_build_source_verified=True))

    def test_payload_promotion(self):
        self.mutation(lambda d: d["observed_association"].update(actual_payload_digest_verified=True))

    def test_rights_promotion(self):
        for key in ("execution_authorized", "redistribution_authorized"):
            with self.subTest(key=key):
                self.mutation(lambda d: d["formal"].update({key: True}))

    def test_gate(self):
        self.mutation(lambda d: d["formal"].update(formal_g0_accepted=True))

    def test_numeric_false(self):
        self.mutation(lambda d: d["formal"].update(actual_archive_notice_verified=0))

    def test_unknown_nested(self):
        self.mutation(lambda d: d["head_observations"][0].update(verified_payload=True))

    def test_removed_limitations(self):
        self.mutation(lambda d: d.update(remaining=[]))

if __name__ == "__main__":
    unittest.main(verbosity=2)
