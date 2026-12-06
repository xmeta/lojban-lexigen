"""Offline tests; only synthetic metadata and fixed public JSON evidence."""
import copy
import unittest
from pathlib import Path
from unittest.mock import patch

import g0_pep658_dependency_evidence as m


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / m.SOURCE_PATH
EVIDENCE = ROOT / 'docs/evidence/g0-pep658-dependency-declarations-20261206.json'


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Optional exact public source copy for stale local workspace only.
        source = SOURCE if SOURCE.is_file() else ROOT / '.g0-pep658-public-provenance-20261206.json'
        cls.source_raw = source.read_bytes()
        cls.raw = EVIDENCE.read_bytes()
        cls.pins = m.pins_from_source(cls.source_raw)
        cls.document = m.strict_json(cls.raw)

    def test_fixed_evidence(self):
        with patch.object(m, 'build_opener', side_effect=AssertionError('network forbidden')):
            census = m.verify(self.raw,self.source_raw)
        self.assertEqual(len(census['unconditional_edges']),41)
        self.assertEqual(len(census['conditional_or_direct_reference_edges']),703)
        self.assertEqual(census['unconditional_missing_names'],[])

    def test_source_bytes(self):
        with self.assertRaises(ValueError): m.verify(self.raw,self.source_raw+b' ')

    def test_evidence_bytes(self):
        with self.assertRaises(ValueError): m.verify(self.raw+b' ',self.source_raw)

    def test_no_duplicate_json_keys(self):
        with self.assertRaises(ValueError): m.strict_json(b'{"x":1,"x":2}')

    def test_nonfinite_json(self):
        with self.assertRaises(ValueError): m.strict_json(b'{"x":NaN}')

    def test_no_rights_promotion(self):
        for key in m.ACCEPTANCE_KEYS:
            with self.subTest(key=key):
                d=copy.deepcopy(self.document); d['acceptance'][key]=True
                with self.assertRaises(ValueError): m.validate_document(d,self.pins)

    def test_false_not_integer(self):
        d=copy.deepcopy(self.document); d['acceptance']['execution_permission']=0
        with self.assertRaises(ValueError): m.validate_document(d,self.pins)

    def test_count_not_boolean(self):
        d=copy.deepcopy(self.document); d['rows'][0]['metadata_bytes']=True
        with self.assertRaises(ValueError): m.validate_document(d,self.pins)

    def test_missing_candidate(self):
        d=copy.deepcopy(self.document); d['rows'].pop()
        with self.assertRaises(ValueError): m.validate_document(d,self.pins)

    def test_swapped_candidate(self):
        d=copy.deepcopy(self.document); d['rows'][0],d['rows'][1]=d['rows'][1],d['rows'][0]
        with self.assertRaises(ValueError): m.validate_document(d,self.pins)

    def test_no_payload_url(self):
        p=copy.deepcopy(self.pins); p['rows'][0]['metadata_url']=p['rows'][0]['metadata_url'].removesuffix('.metadata')
        with self.assertRaises(ValueError): m.validate_pins(p)

    def test_no_unapproved_metadata_host(self):
        p=copy.deepcopy(self.pins); p['rows'][0]['metadata_url']=p['rows'][0]['metadata_url'].replace('files.pythonhosted.org','example.org')
        with self.assertRaises(ValueError): m.validate_pins(p)

    def test_no_redirect(self):
        with self.assertRaises(ValueError): m.NoRedirect().redirect_request(None,None,302,'',{},'https://example.org/')

    def test_sidecar_digest_and_name(self):
        raw=b'Metadata-Version: 2.4\nName: sample-pkg\nVersion: 1.0\nRequires-Python: >=3.10\nRequires-Dist: absent>=1\nRequires-Dist: other; extra == "dev"\n\nDescription\n'
        pin={'name':'sample_pkg','version':'1.0','metadata_sha256':m.sha(raw)}
        row=m.extract_metadata(raw,pin)
        self.assertEqual(row['requires_python'],'>=3.10')
        census=m.edge_census([row]); self.assertEqual(census['unconditional_missing_names'],['absent'])
        self.assertEqual(census['conditional_or_reference_missing_names'],['other'])
        with self.assertRaises(ValueError): m.extract_metadata(raw+b' ',pin)
        with self.assertRaises(ValueError): m.extract_metadata(raw,{**pin,'name':'wrong'})

    def test_payload_magic(self):
        raw=b'PK\x03\x04'; pin={'metadata_sha256':m.sha(raw)}
        with self.assertRaises(ValueError): m.extract_metadata(raw,pin)

    def test_census_mutation(self):
        d=copy.deepcopy(self.document); d['census']['unconditional_edges'].pop()
        with self.assertRaises(ValueError): m.validate_document(d,self.pins)

    def test_census_boolean_substitution(self):
        d=copy.deepcopy(self.document); d['census']['unconditional_edges'][0]['in_candidate_lock']=1
        with self.assertRaises(ValueError): m.validate_document(d,self.pins)

    def test_no_unknown_schema_keys(self):
        d=copy.deepcopy(self.document); d['selected_runtime_closure']='verified'
        with self.assertRaises(ValueError): m.validate_document(d,self.pins)


if __name__ == '__main__': unittest.main()
