"""Offline tests for fixed candidate metadata only; no runtime admission."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/g0_onnx_candidate_metadata_delta_v1.py'
raw=ENTRY.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='f9c05c09db43401dfaec706306c2e6964b16f155e9dc79004b03fae989f9ecb7'
v=types.ModuleType('_fixed_onnx_candidate_delta');v.__file__=str(ENTRY)
exec(compile(raw,str(ENTRY),'exec',dont_inherit=True),v.__dict__)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=v.capture(v.EVIDENCE);cls.doc=json.loads(cls.raw)
        k=types.ModuleType('_known');k.__file__=str(ROOT/v.KNOWN)
        exec(compile(v.capture(v.KNOWN),k.__file__,'exec',dont_inherit=True),k.__dict__)
        p,cls.s=k.load();args=k.construct(cls.s);k.checked(p,args,args)
        cls.env=k.ENV;cls.nodes,_,_=cls.s.base.load_fixed()
        cls.selected={n['name'] for n in cls.s.base.parse(args['receipt_bytes'])['nodes']}

    def test_real_prior_and_two_candidates(self):
        r=v.validate(evidence_bytes=self.raw,evidence_sha256=v.sha(self.raw))
        self.assertEqual((r['status'],r['admission']),('BLOCKED_CANDIDATE_METADATA_ONLY','DENIED'))
        self.assertEqual((r['fixed_lock_count'],r['known_root_selected_count'],r['candidate_count']),(35,25,2))
        self.assertEqual(r['wheel_size_difference_bytes'],4019223)
        for x in r['candidates']:
            self.assertEqual(x['missing_fixed_direct_dependencies'],['flatbuffers','protobuf'])
            self.assertEqual(x['compatible_fixed_selected_dependencies'],['numpy','packaging'])
            self.assertEqual(x['inactive_direct_dependencies'],['ml-dtypes','sympy'])
            self.assertEqual(x['minimum_additional_candidate_count'],3)
            self.assertIsNone(x['full_transitive_candidate_count'])
        for k,f in v.FLAGS.items():self.assertIs(r[k],f)

    def test_fixed_identity_rejects_resealed_evidence(self):
        d=copy.deepcopy(self.doc);d['rows'][0]['execution_authorized']=True
        b=v.canonical(d)
        with self.assertRaises(ValueError):v.validate(evidence_bytes=b,evidence_sha256=v.sha(b))
        with self.assertRaises(ValueError):v.validate(evidence_bytes=self.raw,evidence_sha256='1'*64)

    def test_sidecar_and_projection_mutations(self):
        for field,value in [('metadata_base64','AAAA'),('requires_dist',[]),('requires_python','>=3.15'),
            ('wheel_sha256','1'*64),('wheel_url','https://example.invalid/wheel'),('actual_wheel_downloaded',True),
            ('redistribution_authorized',True)]:
            with self.subTest(field=field):
                d=copy.deepcopy(self.doc['rows'][0]);d[field]=value
                with self.assertRaises(ValueError):v.candidate(d,self.s,self.env,self.nodes,self.selected)

    def test_incompatible_fixed_version_and_missing_selected(self):
        n=copy.deepcopy(self.nodes);n['numpy']['version']='1.20.0'
        with self.assertRaises(ValueError):v.candidate(self.doc['rows'][0],self.s,self.env,n,self.selected)
        with self.assertRaises(ValueError):v.candidate(self.doc['rows'][0],self.s,self.env,self.nodes,self.selected-{'packaging'})

    def test_cli_denial_and_argument_rejection(self):
        for args,code,status in [([],2,'BLOCKED_CANDIDATE_METADATA_ONLY'),(['arbitrary.json'],1,'REJECTED')]:
            p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*args],capture_output=True,check=False)
            self.assertEqual(p.returncode,code,p.stderr)
            r=json.loads(p.stdout);self.assertEqual(r['status'],status)
            self.assertEqual(r['admission'],'DENIED')
            for k,f in v.FLAGS.items():self.assertIs(r[k],f)

if __name__=='__main__':unittest.main(verbosity=2)
