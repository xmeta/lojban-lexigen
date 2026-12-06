"""Actual operation-bound G0 metadata admission; no real assets."""
import base64
import copy
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ENTRY=Path(__file__).absolute().with_name('product_g0_input_preflight_v3.py')
raw=ENTRY.read_bytes()
if hashlib.sha256(raw).hexdigest()!='8fa11bcef31b0e3072e1e9bb0ee4ae1e701964953118b1926b5076837ee63bab':
    raise ValueError('test source pin')
M=types.ModuleType('_fixed_g0_input_preflight');M.__file__=str(ENTRY)
exec(compile(raw,M.__file__,'exec',dont_inherit=True),M.__dict__)


def readonly():
    s=ExitStack()
    for owner,name in ((subprocess,'Popen'),(socket,'socket'),(sqlite3,'connect')):
        s.enter_context(patch.object(owner,name,side_effect=AssertionError('operational access')))
    return s


def args(operation='resolve'):
    p=M.canonical(M.request(operation,'a'*64,*(['b'*64,'c'*64] if operation in M.MUTATIONS else [])))
    return dict(request_bytes=p,request_pin=M.sha(p))


def dictionary_fixture():
    # External-claim LABEL on invented metadata only, not an actual rights claim.
    c=M.load()[M.COMMON];source=dict(source_id='constructed-claim-fixture',language='ja',
        revision='fixture-only',snapshot_sha256=M.sha(b'not a corpus'),source_row_count=4)
    producers={arm:dict(identity='fixture-'+arm,revision=str(i+1)*40) for i,arm in enumerate(c.ARMS)}
    artifacts={arm:M.sha(arm.encode()) for arm in c.ARMS}
    rights=dict(schema=1,purpose=c.PURPOSE,source=source,issuer='fixture-issuer',evidence_kind='external-claim',
        fields=[dict(field=f,purpose=c.PURPOSE,decision='allow',privacy_review='cleared',evidence_sha256=M.sha(f.encode())) for f in c.FIELDS])
    env=dict(schema=1,purpose=c.PURPOSE,source=source,rights_receipt_sha256=M.sha(M.canonical(rights)),
        evidence_kind='external-claim',projection_stage='raw-import',
        projections=[dict(arm=a,producer_identity=producers[a]['identity'],producer_revision=producers[a]['revision'],
            artifact_sha256=artifacts[a],source=source,rights_receipt_sha256=M.sha(M.canonical(rights)),
            projection_stage='raw-import',fields=list(c.FIELDS)) for a in c.ARMS])
    pins=dict(schema=1,purpose=c.PURPOSE,rights_sha256=M.sha(M.canonical(rights)),envelope_sha256=M.sha(M.canonical(env)),
        expected_source=source,expected_producers=producers,expected_artifacts=artifacts,expected_issuer='fixture-issuer',
        expected_evidence_kind='external-claim',expected_stage='raw-import')
    return pins,rights,env


def repin_claim(p,r,e):
    rb=M.canonical(r);rp=M.sha(rb)
    e['rights_receipt_sha256']=rp
    for row in e['projections']:row['rights_receipt_sha256']=rp
    eb=M.canonical(e);p.update(rights_sha256=rp,envelope_sha256=M.sha(eb))
    pb=M.canonical(p)
    return dict(pins_bytes=pb,pins_sha256=M.sha(pb),rights_bytes=rb,envelope_bytes=eb)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a=args()
        with readonly():cls.manifest=M.build(**cls.a)

    def test_actual_generation_bekko_lineage(self):
        with readonly():
            out=M.validate(**self.a,manifest_bytes=self.manifest,manifest_pin=M.sha(self.manifest))
        self.assertEqual(out['status'],'BLOCKED')
        self.assertTrue(out['generation_metadata_consistent'])
        self.assertTrue(out['embedding_known_root_metadata_consistent'])
        self.assertTrue(out['dictionary_synthetic_lineage_consistent'])
        self.assertIs(out['embedding_complete_metadata_consistent'],False)
        for k,v in M.FLAGS.items():self.assertIs(out[k],v)
        d=json.loads(self.manifest)
        self.assertEqual(len(d['gates']),8)
        self.assertEqual(d['generation']['selected_wheel_metadata_count'],34)
        self.assertEqual(d['generation']['marker_checks'],706)
        self.assertEqual(d['generation']['active_version_checks'],43)
        self.assertEqual(d['embedding']['selected_wheel_metadata_count'],25)
        self.assertEqual(d['embedding']['marker_checks'],339)
        self.assertEqual(d['embedding']['active_version_checks'],25)
        self.assertEqual(d['embedding']['missing_roots'],['onnxruntime'])
        self.assertEqual(d['embedding']['unreachable'],[])
        self.assertEqual(d['embedding']['dependency_receipt_sha256'],'c97b02f63e58e85f25884ce59be17e5a4c1fde6d39d2f886d8a2040a5427abf2')
        self.assertEqual(d['embedding']['target_sha256'],'52b65a55cc2db41d866528ba6c49eabe71b1c21163cf1c4aa9d1c7b4ef9e3968')
        self.assertEqual(len(d['dictionary']['retained_fields']),4)
        self.assertEqual(len(d['dictionary']['comparison_only_fields']),9)
        self.assertEqual(d['dictionary']['source_id'],'constructed-public-lineage-v2')
        self.assertEqual(d['dictionary']['count_only'],2)
        for role in ('generation','embedding'):
            for k in ('actual_artifact_verified','execution_permission','redistribution_permission','actual_rights_authenticated'):
                self.assertIs(d[role][k],False)
        print('fixed G0 manifest census:',len(d['gates']),d['generation']['selected_wheel_metadata_count'],d['embedding']['selected_wheel_metadata_count'])

    def test_actual_operation_binding(self):
        a=args('adopt')
        with readonly():
            m=M.build(**a)
            out=M.validate(**a,manifest_bytes=m,manifest_pin=M.sha(m))
        self.assertEqual(out['operation'],'adopt')
        d=json.loads(m)
        self.assertEqual(d['request']['packet_sha256'],'b'*64)
        self.assertEqual(d['request']['approval_sha256'],'c'*64)
        for change in (dict(operation='edit'),dict(packet_sha256='d'*64),dict(approval_sha256='e'*64)):
            req=dict(d['request'],**change);rb=M.canonical(req)
            with readonly(),self.assertRaisesRegex(ValueError,'exact recomputed'):
                M.validate(request_bytes=rb,request_pin=M.sha(rb),manifest_bytes=m,manifest_pin=M.sha(m))

    def test_repin_semantic_mutations(self):
        for mutate in (lambda d:d['embedding'].update(missing_roots=[]),
            lambda d:d['embedding'].update(selected_wheel_metadata_count=24),
            lambda d:d['generation'].update(execution_permission=True),
            lambda d:d['dictionary']['comparison_only_fields'].append('unknown'),
            lambda d:d['dictionary'].update(joint_receipt_sha256='f'*64),
            lambda d:d.update(production_authorized=True),
            lambda d:d['gates'].pop('project_license')):
            d=json.loads(self.manifest);mutate(d);raw=M.canonical(d)
            with self.subTest(mutate=mutate),readonly(),self.assertRaisesRegex(ValueError,'exact recomputed'):
                M.validate(**self.a,manifest_bytes=raw,manifest_pin=M.sha(raw))

    def test_bad_request_and_json(self):
        req=json.loads(self.a['request_bytes'])
        for d in (dict(req,offline_required=False),dict(req,offline_required=1),
                  dict(req,evidence_kind='external-claim'),dict(req,operation='adopt'),
                  dict(req,db_path='arbitrary'),dict(req,schema=True),dict(req,request_sha256='0'*64)):
            raw=M.canonical(d)
            with patch.object(M,'load',side_effect=AssertionError('loaded invalid request')),self.assertRaises(ValueError):
                M.build(raw,M.sha(raw))
        for raw in (self.a['request_bytes']+b' ',b'{"schema":3,'+self.a['request_bytes'][1:],
                    self.a['request_bytes'].replace(b'"schema":3',b'"schema":NaN')):
            with self.assertRaises(ValueError):M.build(raw,M.sha(raw))

    def test_dictionary_claim_metadata_only(self):
        p,r,e=dictionary_fixture()
        a=repin_claim(p,r,e)
        with readonly():out=M.screen_dictionary_claim(**a)
        self.assertTrue(out['comparison_metadata_claim_consistent'])
        self.assertEqual(out['status'],'BLOCKED')
        self.assertFalse(out['comparison_authorized'])
        self.assertFalse(out['product_import_authorized'])
        self.assertFalse(out['product_use_rights_authenticated'])
        self.assertFalse(out['source_bytes_verified'])
        for k,v in M.FLAGS.items():self.assertIs(out[k],v)
        for mutate in (lambda p,r,e:r['fields'].pop(),lambda p,r,e:r['fields'][0].update(decision='unknown'),
                       lambda p,r,e:e['projections'][0].update(fields=['definition']),
                       lambda p,r,e:r.update(product_use_authorized=True),
                       lambda p,r,e:p.update(expected_source=dict(p['expected_source'],snapshot_sha256='a'*64)),
                       lambda p,r,e:p.update(expected_evidence_kind='synthetic')):
            p,r,e=copy.deepcopy(dictionary_fixture());mutate(p,r,e)
            with readonly(),self.assertRaises(ValueError):M.screen_dictionary_claim(**repin_claim(p,r,e))

    def test_actual_cli_both_denial_modes(self):
        def invoke(flag,raw,pin=None):
            return subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),flag,pin or M.sha(raw)],
                input=raw,capture_output=True,timeout=60)
        p=invoke('--request-sha256',self.a['request_bytes'])
        self.assertEqual(p.returncode,2,p.stderr)
        out=json.loads(p.stdout);self.assertEqual(out['manifest_pin'],M.sha(self.manifest))
        self.assertEqual(out['status'],'BLOCKED')
        a=repin_claim(*dictionary_fixture());enc=lambda b:base64.b64encode(b).decode('ascii')
        doc=dict(pins=enc(a['pins_bytes']),pins_sha256=a['pins_sha256'],rights=enc(a['rights_bytes']),envelope=enc(a['envelope_bytes']))
        p=invoke('--dictionary-claim-sha256',M.canonical(doc));self.assertEqual(p.returncode,2,p.stderr)
        self.assertFalse(json.loads(p.stdout)['product_import_authorized'])
        p=invoke('--dictionary-claim-sha256',M.canonical(dict(doc,dictionary_path='arbitrary')))
        self.assertEqual(p.returncode,1);self.assertEqual(json.loads(p.stdout)['status'],'REJECTED')
        p=invoke('--request-sha256',self.a['request_bytes'],'b'*64)
        self.assertEqual(p.returncode,1)

    def test_all_direct_sources_pinned_before_execution(self):
        for damaged in M.PINS:
            with tempfile.TemporaryDirectory(prefix='fixed-g0-input-tamper-') as td:
                root=Path(td).resolve();(root/'tools').mkdir()
                for n in M.PINS:(root/n).write_bytes(M.capture(n) if n!=damaged else b'raise AssertionError("unverified source")\n')
                with patch.object(M,'ROOT',root),patch('builtins.compile',side_effect=AssertionError('compiled')) as comp:
                    with self.assertRaisesRegex(ValueError,'source pin'):M.load()
                    comp.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
