"""Actual G0 and common-snapshot metadata verification; no dictionary bytes."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/product_external_dictionary_claim_intake_v1.py'
M=types.ModuleType('_test_dictionary_intake');M.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec',dont_inherit=True),M.__dict__)
C=M.canonical;H=M.sha
FIELDS=['definition_id','word','word_type','definition','notes','score','gloss_keywords','place_keywords',
    'etymology','jargon','selmaho','rafsi','experimental_rafsi']
PURPOSE='local-common-snapshot-comparison-counts-only'
def commit(text):return H(text.encode())
def manifest(operation='adopt'):
    _,g=M.load()
    request=g.request(operation,commit('request'),commit('packet'),commit('approval'))
    raw=C(request);return request,json.loads(g.build(raw,H(raw)))
def seal_comparison(d):
    c=d['comparison'];c['pins']['rights_sha256']=H(C(c['rights']))
    c['envelope']['rights_receipt_sha256']=c['pins']['rights_sha256']
    for p in c['envelope']['projections']:p['rights_receipt_sha256']=c['pins']['rights_sha256']
    c['pins']['envelope_sha256']=H(C(c['envelope']))
def pins(d):
    return tuple(H(C(x)) for x in (d['g0_request'],d['g0_manifest'],d['comparison']['pins'],d['product_selection']))
def seal(d):
    sp=H(C(d['product_selection']))
    for row in d['product_claims'].values():row['selection_sha256']=sp
    d['binding_sha256']=M.binding(*pins(d),{k:H(C(v)) for k,v in d['product_claims'].items()})
    return d
def fixture(request=None,preflight=None):
    if request is None:request,preflight=manifest()
    source=dict(source_id='unverified-test-source',language='ja',revision='unverified-test-revision',
        snapshot_sha256=commit('unverified-original-metadata-only'),source_row_count=6)
    producers=dict(lexigen=dict(identity='unverified-lexigen-test',revision='1'*40),
        jbotci=dict(identity='unverified-jbotci-test',revision='2'*40))
    artifacts={k:commit('unverified-comparison-'+k) for k in producers};issuer='unverified-test-issuer'
    rights=dict(schema=1,purpose=PURPOSE,source=source,issuer=issuer,evidence_kind='external-claim',
        fields=[dict(field=f,purpose=PURPOSE,decision='allow',privacy_review='cleared',evidence_sha256=commit('compare-'+f)) for f in FIELDS])
    rp=H(C(rights))
    projections=[dict(arm=k,producer_identity=v['identity'],producer_revision=v['revision'],
        artifact_sha256=artifacts[k],source=source,rights_receipt_sha256=rp,
        projection_stage='selected-definition',fields=FIELDS.copy()) for k,v in producers.items()]
    envelope=dict(schema=1,purpose=PURPOSE,source=source,rights_receipt_sha256=rp,
        evidence_kind='external-claim',projection_stage='selected-definition',projections=projections)
    p=dict(schema=1,purpose=PURPOSE,rights_sha256=rp,envelope_sha256=H(C(envelope)),expected_source=source,
        expected_producers=producers,expected_artifacts=artifacts,expected_issuer=issuer,
        expected_evidence_kind='external-claim',expected_stage='selected-definition')
    selection=dict(schema=1,scope=M.SELECTION_SCOPE,evidence_kind='external-claim',source=source,
        producer=producers['lexigen'],projection_stage='selected-definition',comparison_artifact_sha256=artifacts['lexigen'],
        retained_fields=FIELDS[:4],comparison_only_fields_excluded=FIELDS[4:],
        contributor_fields_excluded=['user','user.username','user.realname','unknown_fields'],
        normalized_artifact_sha256=commit('unverified-product-artifact'),normalization_receipt_sha256=commit('unverified-normalization'))
    sp=H(C(selection));claims={}
    for field in FIELDS[:4]:
        for purpose in M.PURPOSES:
            key=field+'|'+purpose
            claims[key]=dict(schema=1,evidence_kind='external-claim',selection_sha256=sp,source=source,field=field,
                purpose=purpose,claimant=issuer,decision='allow' if purpose==M.PURPOSES[0] else 'unknown',
                privacy_review='cleared' if purpose==M.PURPOSES[0] else 'unknown',evidence_sha256=commit(key))
    return seal(dict(schema=1,scope=M.SCOPE,g0_request=request,g0_manifest=preflight,
        comparison=dict(pins=p,rights=rights,envelope=envelope),product_selection=selection,product_claims=claims))
def intake(d,expected=None):
    raw=C(d);return M.intake(raw,H(raw),*(pins(d) if expected is None else expected))
def cli(d,expected=None,extra=()):
    raw=C(d);args=[H(raw),*(pins(d) if expected is None else expected)]
    names=('bundle-sha256','expected-request-sha256','expected-manifest-sha256','expected-comparison-sha256','expected-selection-sha256')
    argv=[z for k,v in zip(names,args) for z in ('--'+k,v)]
    p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*argv,*extra],input=raw,capture_output=True,cwd=ROOT,timeout=120)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,json.loads(p.stdout)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.d=fixture()
    def denial(self,out):
        self.assertEqual(out['status'],'BLOCKED')
        for k,v in M.FLAGS.items():self.assertIs(out[k],v,k)
        self.assertEqual((out['comparison_field_count'],out['retained_field_count'],out['comparison_only_field_count'],out['product_claim_count']),(13,4,9,8))
        self.assertTrue(out['comparison_metadata_claim_consistent']);self.assertTrue(out['product_claim_metadata_consistent'])
        self.assertFalse(out['external_normalization_lineage_authenticated'])
    def test_actual_api_cli(self):
        self.denial(intake(self.d))
        rc,out=cli(self.d);self.assertEqual(rc,2);self.denial(out)
        self.assertEqual(out['operation'],'adopt');self.assertEqual(out['g0_request_sha256'],pins(self.d)[0])
        self.assertEqual(out['g0_manifest_sha256'],pins(self.d)[1])
        print('comparison 13 fields; retained 4; excluded 9; product claims 8; no rights',flush=True)
    def test_claim_labels_never_authorize(self):
        d=copy.deepcopy(self.d)
        for x in d['product_claims'].values():x.update(decision='allow',privacy_review='cleared')
        self.denial(intake(seal(d)))
        d=copy.deepcopy(self.d)
        for x in d['product_claims'].values():x.update(decision='deny',privacy_review='not-cleared')
        self.denial(intake(seal(d)))
    def test_resealed_product_content(self):
        key=next(iter(self.d['product_claims']))
        for field,value in (('field','notes'),('purpose',PURPOSE),('claimant','other'),('privacy_review','unknown'),
            ('source',dict(self.d['product_selection']['source'],source_id='wrong')),('decision','verified')):
            with self.subTest(field=field):
                d=copy.deepcopy(self.d);d['product_claims'][key][field]=value
                with self.assertRaises(ValueError):intake(seal(d))
        for field,value in (('retained_fields',FIELDS[:4]+['notes']),('comparison_only_fields_excluded',FIELDS[5:]),
            ('contributor_fields_excluded',[]),('comparison_artifact_sha256',commit('wrong')),('projection_stage','raw-import'),
            ('producer',dict(identity='wrong',revision='1'*40))):
            with self.subTest(selection=field):
                d=copy.deepcopy(self.d);d['product_selection'][field]=value
                with self.assertRaises(ValueError):intake(seal(d))
        d=copy.deepcopy(self.d);d['product_claims'].pop(key)
        with self.assertRaises(ValueError):intake(seal(d))
    def test_resealed_comparison_content(self):
        d=copy.deepcopy(self.d);d['comparison']['rights']['fields'][0]['decision']='unknown'
        seal_comparison(d)
        with self.assertRaises(ValueError):intake(seal(d))
        d=copy.deepcopy(self.d);d['comparison']['envelope']['projections'][0]['fields']=['word']
        seal_comparison(d)
        with self.assertRaises(ValueError):intake(seal(d))
    def test_operation_manifest_and_strict_pins(self):
        for i in range(4):
            p=list(pins(self.d));p[i]=commit('other'+str(i))
            with self.assertRaises(ValueError):intake(self.d,p)
        d=copy.deepcopy(self.d);d['g0_request']['operation']='revoke'
        with self.assertRaises(ValueError):intake(seal(d))
        d=copy.deepcopy(self.d);d['g0_manifest']['dictionary']['retained_fields'].append('notes')
        with self.assertRaises(ValueError):intake(seal(d))
        d=copy.deepcopy(self.d);d['binding_sha256']=commit('wrong')
        with self.assertRaises(ValueError):intake(d)
        d=copy.deepcopy(self.d);d['production_authorized']=True
        rc,out=cli(d);self.assertEqual(rc,1);self.assertEqual(out['status'],'REJECTED')
        raw=C(self.d);bad=raw[:-1]+b',"schema":1}'
        with self.assertRaises(ValueError):M.intake(bad,H(bad),*pins(self.d))
        rc,out=cli(self.d,extra=('--expected-selection-sha256',pins(self.d)[-1]))
        self.assertEqual(rc,1);self.assertEqual(out['status'],'REJECTED')
if __name__=='__main__':unittest.main(verbosity=2)
