"""Actual joint proof and fixed prospective plan validators; metadata only."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/product_external_quality_plan_claim_intake_v1.py'
Q=types.ModuleType('_test_quality_claim');Q.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec',dont_inherit=True),Q.__dict__)
p=ROOT/'tools/test_product_joint_external_request_v1.py'
T=types.ModuleType('_fixed_test_joint_helpers');T.__file__=str(p)
raw=p.read_bytes()
assert Q.sha(raw)=='3f1e185c19eb5cb0ff5e6fd81f530559e0f20417bad355c2ad5096535b73c6f3'
exec(compile(raw,str(p),'exec',dont_inherit=True),T.__dict__)
C=Q.canonical;H=Q.sha
def h(s):return H(s.encode())
def seal(measurement,m):
    x=measurement;reg=x['registry'];man=x['manifest'];b=x['bundle'];base=x['baseline'];p=x['plan']
    man['commitments']['model_configuration_sha256']=H(m.canon(reg))
    base['registry_sha256']=H(m.canon(reg))
    for k in ('manifest','registry','baseline'):
        digest=H(m.canon(x[k]));p[k+'_sha256']=b[k+'_sha256']=digest
    b['plan_sha256']=H(m.canon(p))
def fixture(config):
    _,mods=Q.load();m,pre=mods[Q.PLAN],mods[Q.PRE]
    contract=json.loads(Q.capture(Q.CONTRACT))
    reg={'lexigen':H(C(config)),'comparison-arm':h('unverified configuration')}
    man=pre.Tests().fixture()
    man['commitments']['evaluation_contract_sha256']=Q.PINS[Q.PROTOCOL][1]
    # Opaque commitments only, not actual private case IDs or gold.
    b=dict(schema=1,scope=m.SCOPE,evidence_kind='external-claim',
        development_sha256=man['commitments']['development_commitment_sha256'],
        exposure_sha256=man['evidence']['development_exposure_audit']['sha256'],
        independent_registration_sha256=h('unverified plan registration'))
    base=dict(schema=1,scope='development baseline claim only',evidence_kind='external-claim',
        development_sha256=b['development_sha256'],dev_strata={k:16 for k in pre.STRATA},
        arms={a:dict(configuration_sha256=pin,result_sha256=h(a+'result'),environment_sha256=h(a+'environment'),
            status='completed-dev-claim') for a,pin in reg.items()})
    p=dict(schema=1,scope=m.SCOPE,evidence_kind='external-claim',seed=man['seed'],bootstrap_resamples=10000,
        query_batch_size=1,test_query_count=144,query_order_sha256=h('unverified order'),cold_starts=20,
        cold_includes_process_start=True,cold_includes_model_load=True,warm_passes=3,
        warmup_policy_sha256=h('unverified warmup'),index_build_repetitions=2,index_update_repetitions=2,
        independent_registration_sha256=b['independent_registration_sha256'],quality_gates=copy.deepcopy(contract['quality_gates']),
        arms={a:dict(configuration_sha256=pin,baseline_result_sha256=base['arms'][a]['result_sha256'],
            environment_sha256=base['arms'][a]['environment_sha256'],
            budgets={k:(1000 if k.endswith('_bytes_max') else 1.0)
                for k in contract['performance_thresholds'] if k.endswith('_max')}) for a,pin in reg.items()})
    for k in ('timed_stages','separate_measurements','reported_statistics','environment_fields'):
        p[k]=copy.deepcopy(contract['performance_measurement_protocol'][k])
    x=dict(bundle=b,manifest=man,registry=reg,baseline=base,plan=p);seal(x,m);return x

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rc,events=T.cli(['prepare-external'],b'\xe7\xbe\x8e\xe3\x81\x97\xe3\x81\x84\xe7\x94\xb7\xe6\x80\xa7\n'+
            '除外 s0 s1\n選択 melnau\n承認\n実行\n'.encode('utf8'))
        assert rc==2 and events[-1]['status']=='BLOCKED_REQUEST_PREPARED',events[-1]
        e=events[-1];proof=e['proof'];model,dictionary,dep=T.asset_bundles(proof)
        evidence=dict(schema=1,scope=T.J.SCOPE,proof=proof,model=model,dictionary=dictionary,dependency=dep)
        cls.pp=e['proof_sha256'];cls.cp=H(C(dictionary['comparison']['pins']));cls.sp=H(C(dictionary['product_selection']))
        r=C(evidence);joint=T.J.prepare(r,H(r),cls.pp,cls.cp,cls.sp);cls.jp=joint['request_sha256']
        config=Q.configuration(evidence);measurement=fixture(config)
        attachment=Q.corpus_attachment(config,measurement['manifest'])
        cls.d=json.loads(C(dict(schema=1,scope=Q.SCOPE,joint_evidence=evidence,configuration=config,
            measurement=measurement,corpus_attachment=attachment,binding_sha256=Q.binding(cls.jp,H(C(measurement)),H(C(config)),H(C(attachment))))))
    def args(self,d,jp=None):
        r=C(d);return r,H(r),self.pp,self.cp,self.sp,self.jp if jp is None else jp,H(C(d['measurement']))
    def reseal(self,d):
        _,mods=Q.load();seal(d['measurement'],mods[Q.PLAN])
        d['corpus_attachment']=Q.corpus_attachment(d['configuration'],d['measurement']['manifest'])
        d['binding_sha256']=Q.binding(self.jp,H(C(d['measurement'])),H(C(d['configuration'])),H(C(d['corpus_attachment'])))
        return d
    def test_actual_api_cli_and_no_authority(self):
        args=self.args(self.d);out=Q.intake(*args)
        self.assertEqual(out['status'],'BLOCKED');self.assertEqual(out['operation'],'adopt')
        self.assertEqual((out['development_groups'],out['test_groups'],out['strata'],out['bootstrap_resamples']),(96,144,6,10000))
        self.assertEqual((out['declared_cold_samples'],out['declared_warm_samples']),(20,432))
        for k,v in Q.FLAGS.items():self.assertIs(out[k],v,k)
        names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
            'expected-joint-request-sha256','expected-measurement-sha256')
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*[z for k,v in zip(names,args[1:]) for z in ('--'+k,v)]],
            input=args[0],cwd=ROOT,capture_output=True,timeout=180)
        self.assertEqual(p.stderr,b'');self.assertEqual(p.returncode,2);self.assertEqual(json.loads(p.stdout),out)
        print('actual preregistration/plan validators; 96/144 groups, 6 strata, 10000 resamples; zero formal measurements',flush=True)
    def test_resealed_formal_gate_mutations(self):
        for field,value in [('test_groups',143),('development_groups',95),('reviewer_count',1)]:
            d=copy.deepcopy(self.d);d['measurement']['manifest'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):Q.intake(*self.args(self.reseal(d)))
        for field,value in [('bootstrap_resamples',9999),('warm_passes',2),('cold_starts',19)]:
            d=copy.deepcopy(self.d);d['measurement']['plan'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):Q.intake(*self.args(self.reseal(d)))
        d=copy.deepcopy(self.d);d['measurement']['plan']['quality_gates']['existing_word_recall_at_5_min']=.90
        with self.assertRaises(ValueError):Q.intake(*self.args(self.reseal(d)))
        d=copy.deepcopy(self.d);d['measurement']['manifest']['gold_sense_ids']=[]
        with self.assertRaises(ValueError):Q.intake(*self.args(self.reseal(d)))
    def test_configuration_corpus_and_joint_binding(self):
        d=copy.deepcopy(self.d);d['measurement']['registry']['lexigen']=h('wrong profile')
        with self.assertRaisesRegex(ValueError,'registry binding'):Q.intake(*self.args(self.reseal(d)))
        d=copy.deepcopy(self.d);d['corpus_attachment']['normalized_dictionary_sha256']=h('wrong dictionary')
        with self.assertRaisesRegex(ValueError,'corpus attachment'):Q.intake(*self.args(d))
        d=copy.deepcopy(self.d);d['configuration']['roles']['generation']['profile']='qwen/4b'
        with self.assertRaisesRegex(ValueError,'configuration projection'):Q.intake(*self.args(d))
        d=copy.deepcopy(self.d);jp=h('wrong joint request');d['binding_sha256']=Q.binding(jp,H(C(d['measurement'])),H(C(d['configuration'])),H(C(d['corpus_attachment'])))
        with self.assertRaisesRegex(ValueError,'joint request denial/binding'):Q.intake(*self.args(d,jp))
if __name__=='__main__':unittest.main(verbosity=2)
