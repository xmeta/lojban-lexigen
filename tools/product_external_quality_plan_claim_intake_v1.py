"""Prospective quality plan claim bound to a joint operation and product config.

Actual fixed preregistration and measurement plan validators only. No test
or dev examples, benchmark, corpus, environment observation or approval.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/product_external_quality_plan_claim_intake_v1.py'
JOINT='tools/product_joint_external_request_v1.py'
PLAN='tools/g0_measurement_plan_preflight.py'
PRE='tools/preregistration_preflight.py'
PROTOCOL='docs/EVALUATION_PROTOCOL.md'
CONTRACT='docs/evidence/g0-performance-acceptance-contract-20261206.json'
V7='tools/run_product_synthetic_operation_boundary_v7.py'
V5='tools/run_product_managed_entry_v5.py'
PINS={
 JOINT:('23c0a76d1a4347bb4a126ea8e4092a2a1b1d4b7b','1402c760b1671df6e4933dabef361614df40d4df5fd578e2ed9efe32829c22ac'),
 PLAN:('38c76d4164038dee40b35ec54a2a1464d6bb81db','365b49f2bc469fbb8dbb83b26f4c07f5d0b4063ba34ad0306eab6c7e4f7950a2'),
 PRE:('adddff21e0f45918c19bf6a1a1ccaa22c6d06a9b','3320e0c432f3b08bdd0dc2848346f7e92269acc7c93e905c89a1e4aea5e9ae6e'),
 PROTOCOL:('ae45e8d7a15e2777f080ec990630d5af355e1236','17d2cd2ba10c8f6571d26e37f94d97598bce95a3a3a070cde05859d32f45b50e'),
 CONTRACT:('e4be53c1983bb8d207344cfdb0475ee39f8b06c5','023a68d87164e8ccfba0e6d602e7797d9dcf1eed551f122847102b61b9995474'),
 V7:('609dcca73509fd4cc89993a2976d67ec900749d9','90f78447315801eaecf78465c91cce0e82d6bb1c6deb5f91adc459d505592de9'),
 V5:('ff8f3ef6decd8cb549cc58c1ad8ec8828dccfc7a','e10f4efa9c3b730f0a4c235bcb0cfa63e0e79228b4839399cae13eb294432037')}
SCOPE='joint operation prospective external quality plan claim v1; denied'
CONFIG_SCOPE='prospective lexigen configuration commitment v1; metadata only'
LIMIT=2**20
LOCK=threading.RLock()
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    external_authorization_verified=False,independent_pin_origin_verified=False,registration_authenticated=False,
    baseline_payload_verified=False,query_order_verified=False,budgets_approved=False,actual_configuration_verified=False,
    actual_corpus_verified=False,independent_custody_verified=False,formal_quality_verified=False,
    formal_performance_measurements=0,test_data_accessed=False,test_data_created=False,service_invoked=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
MISSING=('independent_preregistration_authentication_absent','authorized_corpus_and_configuration_absent',
    'actual_dev_baseline_absent','independent_test_custody_and_commitment_opening_absent',
    'approved_performance_budgets_absent','formal_quality_and_performance_measurements_absent','g0_blocked')
ERRORS=(ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError)

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None and v!='0'*64
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,'duplicate JSON key');d[k]=v
    return d
def reject(_):raise ValueError('nonfinite')
def parse(raw,digest):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(digest) and sha(raw)==digest,'byte commitment')
    d=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(d) is dict and canonical(d)==raw,'canonical input')
    return d
def capture(name):
    require(name in PINS,'source census');p=ROOT/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(s)==ident(a)==ident(b)==ident(z) and s.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==s.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};mods={}
    for n in (JOINT,PLAN,PRE):
        m=types.ModuleType('_fixed_quality_'+Path(n).stem);m.__file__=str(ROOT/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source root');mods[n]=m
    require(mods[PLAN].PINS=={n:PINS[n] for n in (PRE,PROTOCOL,CONTRACT)},'plan source identity')
    return raw,mods
@contextmanager
def fixed_import(pre):
    # The unchanged plan source imports this exact name. Only the already
    # captured and compiled module is exposed; no sys.path modification or
    # caller-selected module. Trusted interpreter, not a hostile-host sandbox.
    name='preregistration_preflight'
    with LOCK:
        require(name not in sys.modules,'unexpected preloaded preregistration module')
        sys.modules[name]=pre
        try:yield
        finally:
            require(sys.modules.pop(name,None) is pre,'fixed module replaced')

def configuration(evidence):
    """Stable metadata projection excludes operation nonce/packet/approval."""
    model=evidence['model'];dep=evidence['dependency'];dictionary=evidence['dictionary']['product_selection']
    roles={}
    for role in ('generation','embedding'):
        s=model['roles'][role]['selection'];row=dep['roles'][role]
        roles[role]=dict(profile=s['profile'],selection_sha256=sha(canonical(s)),
            target_sha256=sha(canonical(row['target'])),external_receipt_sha256=sha(canonical(row['receipt'])))
    return dict(schema=1,scope=CONFIG_SCOPE,roles=roles,dictionary_selection_sha256=sha(canonical(dictionary)),
        declared_normalized_dictionary_sha256=dictionary['normalized_artifact_sha256'],
        declared_normalization_receipt_sha256=dictionary['normalization_receipt_sha256'],
        v7_source_sha256=PINS[V7][1],managed_v5_source_sha256=PINS[V5][1],offline_required=True)

def corpus_attachment(configuration,manifest):
    # The evaluation corpus manifest is NOT the normalized dictionary
    # artifact. Bind these two distinct, unverified claims without equating
    # their bytes or authenticating the declared relation.
    corpus=manifest['commitments']['corpus_sha256']
    require(pin(corpus) and corpus!=configuration['declared_normalized_dictionary_sha256'],'distinct corpus commitment')
    return dict(schema=1,evidence_kind='external-claim',corpus_manifest_sha256=corpus,
        dictionary_selection_sha256=configuration['dictionary_selection_sha256'],
        normalized_dictionary_sha256=configuration['declared_normalized_dictionary_sha256'])

def binding(joint_request_pin,measurement_pin,config_pin,corpus_pin):
    return sha(canonical(dict(scope=SCOPE,joint_request_sha256=joint_request_pin,
        measurement_bundle_sha256=measurement_pin,configuration_sha256=config_pin,corpus_attachment_sha256=corpus_pin)))

def intake(raw,bundle_pin,expected_proof_pin,expected_comparison_pin,expected_selection_pin,expected_joint_request_pin,
        expected_measurement_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','joint_evidence','configuration','measurement','corpus_attachment','binding_sha256'}
        and type(d['schema']) is int and d['schema']==1 and d['scope']==SCOPE,'schema')
    require(all(pin(x) for x in (expected_proof_pin,expected_comparison_pin,expected_selection_pin,
        expected_joint_request_pin,expected_measurement_pin)),'expected pins')
    data=d['joint_evidence'];config=configuration(data);cp=sha(canonical(config))
    require(canonical(d['configuration'])==canonical(config),'configuration projection')
    measurement=d['measurement']
    require(type(measurement) is dict and set(measurement)=={'bundle','manifest','registry','baseline','plan'},'measurement schema')
    require(sha(canonical(measurement))==expected_measurement_pin,'measurement commitment')
    attachment=corpus_attachment(config,measurement['manifest']);ap=sha(canonical(attachment))
    require(canonical(d['corpus_attachment'])==canonical(attachment),'corpus attachment')
    require(d['binding_sha256']==binding(expected_joint_request_pin,expected_measurement_pin,cp,ap),'operation plan binding')
    raw_sources,mods=load();j,m,pre=(mods[n] for n in (JOINT,PLAN,PRE))
    # A configuration digest is separate from the operation attachment. The
    # preregistered lexigen arm must match it exactly; the distinct corpus
    # manifest commitment is attached but never opened or authenticated.
    require(measurement['bundle']['evidence_kind']=='external-claim'
        and measurement['baseline']['evidence_kind']==measurement['plan']['evidence_kind']=='external-claim','external plan claim only')
    reg=measurement['registry'];man=measurement['manifest']
    require(type(reg) is dict and reg.get('lexigen')==cp and len(reg)>=2,'lexigen configuration registry binding')
    blobs={k:m.canon(v) for k,v in measurement.items()}
    with fixed_import(pre):
        # Actual old validators, not a replacement measurement algorithm.
        registered=pre.validate(man,PINS[PROTOCOL][1])
        checked=m.validate(bundle_raw=blobs['bundle'],bundle_sha256=sha(blobs['bundle']),manifest_raw=blobs['manifest'],
            registry_raw=blobs['registry'],baseline_raw=blobs['baseline'],plan_raw=blobs['plan'])
    require(registered['structure_valid'] is True and registered['test_groups']==144 and registered['development_groups']==96
        and all(registered[k] is False for k in ('freeze_allowed','test_data_accessed','test_data_created','independent_custody_verified',
            'commitment_opening_verified','evidence_existence_verified','rights_verified')),'preregistration denial')
    require(checked['metadata_consistent'] is True and checked['evidence_kind']=='external-claim'
        and checked['formal_performance_measurements']==checked['gold_set_count']==0
        and all(checked[k] is False for k in ('baseline_payload_verified','registration_authenticated','query_order_verified',
            'budgets_approved','test_data_accessed','freeze','freeze_allowed','formal_gate','formal_g0_accepted')),'plan denial')
    evidence=canonical(data);joint=j.prepare(evidence,sha(evidence),expected_proof_pin,expected_comparison_pin,expected_selection_pin,cli=cli)
    require(joint['status']=='BLOCKED' and joint['request_sha256']==expected_joint_request_pin
        and all(joint[k] is v for k,v in j.FLAGS.items()),'joint request denial/binding')
    require({n:capture(n) for n in PINS}==raw_sources,'source changed')
    return dict(scope=SCOPE,status='BLOCKED',bundle_sha256=bundle_pin,joint_request_sha256=expected_joint_request_pin,
        measurement_bundle_sha256=expected_measurement_pin,configuration_sha256=cp,corpus_attachment_sha256=ap,operation=joint['operation'],
        prospective_plan_metadata_consistent=True,external_configuration_commitment_consistent=True,
        development_groups=96,test_groups=144,strata=6,bootstrap_resamples=10000,
        declared_cold_samples=checked['declared_cold_samples'],declared_warm_samples=checked['declared_warm_samples'],
        measurement_plan_sha256=checked['plan_sha256'],preregistration_manifest_sha256=checked['manifest_sha256'],
        missing_reasons=list(MISSING),**FLAGS)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
        'expected-joint-request-sha256','expected-measurement-sha256')
    for n in names:p.add_argument('--'+n,action='append',required=True)
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated CLI')
        expected=ROOT/NAME;require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for q in (*reversed(expected.parents),expected):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        args=[getattr(a,n.replace('-','_')) for n in names];require(all(len(x)==1 for x in args),'argument census')
        out=intake(sys.stdin.buffer.read(LIMIT+1),*(x[0] for x in args),cli=True);code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())
