"""Actual operation proof to joint external request; no authority granted."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v5.py'
J=types.ModuleType('_test_joint');J.__file__=str(ROOT/'tools/product_joint_external_request_v1.py')
exec(compile(Path(J.__file__).read_bytes(),J.__file__,'exec',dont_inherit=True),J.__dict__)
F=types.ModuleType('_test_dictionary');F.__file__=str(ROOT/'tools/test_product_external_dictionary_claim_intake_v1.py')
exec(compile(Path(F.__file__).read_bytes(),F.__file__,'exec',dont_inherit=True),F.__dict__)
C=J.canonical;H=J.sha
SETUP='美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n合成改訂\n承認\n実行\n'

def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,capture_output=True,cwd=entry.parent.parent,timeout=300)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

def asset_bundles(proof):
    _,mods=J.load();M=mods[J.MODEL];P=mods[J.DEPENDENCY]
    req,manifest=proof['g0_request'],proof['g0_manifest'];rp,mp=H(C(req)),H(C(manifest))
    g,m=M.load();profiles=m.profiles()
    model=dict(schema=1,scope=M.SCOPE,g0_request=req,g0_manifest=manifest,roles={})
    for role,profile in M.ROLES.items():
        p=profiles[profile]
        s=dict(schema=1,evidence_kind='external-claim',profile=profile,repository=p['repository'],
            revision=p['revision'],purpose=m.PURPOSE,producer='unverified-test-producer',
            files=list(p['files'].values()),conversion_lineage={'status':'unknown'})
        sp=H(C(s));claims={}
        for f in s['files']:
            for purpose in ('execute','redistribute'):
                key=f['path']+'|'+purpose
                claims[key]=dict(schema=1,evidence_kind='external-claim',selection_sha256=sp,
                    profile=profile,repository=p['repository'],revision=p['revision'],producer=s['producer'],
                    claimant='unverified-test-claimant',purpose=purpose,file=f,
                    decision='allow' if purpose=='execute' else 'unknown')
        model['roles'][role]=dict(selection=s,claims=claims,
            binding=M.binding(rp,mp,role,sp,{key:H(C(c)) for key,c in claims.items()}))
    g,k=P.load();_,s=k.load();bekko,_=k.build()
    dep=dict(schema=1,scope=P.SCOPE,g0_request=req,g0_manifest=manifest,roles={})
    for role,source in [('generation',g.generation(s,k.ENV)),('embedding',bekko)]:
        t=json.loads(source['target_bytes']);r=json.loads(source['receipt_bytes']);r['evidence_kind']='external-claim'
        dep['roles'][role]=dict(target=t,receipt=r,binding=P.binding(rp,mp,role,t,r))
    return model,F.fixture(req,manifest),dep

def envelope(rp):
    return dict(protected=dict(schema=1,domain=J.DOMAIN,audience=J.AUDIENCE,algorithm='Ed25519',
        issuer='unverified-fixture',key_id='unverified-key',issued_at=0,not_before=0,expires_at=300,request_sha256=rp),
        signature_b64=base64.b64encode(bytes(64)).decode('ascii'))

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rc,events=cli(['prepare-external-edit'],SETUP.encode('utf8'))
        assert rc==2 and events[-1]['status']=='BLOCKED_REQUEST_PREPARED',events[-1]
        e=events[-1];assert e['target_fixture_bytes_unchanged'] is True and e['target_mutation_dispatched'] is False
        model,dictionary,dep=asset_bundles(e['proof'])
        # Deserialize as independent JSON objects, as they arrive at the
        # actual CLI. Avoid shared fixture dict references masking the check.
        cls.d=json.loads(C(dict(schema=1,scope=J.SCOPE,proof=e['proof'],model=model,dictionary=dictionary,dependency=dep)))
        cls.pp=e['proof_sha256'];cls.cp=H(C(dictionary['comparison']['pins']));cls.sp=H(C(dictionary['product_selection']))
        cls.args=(cls.pp,cls.cp,cls.sp)
        cls.raw=C(cls.d);cls.bp=H(cls.raw)
        cls.prepared=J.prepare(cls.raw,cls.bp,*cls.args)
        cls.intake=dict(schema=1,scope=J.SCOPE,evidence=cls.d,request=cls.prepared['request'],
            envelope=envelope(cls.prepared['request_sha256']))
    def denied(self,out):
        self.assertEqual(out['status'],'BLOCKED')
        for k,v in J.FLAGS.items():self.assertIs(out[k],v,k)
    def submit(self,route,d,extra=()):
        raw=C(d);return cli([route,H(raw),*self.args,*extra],raw)
    def test_actual_joint_prepare_and_claim(self):
        out=self.prepared;self.denied(out);self.assertEqual(out['operation'],'edit')
        self.assertEqual(out['request']['expected_revision'],1)
        self.assertFalse(out['signature_structure_checked'])
        self.assertEqual(out['request']['asset_bundle_pins'],{k:H(C(self.d[k])) for k in ('model','dictionary','dependency')})
        rc,events=self.submit('prepare-joint-external',self.d);self.assertEqual(rc,2)
        other,=events;self.assertEqual(other,out)
        rc,events=self.submit('joint-external-authorization',self.intake,(out['request_sha256'],))
        self.assertEqual(rc,2);screened,=events;self.denied(screened)
        self.assertTrue(screened['signature_structure_checked']);self.assertFalse(screened['signature_verification_attempted'])
        self.assertEqual(screened['request'],out['request']);self.assertEqual(screened['evidence_bundle_sha256'],self.bp)
        print('actual edit proof, all three asset claims, new signature subject; external claim screened and denied',flush=True)
    def test_cross_operation_and_resealed_subject(self):
        bad=copy.deepcopy(self.d);bad['dependency']['g0_request']['operation']='revoke'
        with self.assertRaisesRegex(ValueError,'cross-operation claim binding'):J.prepare(C(bad),H(C(bad)),*self.args)
        bad=copy.deepcopy(self.d);bad['dictionary']['g0_manifest']['request']['request_sha256']='f'*64
        with self.assertRaisesRegex(ValueError,'cross-operation claim binding'):J.prepare(C(bad),H(C(bad)),*self.args)
        # A separately valid fixed dependency claim for the same action but
        # different packet is still not an attachment to this operation.
        _,mods=J.load();P=mods[J.DEPENDENCY];g,_=P.load()
        other=copy.deepcopy(self.d['dependency']);req=other['g0_request']
        req['packet_sha256']='e'*64;rp=H(C(req));other['g0_manifest']=json.loads(g.build(C(req),rp));mp=H(C(other['g0_manifest']))
        for role,row in other['roles'].items():row['binding']=P.binding(rp,mp,role,row['target'],row['receipt'])
        self.assertEqual(P.intake(C(other),H(C(other)),rp,mp)['status'],'BLOCKED')
        bad=copy.deepcopy(self.d);bad['dependency']=other
        with self.assertRaisesRegex(ValueError,'cross-operation claim binding'):J.prepare(C(bad),H(C(bad)),*self.args)
        # Even coherent outer rehash and protected request rehash cannot replace
        # the exact independently recomputed joint request.
        bad=copy.deepcopy(self.intake);bad['request']['asset_bundle_pins']['dependency']='e'*64
        rp=H(C(bad['request']));bad['envelope']=envelope(rp)
        with self.assertRaisesRegex(ValueError,'recomputed joint subject'):J.intake(C(bad),H(C(bad)),*self.args,rp)
        bad=copy.deepcopy(self.intake);bad['envelope']['protected']['domain']='org.lojban-lexigen.external-operation-authorization.v1'
        with self.assertRaisesRegex(ValueError,'protected binding'):J.intake(C(bad),H(C(bad)),*self.args,self.prepared['request_sha256'])
    def test_dependency_route_and_closed_dispatch(self):
        d=self.d['dependency'];raw=C(d)
        rc,events=cli(['dependency-claim',H(raw),H(C(d['g0_request'])),H(C(d['g0_manifest']))],raw)
        self.assertEqual(rc,2);out,=events;self.assertEqual(out['status'],'BLOCKED')
        self.assertEqual(out['roles']['embedding']['missing_roots'],['onnxruntime'])
        self.assertTrue(out['roles']['embedding']['psutil_selected'])
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],169);self.assertEqual(len(out['managed_routes']),15)
        self.assertFalse(out['distribution_verified']);self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['prepare-joint-external'],['joint-external-authorization',*(['0'*64]*5)],
            ['dependency-claim','--url','https://invalid.example/x'],['inspect','extra'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
    def test_source_swap_and_duplicate_input(self):
        with tempfile.TemporaryDirectory(prefix='lexigen-joint-test-') as td:
            root=Path(td).resolve();tools=root/'tools';tools.mkdir()
            for n in ('run_product_managed_entry_v5.py','run_product_managed_entry_v4.py','product_external_dependency_claim_intake_v1.py'):
                (tools/n).write_bytes((ROOT/'tools'/n).read_bytes())
            n='product_joint_external_request_v1.py'
            (tools/n).write_bytes((ROOT/'tools'/n).read_bytes()+b'\nraise RuntimeError("must not execute")\n')
            rc,events=cli(['inspect'],entry=tools/ENTRY.name)
            self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        bad=self.raw[:-1]+b',"schema":1}'
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):J.prepare(bad,H(bad),*self.args)

    def test_capture_then_swap_and_actual_offline_hook(self):
        # The only altered source is a copy in a newly owned temporary
        # capsule. Load the valid bytes first, then change the on-disk
        # dependency validator. The captured module remains the good one;
        # final recapture must reject rather than emit a prepared request.
        V=types.ModuleType('_test_capsule');V.__file__=str(ENTRY)
        exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec',dont_inherit=True),V.__dict__)
        raw,v4,prior=V.load();sources=V.sources(raw,v4,prior);m=prior[2][2]
        with tempfile.TemporaryDirectory(prefix='lexigen-joint-postcapture-') as td:
            root=Path(td).resolve();m.materialize(root,sources)
            j=types.ModuleType('_test_postcapture');j.__file__=str(root/V.JOINT)
            exec(compile(sources[V.JOINT],j.__file__,'exec',dont_inherit=True),j.__dict__)
            original=j.load
            def swapped():
                saved,modules=original()
                with (root/V.DEP).open('ab') as f:f.write(b'\n# post-capture mutation\n')
                return saved,modules
            j.load=swapped
            with self.assertRaisesRegex(ValueError,'source pin'):j.prepare(self.raw,self.bp,*self.args)
        # A separate isolated test process executes the actual CLI-style
        # witness (cli=True), which installs the fixed offline audit hook.
        # Attempt socket construction, NOT a connection or external fetch.
        probe=r'''
import pathlib,sys,types,socket
p=pathlib.Path(sys.argv[1]);m=types.ModuleType('_test_offline');m.__file__=str(p)
exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__)
out=m.prepare(sys.stdin.buffer.read(),*sys.argv[2:],cli=True)
assert out['status']=='BLOCKED' and out['service_invoked'] is False
try:
    with socket.socket():pass
except PermissionError as e:
    assert 'offline' in str(e)
    print('actual socket creation rejected by fixed offline audit hook')
else:
    raise AssertionError('socket creation not denied')
'''
        p=subprocess.run([sys.executable,'-I','-B','-S','-c',probe,J.__file__,self.bp,*self.args],
            input=self.raw,cwd=ROOT,capture_output=True,timeout=240)
        self.assertEqual(p.returncode,0,p.stderr.decode('utf8','replace'))
        self.assertEqual(p.stderr,b'')
        self.assertIn(b'actual socket creation rejected',p.stdout)
        print('post-capture source mutation and actual socket creation rejected',flush=True)

class OtherOperations(unittest.TestCase):
    def test_adopt_and_revoke_joint_subjects(self):
        setup='美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n'
        for action,route,lines,revision in (('adopt','prepare-external',setup,0),
                ('revoke','prepare-external-revoke',setup+'承認\n実行\n',1)):
            with self.subTest(action=action):
                rc,events=cli([route],lines.encode('utf8'))
                self.assertEqual(rc,2);e=events[-1];self.assertEqual(e['status'],'BLOCKED_REQUEST_PREPARED',e)
                if action=='adopt':
                    for k in ('service_invoked','service_db_created','service_db_opened'):self.assertIs(e[k],False)
                else:
                    self.assertIs(e['synthetic_setup_committed'],True)
                    self.assertIs(e['target_fixture_bytes_unchanged'],True)
                    self.assertIs(e['target_mutation_dispatched'],False)
                proof=e['proof'];model,dictionary,dependency=asset_bundles(proof)
                d=dict(schema=1,scope=J.SCOPE,proof=proof,model=model,dictionary=dictionary,dependency=dependency)
                raw=C(d);pp=e['proof_sha256'];cp=H(C(dictionary['comparison']['pins']));sp=H(C(dictionary['product_selection']))
                out=J.prepare(raw,H(raw),pp,cp,sp)
                req=out['request'];self.assertEqual(out['status'],'BLOCKED')
                self.assertEqual((req['operation'],req['expected_revision']),(action,revision))
                self.assertEqual(req['nonce'],proof['packet']['nonce'])
                self.assertEqual(req['g0_manifest_sha256'],e['request']['g0_manifest_sha256'])
                for k,v in J.FLAGS.items():self.assertIs(out[k],v,k)
                bundle=dict(schema=1,scope=J.SCOPE,evidence=d,request=req,envelope=envelope(out['request_sha256']))
                raw=C(bundle);rc,events=cli(['joint-external-authorization',H(raw),pp,cp,sp,out['request_sha256']],raw)
                self.assertEqual(rc,2);screened,=events
                self.assertEqual(screened['status'],'BLOCKED');self.assertEqual(screened['request'],req)
                self.assertTrue(screened['signature_structure_checked'])
                for k,v in J.FLAGS.items():self.assertIs(screened[k],v,k)
                print('actual '+action+' joint subject, revision '+str(revision)+'; external claim denied',flush=True)

if __name__=='__main__':unittest.main(verbosity=2)
