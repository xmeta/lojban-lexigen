"""Actual joint proof and selected-wheel metadata graph, not installed SBOM."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/product_external_sbom_runtime_claim_intake_v1.py'
S=types.ModuleType('_test_sbom_claim');S.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec',dont_inherit=True),S.__dict__)
p=ROOT/'tools/test_product_joint_external_request_v1.py'
T=types.ModuleType('_fixed_test_joint_helpers');T.__file__=str(p)
raw=p.read_bytes()
assert S.sha(raw)=='3f1e185c19eb5cb0ff5e6fd81f530559e0f20417bad355c2ad5096535b73c6f3'
exec(compile(raw,str(p),'exec',dont_inherit=True),T.__dict__)
C=S.canonical;H=S.sha
def h(s):return H(s.encode())
def fixture(data):
    sbom=S.project(data);sp=H(C(sbom))
    native=dict(schema=1,scope=S.NATIVE_SCOPE,evidence_kind='external-claim',selected_sbom_sha256=sp,roles={})
    runtime=dict(schema=1,scope=S.RUNTIME_SCOPE,evidence_kind='external-claim',selected_sbom_sha256=sp,roles={})
    for role in S.ROLES:
        rows={}
        for i,node in enumerate(sbom['roles'][role]['components']):
            supplied=i==0
            rows[node['name']]=dict(wheel_sha256=node['wheel_sha256'],state='unverified-claim' if supplied else 'absent',
                native_file_manifest_sha256=h(role+'unknown native file manifest') if supplied else None,
                linkage_receipt_sha256=h(role+'unknown linkage receipt') if supplied else None)
        native['roles'][role]=rows
        runtime['roles'][role]=dict(target=data['dependency']['roles'][role]['target'],
            state='unverified-claim' if role=='generation' else 'absent',
            environment_observation_sha256=h('unknown environment') if role=='generation' else None,
            installed_sbom_sha256=h('unknown actual sbom') if role=='generation' else None,
            runtime_observation_sha256=h('unknown runtime observation') if role=='generation' else None)
    return dict(selected_sbom=sbom,native=native,runtime=runtime)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rc,events=T.cli(['prepare-external-edit'],T.SETUP.encode('utf8'))
        assert rc==2 and events[-1]['status']=='BLOCKED_REQUEST_PREPARED',events[-1]
        e=events[-1];assert e['target_fixture_bytes_unchanged'] is True and e['target_mutation_dispatched'] is False
        proof=e['proof'];model,dictionary,dep=T.asset_bundles(proof)
        data=dict(schema=1,scope=T.J.SCOPE,proof=proof,model=model,dictionary=dictionary,dependency=dep)
        cls.pp=e['proof_sha256'];cls.cp=H(C(dictionary['comparison']['pins']));cls.sp=H(C(dictionary['product_selection']))
        raw=C(data);out=T.J.prepare(raw,H(raw),cls.pp,cls.cp,cls.sp);cls.jp=out['request_sha256']
        metadata=fixture(data);cls.d=json.loads(C(dict(schema=1,scope=S.SCOPE,joint_evidence=data,metadata=metadata,
            binding_sha256=S.binding(cls.jp,*[H(C(metadata[k])) for k in ('selected_sbom','native','runtime')]))))
    def args(self,d):
        raw=C(d);return raw,H(raw),self.pp,self.cp,self.sp,self.jp,H(C(d['metadata']))
    def seal(self,d):
        m=d['metadata'];sb=H(C(m['selected_sbom']))
        for k in ('native','runtime'):m[k]['selected_sbom_sha256']=sb
        d['binding_sha256']=S.binding(self.jp,sb,H(C(m['native'])),H(C(m['runtime'])))
        return d
    def test_actual_api_cli(self):
        args=self.args(self.d);out=S.intake(*args)
        self.assertEqual(out['status'],'BLOCKED');self.assertEqual(out['operation'],'edit')
        self.assertEqual(out['roles']['generation']['selected_metadata_components'],34)
        self.assertEqual(out['roles']['embedding']['selected_metadata_components'],25)
        self.assertEqual(out['roles']['generation']['selected_active_edges'],43)
        self.assertEqual(out['roles']['embedding']['selected_active_edges'],25)
        self.assertEqual(out['roles']['embedding']['missing_roots'],['onnxruntime'])
        self.assertEqual(out['roles']['generation']['native_commitments_supplied'],1)
        self.assertEqual(out['roles']['embedding']['runtime_claim_state'],'absent')
        for k,v in S.FLAGS.items():self.assertIs(out[k],v,k)
        names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
            'expected-joint-request-sha256','expected-metadata-sha256')
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*[z for k,v in zip(names,args[1:]) for z in ('--'+k,v)]],
            input=args[0],cwd=ROOT,capture_output=True,timeout=180)
        self.assertEqual(p.stderr,b'');self.assertEqual(p.returncode,2);self.assertEqual(json.loads(p.stdout),out)
        print('actual selected wheel metadata graph 34/43 and 25/25; native membership, installed SBOM, runtime and rights unknown',flush=True)
    def test_resealed_wrong_sbom_components_and_edges(self):
        for kind in ('missing','version','edge','invent-onnx','complete','duplicate'):
            d=copy.deepcopy(self.d);row=d['metadata']['selected_sbom']['roles']['embedding']
            if kind=='missing':row['components'].pop()
            elif kind=='version':row['components'][0]['version']='99'
            elif kind=='edge':row['active_edges'][0]['child']='wrong'
            elif kind=='invent-onnx':
                n=copy.deepcopy(row['components'][0]);n['name']='onnxruntime';row['components'].append(n)
            elif kind=='complete':row['missing_roots']=[]
            else:row['components'].append(copy.deepcopy(row['components'][0]))
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,'exact selected sbom projection'):
                S.intake(*self.args(self.seal(d)))
    def test_native_runtime_claim_denials(self):
        for kind in ('wrong-wheel','claim-verified','extra-native','wrong-target','runtime-verified','promoted-sbom','absent-pins'):
            d=copy.deepcopy(self.d);m=d['metadata'];native=m['native']['roles']['generation'];runtime=m['runtime']['roles']['generation']
            key=next(iter(native))
            if kind=='wrong-wheel':native[key]['wheel_sha256']=h('wrong wheel')
            elif kind=='claim-verified':native[key]['state']='verified'
            elif kind=='extra-native':native['unknown']=copy.deepcopy(native[key])
            elif kind=='wrong-target':runtime['target']['environment']['python_full_version']='99.0'
            elif kind=='runtime-verified':runtime['state']='verified'
            elif kind=='promoted-sbom':runtime['installed_sbom_sha256']=H(C(m['selected_sbom']))
            else:runtime['state']='absent'
            with self.subTest(kind=kind),self.assertRaises(ValueError):S.intake(*self.args(self.seal(d)))
if __name__=='__main__':unittest.main(verbosity=2)
