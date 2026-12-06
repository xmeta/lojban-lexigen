"""Actual managed v6 G0 prospective claims; never actual rights or quality."""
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
ENTRY=ROOT/'tools/run_product_managed_entry_v6.py'
def fixed_test(name,expected):
    p=ROOT/'tools'/name;raw=p.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==expected
    m=types.ModuleType('_fixed_'+p.stem);m.__file__=str(p)
    exec(compile(raw,str(p),'exec',dont_inherit=True),m.__dict__)
    return m
Q=fixed_test('test_product_external_quality_plan_claim_intake_v1.py','df7d171091078fc8a217e23e6274c8fd4b07c94c00b8ae4a799c5b564291e059')
S=fixed_test('test_product_external_sbom_runtime_claim_intake_v1.py','b010955251f154e0ea7c5c4bd80b72f0bd78c008f57ff9c9ca51a339233096e4')
C=Q.C;H=Q.H
def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,cwd=entry.parent.parent,
        capture_output=True,timeout=300)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    def test_actual_joint_edit_to_both_claim_routes(self):
        rc,events=cli(['prepare-external-edit'],Q.T.SETUP.encode('utf8'));self.assertEqual(rc,2)
        e=events[-1];self.assertEqual(e['status'],'BLOCKED_REQUEST_PREPARED',e)
        self.assertTrue(e['target_fixture_bytes_unchanged']);self.assertFalse(e['target_mutation_dispatched'])
        proof=e['proof'];model,dictionary,dep=Q.T.asset_bundles(proof)
        joint=dict(schema=1,scope=Q.T.J.SCOPE,proof=proof,model=model,dictionary=dictionary,dependency=dep)
        pp=e['proof_sha256'];cp=H(C(dictionary['comparison']['pins']));sp=H(C(dictionary['product_selection']))
        raw=C(joint);rc,events=cli(['prepare-joint-external',H(raw),pp,cp,sp],raw)
        self.assertEqual(rc,2);result,=events;self.assertEqual(result['status'],'BLOCKED',result);jp=result['request_sha256']
        config=Q.Q.configuration(joint);measurement=Q.fixture(config);attachment=Q.Q.corpus_attachment(config,measurement['manifest'])
        mp=H(C(measurement));d=dict(schema=1,scope=Q.Q.SCOPE,joint_evidence=joint,configuration=config,
            measurement=measurement,corpus_attachment=attachment,binding_sha256=Q.Q.binding(jp,mp,H(C(config)),H(C(attachment))))
        raw=C(d);rc,events=cli(['quality-plan-claim',H(raw),pp,cp,sp,jp,mp],raw)
        self.assertEqual(rc,2);out,=events;self.assertEqual(out['status'],'BLOCKED',out)
        self.assertEqual(out['joint_request_sha256'],jp);self.assertEqual(out['test_groups'],144)
        for k,v in Q.Q.FLAGS.items():self.assertIs(out[k],v,k)
        metadata=S.fixture(joint);np=H(C(metadata))
        d=dict(schema=1,scope=S.S.SCOPE,joint_evidence=joint,metadata=metadata,
            binding_sha256=S.S.binding(jp,*[H(C(metadata[k])) for k in ('selected_sbom','native','runtime')]))
        raw=C(d);rc,events=cli(['sbom-runtime-claim',H(raw),pp,cp,sp,jp,np],raw)
        self.assertEqual(rc,2);out,=events;self.assertEqual(out['status'],'BLOCKED',out)
        self.assertEqual(out['joint_request_sha256'],jp);self.assertEqual(out['roles']['embedding']['missing_roots'],['onnxruntime'])
        for k,v in S.S.FLAGS.items():self.assertIs(out[k],v,k)
        print('actual managed edit, joint subject, quality plan and selected-wheel SBOM claim; all denied',flush=True)
    def test_inspect_closed_routes_and_source_swap(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],173);self.assertEqual(len(out['managed_routes']),17)
        self.assertFalse(out['distribution_verified']);self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['quality-plan-claim'],['sbom-runtime-claim',*(['0'*64]*6)],['inspect','extra'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        with tempfile.TemporaryDirectory(prefix='lexigen-v6-source-swap-') as td:
            root=Path(td).resolve();tools=root/'tools';tools.mkdir();docs=root/'docs';docs.mkdir()
            for n in ('run_product_managed_entry_v6.py','run_product_managed_entry_v5.py',
                      'product_external_quality_plan_claim_intake_v1.py','product_external_sbom_runtime_claim_intake_v1.py'):
                (tools/n).write_bytes((ROOT/'tools'/n).read_bytes())
            n='EVALUATION_PROTOCOL.md';(docs/n).write_bytes((ROOT/'docs'/n).read_bytes()+b'\nchanged\n')
            rc,events=cli(['inspect'],entry=tools/ENTRY.name);self.assertEqual(rc,2)
            self.assertEqual(events[0]['status'],'REJECTED')
if __name__=='__main__':unittest.main(verbosity=2)
