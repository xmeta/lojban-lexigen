"""Actual fixed v2 runtime and operation authorization, public synthetic only."""
import base64
import copy
from contextlib import ExitStack, redirect_stdout
import io
import json
import socket
import sqlite3
import subprocess
import unittest
from unittest.mock import patch

import __main__ as joint
import product_runtime_admission_v2 as runtime
import product_v2_execution_boundary as boundary
import product_v2_authorized_service as service
import test_product_runtime_admission_v2 as fixture
import test_product_v2_route_gate as route_fixture
import test_product_v2_authorized_service as auth_fixture
import test_product_v2_execution_boundary as prior
import test_verify_product_user_trusted_chain_v2 as live


def runtime_bundle(a):
    enc=lambda b:base64.b64encode(b).decode('ascii')
    return runtime.canonical(dict(policy=enc(a['policy_bytes']),policy_sha256=a['policy_sha256'],
        selection=enc(a['selection_bytes']),selection_sha256=a['selection_sha256'],
        claims={k:enc(v) for k,v in a['claim_bytes'].items()},claim_pins=a['claim_pins'],
        target=enc(a['target_bytes']),target_sha256=a['target_sha256'],
        receipt=enc(a['receipt_bytes']),receipt_sha256=a['receipt_sha256']))


def envelope(op,primary,companion):
    enc=lambda b:base64.b64encode(b).decode('ascii')
    return dict(schema=1,scope=joint.SCOPE,operation=op,offline_required=True,
        generation_bundle=enc(primary),generation_bundle_sha256=runtime.sha(primary),
        embedding_bundle=enc(companion),embedding_bundle_sha256=runtime.sha(companion))


def evaluate(doc):
    raw=runtime.canonical(doc)
    return joint.evaluate(raw,runtime.sha(raw))


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.q=fixture.fixture_inputs()
        cls.b=fixture.fixture_inputs('bekko/a8m')
        cls.action=prior.prospective(cls.q)
        cls.primary=route_fixture.bundle(route_fixture.pack(cls.action,cls.q))
        cls.doc=envelope('resolve',cls.primary,runtime_bundle(cls.b))

    def readonly(self):
        stack=ExitStack()
        for owner,name in ((subprocess,'Popen'),(socket,'socket'),(sqlite3,'connect')):
            stack.enter_context(patch.object(owner,name,side_effect=AssertionError('operational access')))
        return stack

    def test_actual_both_roles(self):
        with self.readonly(),patch.object(runtime,'evaluate',wraps=runtime.evaluate) as checked:
            out=evaluate(self.doc)
        self.assertEqual(checked.call_count,2)
        self.assertTrue(out['generation_metadata_consistent'])
        self.assertFalse(out['embedding_dependency_metadata_consistent'])
        self.assertFalse(out['combined_dependency_metadata_consistent'])
        self.assertEqual(out['embedding_dependency_rejection'],'missing_profile_roots')
        self.assertEqual(out['embedding_supplied_wheel_metadata_identities'],len(runtime.parse(self.b['receipt_bytes'])['nodes']))
        self.assertEqual(out['provenance_ledger_metadata_identity_count'],35)
        self.assertEqual(out['gates_blocked'],8)
        self.assertTrue(all(out[k] is False for k in joint.FLAGS))
        self.assertEqual(out['joint_binding_sha256'],runtime.sha(runtime.canonical(out['joint_binding'])))

    def test_role_offline_action_and_pin_mutations(self):
        for change in (dict(offline_required=False),dict(offline_required=1),dict(operation='adopt'),
                       dict(operation='lookup'),dict(schema=True),dict(execution_authorized=True),
                       dict(embedding_bundle_sha256='a'*64)):
            with self.subTest(change=change),self.readonly(),self.assertRaises((ValueError,KeyError)):
                evaluate(dict(self.doc,**change))
        with self.readonly(),self.assertRaises(ValueError):
            evaluate(envelope('resolve',self.primary,runtime_bundle(self.q)))
        bad=copy.deepcopy(self.b); t=runtime.parse(bad['target_bytes'])
        t['environment']['python_full_version']='3.12.99';t['environment']['implementation_version']='3.12.99'
        fixture.replace_doc(bad,'target',t)
        receipt=runtime.parse(bad['receipt_bytes']);receipt['target_sha256']=bad['target_sha256']
        fixture.replace_doc(bad,'receipt',receipt);fixture.reseal_policy(bad)
        with self.readonly(),self.assertRaisesRegex(ValueError,'common target'):
            evaluate(envelope('resolve',self.primary,runtime_bundle(bad)))

    def test_duplicate_noncanonical_json(self):
        raw=runtime.canonical(self.doc)
        for bad in (raw+b' ',b'{"schema":1,'+raw[1:],raw.replace(b'"schema":1',b'"schema":NaN')):
            with self.readonly(),self.assertRaises(ValueError):joint.evaluate(bad,runtime.sha(bad))

    def test_incomplete_receipt_cannot_promote_or_forge_wheels(self):
        for change in ('native_scope','runtime_scope','lock_sha256','schema','wheel_sha256','metadata_sha256','duplicate_node','decision_shape'):
            with self.subTest(change=change):
                args=copy.deepcopy(self.b);receipt=runtime.parse(args['receipt_bytes'])
                if change in ('native_scope','runtime_scope'):receipt[change]='verified'
                elif change=='schema':receipt[change]=True
                elif change=='lock_sha256':receipt[change]='a'*64
                elif change in ('wheel_sha256','metadata_sha256'):receipt['nodes'][0][change]='a'*64
                elif change=='duplicate_node':receipt['nodes'].append(receipt['nodes'][0])
                else:receipt['decisions'][0]['execution_authorized']=True
                fixture.replace_doc(args,'receipt',receipt);fixture.reseal_policy(args)
                with self.readonly(),self.assertRaises(ValueError):
                    evaluate(envelope('resolve',self.primary,runtime_bundle(args)))

    def test_actual_mutation_trust(self):
        def run(n,step,p,docs,pins,result):
            for i in range(3):
                args=auth_fixture.stage_args(n,i,p,docs,pins,self.q,session_confirm=lambda *_:True)
                args={k:v for k,v in args.items() if k!='prepared_session'}
                op=boundary.action(args['action_bytes'],args['action_sha256'])['operation']
                raw=auth_fixture.production_bundle(args)
                with live.readonly(),patch.object(service,'assess',wraps=service.assess) as checked:
                    out=evaluate(envelope(op,raw,runtime_bundle(self.b)))
                    self.assertEqual(checked.call_count,1)
                    self.assertTrue(out['prepared_approval_metadata_consistent'])
                    self.assertFalse(out['mutation_authorized'])
                invalid=copy.deepcopy(args); d=json.loads(invalid['documents']['result']);d['nonce_status']='used'
                invalid['documents']['result']=live.canonical(d);invalid['external_pins']['result']=live.sha(invalid['documents']['result'])
                with live.readonly(),self.assertRaises(ValueError):
                    evaluate(envelope(op,auth_fixture.production_bundle(invalid),runtime_bundle(self.b)))
        live.exercise_live(run)

    def test_cli_denial_redacted(self):
        raw=runtime.canonical(self.doc)
        with self.readonly(),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(joint.report(raw,runtime.sha(raw)),2)
        out=json.loads(output.getvalue());self.assertEqual(out['status'],'BLOCKED')
        self.assertNotIn('joint_binding',out);self.assertNotIn('joint_binding_sha256',out)
        self.assertTrue(all(out[k] is False for k in joint.FLAGS))

    def test_prior_source_pin_before_compile(self):
        with patch.object(joint,'read_prior',return_value=b'raise AssertionError("untrusted")'), \
             patch('builtins.compile',side_effect=AssertionError('compiled')) as comp:
            with self.assertRaisesRegex(ValueError,'prior source pin'):joint.load_prior()
            comp.assert_not_called()

    def test_no_project_import_without_active_capture(self):
        raw=runtime.canonical(self.doc)
        with patch.object(joint,'_ACTIVE_FINDER',None), \
             patch.object(joint.importlib,'import_module',side_effect=AssertionError('import before capture')) as imp:
            with self.assertRaisesRegex(ValueError,'fixed captured source required'):
                joint.evaluate(raw,runtime.sha(raw))
            imp.assert_not_called()
