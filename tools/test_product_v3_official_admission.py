"""Actual official inventory + dual-role candidate admission integration."""
import base64
from contextlib import ExitStack, redirect_stdout
import io
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import __main__ as launcher
import run_product_v3_official as official
import product_runtime_admission_v2 as runtime
import product_v2_execution_boundary as boundary
import test_product_runtime_admission_v2 as fixture
import test_product_v2_route_gate as route_fixture
import test_product_v2_execution_boundary as prior
import test_product_v2_authorized_service as auth_fixture
import test_verify_product_user_trusted_chain_v2 as live


def encode(raw):return base64.b64encode(raw).decode('ascii')


def runtime_bundle(a):
    return runtime.canonical(dict(policy=encode(a['policy_bytes']),policy_sha256=a['policy_sha256'],
        selection=encode(a['selection_bytes']),selection_sha256=a['selection_sha256'],
        claims={k:encode(v) for k,v in a['claim_bytes'].items()},claim_pins=a['claim_pins'],
        target=encode(a['target_bytes']),target_sha256=a['target_sha256'],
        receipt=encode(a['receipt_bytes']),receipt_sha256=a['receipt_sha256']))


def envelope(op,primary,companion):
    return runtime.canonical(dict(schema=1,scope=launcher._JOINT.SCOPE,operation=op,offline_required=True,
        generation_bundle=encode(primary),generation_bundle_sha256=runtime.sha(primary),
        embedding_bundle=encode(companion),embedding_bundle_sha256=runtime.sha(companion)))


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.q=fixture.fixture_inputs();cls.b=runtime_bundle(fixture.fixture_inputs('bekko/a8m'))
        cls.raw=envelope('resolve',route_fixture.bundle(route_fixture.pack(prior.prospective(cls.q),cls.q)),cls.b)

    def readonly(self):
        stack=ExitStack()
        for owner,name in ((subprocess,'Popen'),(socket,'socket'),(sqlite3,'connect')):
            stack.enter_context(patch.object(owner,name,side_effect=AssertionError('operational access')))
        return stack

    def verify(self,raw=None):
        raw=self.raw if raw is None else raw
        return launcher.evaluate(raw,runtime.sha(raw))

    def test_actual_resolve_and_order(self):
        order=[];audit=official.audit_for_operation;evaluate=launcher._JOINT.evaluate
        def audited(op):order.append('inventory');return audit(op)
        def checked(raw,pin):order.append('action');return evaluate(raw,pin)
        with self.readonly(),patch.object(official,'audit_for_operation',side_effect=audited), \
             patch.object(launcher._JOINT,'evaluate',side_effect=checked):
            out=self.verify()
        self.assertEqual(order,['inventory','action','inventory'])
        self.assertEqual(out['known_route_source_count'],26)
        self.assertTrue(out['route_source_inventory_consistent'])
        self.assertTrue(out['generation_metadata_consistent'])
        self.assertFalse(out['combined_dependency_metadata_consistent'])
        self.assertTrue(out['legacy_direct_execution_remains_reachable'])
        self.assertTrue(all(out[k] is False for k in launcher.FLAGS))
        self.assertEqual(out['official_binding_sha256'],runtime.sha(runtime.canonical(out['official_binding'])))

    def test_actual_mutations(self):
        def run(n,step,p,docs,pins,result):
            for i in range(3):
                args=auth_fixture.stage_args(n,i,p,docs,pins,self.q,session_confirm=lambda *_:True)
                args={k:v for k,v in args.items() if k!='prepared_session'}
                op=boundary.action(args['action_bytes'],args['action_sha256'])['operation']
                raw=envelope(op,auth_fixture.production_bundle(args),self.b)
                with live.readonly():out=self.verify(raw)
                self.assertEqual(out['operation'],op)
                self.assertTrue(out['prepared_approval_metadata_consistent'])
                self.assertFalse(out['mutation_authorized'])
        live.exercise_live(run)

    def test_invalid_route_precedes_inventory_and_action(self):
        with self.readonly(),patch.object(official,'audit_for_operation',side_effect=AssertionError('inventory')) as audit, \
             patch.object(launcher._JOINT,'evaluate',side_effect=AssertionError('action')) as action:
            for change in (dict(operation='lookup'),dict(operation='history'),dict(operation='child'),
                           dict(offline_required=False),dict(db_path='arbitrary'),dict(execution_authorized=True)):
                with self.subTest(change=change),self.assertRaises(ValueError):
                    self.verify(runtime.canonical(dict(runtime.parse(self.raw),**change)))
            audit.assert_not_called();action.assert_not_called()

    def test_real_route_tamper_pre_and_post_action(self):
        with tempfile.TemporaryDirectory(prefix='public-route-preflight-') as td:
            root=Path(td).resolve()
            for relative in official.PINS:
                path=root/relative;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(official._bounded_read(official.ROOT/relative))
            changed=root/'src/main.rs';original=changed.read_bytes()
            with patch.object(official,'ROOT',root),self.readonly():
                changed.write_bytes(original+b'\n')
                with patch.object(launcher._JOINT,'evaluate',side_effect=AssertionError('action')) as action:
                    with self.assertRaisesRegex(ValueError,'fixed source rejected'):self.verify()
                    action.assert_not_called()
                changed.write_bytes(original)
                evaluate=launcher._JOINT.evaluate
                def change_after(raw,pin):
                    out=evaluate(raw,pin);changed.write_bytes(original+b'\n');return out
                with patch.object(launcher._JOINT,'evaluate',side_effect=change_after):
                    with self.assertRaisesRegex(ValueError,'fixed source rejected'):self.verify()

    def test_redacted_denial(self):
        with self.readonly(),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(launcher.report(self.raw,runtime.sha(self.raw)),2)
        out=json.loads(output.getvalue());self.assertEqual(out['status'],'BLOCKED')
        for key in ('joint_binding','joint_binding_sha256','official_binding','official_binding_sha256'):
            self.assertNotIn(key,out)
        self.assertTrue(all(out[k] is False for k in launcher.FLAGS))

