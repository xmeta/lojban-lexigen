"""Actual #97 runtime evaluation, denial before any operation dispatch."""
import base64
from contextlib import ExitStack, redirect_stdout
import copy
import io
import json
import socket
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

_loader = getattr(__spec__, 'loader', None)
if (__name__ == '__main__' or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        or type(_loader).__name__ != 'CapturedSources' or _loader not in sys.meta_path
        or not {'test_product_v2_route_gate', 'product_v2_route_gate', 'test_product_runtime_admission_v2'} <= getattr(_loader, 'sources', {}).keys()):
    raise ImportError('use the pinned v2 route launcher')

import product_v2_route_gate as gate
import test_product_runtime_admission_v2 as fixture

b = gate.boundary


def pack(doc, inputs):
    raw = b.canonical(doc)
    return dict(action_bytes=raw, action_sha256=b.sha(raw), runtime_inputs=inputs)


def bundle(args):
    enc = lambda raw: base64.b64encode(raw).decode('ascii')
    inputs = args['runtime_inputs']
    serial = {k: enc(v) if k in b.RUNTIME_RAW else v for k, v in inputs.items()}
    serial['claim_bytes'] = {k: enc(v) for k, v in inputs['claim_bytes'].items()}
    return b.canonical(dict(action_bytes=enc(args['action_bytes']), action_sha256=args['action_sha256'], runtime_inputs=serial))


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = fixture.fixture_inputs()
        actual = b.runtime.evaluate(**cls.inputs)
        cls.doc = dict(schema=1, scope=b.SCOPE, source_revision=b.BASE, mode='prospective', evidence_kind=actual['evidence_kind'], operation='resolve', attempt=1, step=-1, runtime_role='candidate-only', request_sha256='1'*64, packet_sha256=None, approval_sha256=None, base_db_sha256=None, runtime_policy_sha256=cls.inputs['policy_sha256'], runtime_input_binding_sha256=actual['runtime_input_binding_sha256'], quality_bundle_sha256=None, offline_required=True)

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        for owner, name in ((subprocess, 'Popen'), (sqlite3, 'connect'), (socket, 'socket')):
            stack.enter_context(patch.object(owner, name, side_effect=AssertionError('operational dispatch')))

    def action(self, op, step):
        doc = dict(self.doc, operation=op, step=step)
        if op != 'resolve':
            doc.update(packet_sha256='2'*64, approval_sha256='3'*64, base_db_sha256='4'*64)
        return doc

    def test_every_route_actual_boundary_before_denial(self):
        before = copy.deepcopy(self.inputs)
        with patch.object(b, 'evaluate', wraps=b.evaluate) as checked:
            for i, (op, step) in enumerate((('resolve', -1), ('adopt', 0), ('edit', 1), ('revoke', 1), ('revoke', 2)), 1):
                with self.subTest(op=op, step=step), self.assertRaisesRegex(PermissionError, 'before dispatch'):
                    gate.route(op, **pack(self.action(op, step), self.inputs))
                self.assertEqual(checked.call_count, i)
        self.assertEqual(before, self.inputs)

    def test_mismatch_unsupported_and_forged(self):
        args = pack(self.doc, self.inputs)
        with patch.object(b, 'evaluate', wraps=b.evaluate) as checked:
            for op in ('adopt', 'inspect', 'history', 'lookup', 'child', 'apply', None):
                with self.subTest(op=op), self.assertRaises(ValueError):
                    gate.route(op, **args)
            with self.assertRaises(TypeError):
                gate.route('resolve', **args, dispatch=lambda: self.fail('dispatch'))
            for change in (dict(execution_authorized=True), dict(mutation_authorized=True), dict(offline_required=False), dict(mode='historical-synthetic'), dict(step=0)):
                with self.assertRaises(ValueError):
                    gate.route('resolve', **pack(dict(self.doc, **change), self.inputs))
            checked.assert_not_called()
        with self.assertRaises(ValueError):
            gate.route('resolve', **dict(args, action_sha256='f'*64))
        with self.assertRaises(ValueError):
            gate.route('resolve', **pack(dict(self.doc, runtime_input_binding_sha256='f'*64), self.inputs))

    def test_authority_promotion_and_result_mismatch(self):
        args = pack(self.doc, self.inputs)
        actual = b.evaluate(**args)
        for change in (dict(execution_authorized=True), dict(operation_capability=True), dict(mutation_authorized=True), dict(entrypoint='anything'), dict(step=0), dict(operation='edit')):
            with patch.object(b, 'evaluate', return_value=dict(actual, **change)), self.assertRaises(ValueError):
                gate.route('resolve', **args)

    def test_cli_always_nonzero(self):
        raw = bundle(pack(self.doc, self.inputs))
        for op, pin, reason in (('resolve', b.sha(raw), 'G0_blocked_before_dispatch'), ('edit', b.sha(raw), 'invalid_route_or_evidence'), ('resolve', 'f'*64, 'invalid_route_or_evidence')):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(gate.route_bundle(op, raw, pin), 2)
            result = json.loads(output.getvalue())
            self.assertEqual(result['reason'], reason)
            self.assertTrue(all(result[k] is False for k in ('execution_authorized', 'mutation_authorized', 'operation_capability', 'formal_g0_accepted', 'dispatched')))
