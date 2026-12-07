"""Offline release-route inventory tests; all prior sources remain inert."""
import sys

_loader = getattr(__spec__, 'loader', None)
if (__name__ == '__main__' or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        or type(_loader).__name__ != 'CapturedSources' or _loader not in sys.meta_path
        or not {'test_product_v3_official', 'run_product_v3_official'} <= getattr(_loader, 'sources', {}).keys()):
    raise ImportError('use the pinned source launcher')

import ast
from contextlib import ExitStack, redirect_stdout, redirect_stderr
import importlib
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import run_product_v3_official as official


class Tests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        for owner, name in ((subprocess, 'Popen'), (socket, 'socket'), (sqlite3, 'connect'),
                            (os, 'system'), (importlib, 'import_module')):
            stack.enter_context(patch.object(owner, name, side_effect=AssertionError('unexpected dispatch or import')))

    def assert_denied(self, result):
        for key in official._flags():
            self.assertIs(result[key], False, key)

    def test_actual_source_inventory_and_all_routes(self):
        result = official.inventory()
        self.assertEqual(result['source_revision'], '17a49acae7d524420def0e8a8768f7afad824a58')
        self.assertEqual(result['fixed_route_source_count'], 26)
        self.assertEqual(set(result['fixed_route_sources']), set(official.PINS))
        self.assertEqual(result['supported_route_operations'], ['resolve', 'adopt', 'edit', 'revoke'])
        self.assertTrue(result['legacy_direct_execution_remains_reachable'])
        self.assertTrue(result['action_admission_required'])
        self.assertEqual(len(result['unsupported_legacy_python']), 6)
        self.assertEqual(len(result['unsupported_legacy_shell']), 6)
        self.assertIn('lookup-resident', result['unsupported_native_cli']['read_or_analysis'])
        self.assertIn('approve-multi', result['unsupported_native_cli']['write_or_output'])
        self.assert_denied(result)
        for op in official.OPERATIONS:
            with self.subTest(operation=op):
                check = official.verify_route(official.SERVICE_ENTRYPOINT, op)
                self.assertTrue(check['route_policy_match'])
                self.assertTrue(check['requested_entrypoint_source_pin_matched'])
                self.assertFalse(check['entrypoint_identity_verified'])
                self.assertEqual(check['operation'], op)
                self.assert_denied(check)
                future = official.audit_for_operation(op)
                self.assertNotIn('requested_entrypoint', future)
                self.assertFalse(future['entrypoint_identity_verified'])
                self.assert_denied(future)

    def test_census_matches_actual_prior_launcher(self):
        # Parse verified public Python bytes as data, never import them.
        checked = official.inventory()['fixed_route_sources']
        self.assertEqual(checked[official.SERVICE_ENTRYPOINT]['git_blob'], 'c5f127ca9803c676f2842acb8b2aa782d25b5621')
        raw = official._bounded_read(official.ROOT / official.SERVICE_ENTRYPOINT)
        import hashlib
        self.assertEqual(hashlib.sha256(raw).hexdigest(), checked[official.SERVICE_ENTRYPOINT]['sha256'])
        parsed = ast.parse(raw)
        choices = []
        for node in ast.walk(parsed):
            if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == '--route':
                choices.extend(ast.literal_eval(k.value) for k in node.keywords if k.arg == 'choices')
        self.assertEqual(choices, [official.OPERATIONS])

    def test_unknown_entrypoint_operation_and_options_fail_before_read(self):
        with patch.object(official, '_audit', side_effect=AssertionError('invalid route attempted source read')):
            for entry in (*official.LEGACY_PYTHON, 'tools/run_product_v2_boundary.py',
                          './tools/run_product_v2_service.py', 'tools\\run_product_v2_service.py',
                          'tools/run_product_v2_service.py\0', 'unknown.py', 'src/main.rs', None):
                with self.subTest(entrypoint=entry), self.assertRaises(ValueError):
                    official.verify_route(entry, 'resolve')
            for operation in ('lookup', 'lookup-resident', 'history', 'inspect', 'child', 'apply',
                              'synthetic-demo', 'Resolve', 'resolve\0', None, 1,
                              {'operation': 'resolve', 'execution_authorized': True},
                              '{"operation":"resolve","execution_authorized":true}', 'resolve;exec'):
                with self.subTest(operation=operation), self.assertRaises(ValueError):
                    official.audit_for_operation(operation)
            for extra in (dict(command='arbitrary'), dict(db_path='arbitrary'), dict(callback=lambda: None),
                          dict(execution_authorized=True), dict(root='arbitrary')):
                with self.assertRaises(TypeError):
                    official.verify_route(official.SERVICE_ENTRYPOINT, 'resolve', **extra)

    def test_tampered_missing_and_nonregular_source(self):
        # Create only a temporary public source fixture; no operational files.
        with tempfile.TemporaryDirectory(prefix='route-inventory-', dir=official.ROOT) as tmp:
            root = Path(tmp)
            for relative in official.PINS:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(official._bounded_read(official.ROOT / relative))
            with patch.object(official, 'ROOT', root):
                self.assertEqual(official.inventory()['fixed_route_source_count'], 26)
                for relative in (official.SERVICE_ENTRYPOINT, 'tools/product_v2_route_gate.py',
                                 'tools/product_v2_authorized_service.py', 'src/main.rs',
                                 'tools/product_user_lifecycle_v2.sh'):
                    path = root / relative
                    original = path.read_bytes()
                    path.write_bytes(original + b'\n')
                    with self.subTest(relative=relative), self.assertRaisesRegex(ValueError, 'fixed source rejected'):
                        official.verify_route(official.SERVICE_ENTRYPOINT, 'resolve')
                    path.write_bytes(original)
                path = root / official.SERVICE_ENTRYPOINT
                original = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(ValueError, 'fixed source rejected'):
                    official.inventory()
                path.mkdir()
                with self.assertRaisesRegex(ValueError, 'fixed source rejected'):
                    official.inventory()
                path.rmdir()
                path.write_bytes(original)
                self.assertEqual(official.inventory()['fixed_route_source_count'], 26)

    def test_cli_inventory_only_and_route_denial(self):
        for args, expected in ((['--inventory'], 0),
                               (['--check-route', 'resolve', '--entrypoint', official.SERVICE_ENTRYPOINT], 2),
                               (['--check-route', 'edit', '--entrypoint', 'src/main.rs'], 2)):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(official.main(args), expected)
            result = json.loads(output.getvalue())
            self.assert_denied(result)
        for args in (['--inventory', '--inventory'], ['--invent'],
                     ['--check-route', 'resolve', '--check-route', 'edit'],
                     ['--check-route', 'resolve', '--entrypoint', official.SERVICE_ENTRYPOINT, '--entrypoint', 'src/main.rs'],
                     ['--check-route', 'lookup'], ['--inventory', '--db-path', 'arbitrary'],
                     ['--inventory', '--command', 'arbitrary'], ['--inventory', '--authorized'],
                     ['--inventory', '--bundle', 'arbitrary'], ['--inventory', '--synthetic-demo']):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                official.main(args)
            self.assertEqual(exc.exception.code, 2)

