"""Real subprocess tests of the isolated public synthetic staging boundary."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).absolute().parents[1]
BUILDER = 'build_product_synthetic_stage_v2.py'
LAUNCHER = 'product_synthetic_stage_launcher_v2.py'
TX = 'product_synthetic_transaction_v2.py'
PINS = {
    BUILDER: '18713d1152234ae5cb2b8eab85ec0086c99288e56a464c5561cf58ed1c3cd41b',
    LAUNCHER: '4fa80a0af606f00989019ddfb41b582ae68d4431c6f21171efdcae768119edf2',
    TX: '722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856',
}
EXPECTED = {'lexigen-synthetic.py', 'manifest.json', 'transaction.bin'}
ALIASES = ('product_user_query', 'product_native_user_adoption', 'product_native_user_lifecycle',
           'product_user_query_resolve_v2', 'product_user_adoption_v2', 'product_user_lifecycle_v2',
           'product_v2_authorized_service', 'product_v2_execution_boundary', 'product_v2_route_gate',
           'run_product_v2_service', 'run_product_v2_boundary', 'run_product_v2_official_admission',
           'run_product_v2_joint_admission', 'product_synthetic_transaction_v2',
           'product_synthetic_recovery_probe_v2', 'product_synthetic_durable_restart_probe_v3',
           'build_product_synthetic_stage_v2', 'product_synthetic_stage_launcher_v2')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='synthetic-stage-test-', dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        tools = self.root / 'tools'
        tools.mkdir()
        for name, pin in PINS.items():
            raw = (ROOT / 'tools' / name).read_bytes()
            self.assertEqual(sha(raw), pin)
            (tools / name).write_bytes(raw)
        self.builder = tools / BUILDER
        self.assertEqual(set(self.root.iterdir()), {tools})

    def run_python(self, args, *, cwd=None, isolated=True, env=None):
        flags = ['-I', '-B', '-S'] if isolated else ['-B', '-S']
        result = subprocess.run([sys.executable, *flags, *map(str, args)], cwd=cwd or self.root,
                                env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                                check=False)
        self.assertLess(len(result.stdout) + len(result.stderr), 32768)
        return result

    def build(self):
        result = self.run_python([self.builder])
        self.assertEqual(result.returncode, 0, result.stderr.decode('utf8', errors='replace'))
        data = json.loads(result.stdout)
        stage = Path(data['stage'])
        self.assertEqual(stage.parent, self.root)
        self.assertEqual({p.name for p in stage.iterdir()}, EXPECTED)
        self.assertEqual(sha((stage / 'manifest.json').read_bytes()), data['manifest_sha256'])
        self.assertEqual(sha((stage / 'lexigen-synthetic.py').read_bytes()), PINS[LAUNCHER])
        self.assertEqual(sha((stage / 'transaction.bin').read_bytes()), PINS[TX])
        self.assertFalse(data['production_authorized'])
        return stage, data['manifest_sha256']

    def invoke(self, stage, pin, *options, **kwargs):
        return self.run_python([stage / 'lexigen-synthetic.py', *options, '--manifest-sha256', pin], cwd=stage, **kwargs)

    def assert_rejected(self, result):
        self.assertNotEqual(result.returncode, 0)
        if result.stdout.startswith(b'{'):
            data = json.loads(result.stdout)
            self.assertFalse(data['production_authorized'])
            self.assertNotIn('revisions', data)
            self.assertNotEqual(data.get('synthetic_smoke_completed'), True)

    def test_actual_stage_and_synthetic_sqlite_smoke(self):
        stage, pin = self.build()
        before = {p.name: sha(p.read_bytes()) for p in stage.iterdir()}
        verified = self.invoke(stage, pin, '--verify')
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertFalse(json.loads(verified.stdout)['synthetic_smoke_completed'])
        # Even an ambient Python import alias in a different directory is
        # ignored by -I. This synthetic marker is never the real project code.
        poison = self.root / 'poison'
        poison.mkdir()
        (poison / (TX)).write_text("raise AssertionError('ambient alias imported')\n", encoding='ascii')
        env = dict(os.environ, PYTHONPATH=str(poison))
        result = self.invoke(stage, pin, '--synthetic-smoke', env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertTrue(data['synthetic_smoke_completed'])
        self.assertEqual(data['revisions'], [dict(operation=op, revision=i, lookup_present=i != 3)
                                             for i, op in enumerate(('adopt', 'edit', 'revoke'), 1)])
        for k in ('production_authorized', 'execution_authorized', 'mutation_authorized',
                  'identity_authenticated', 'upstream_authorization_verified', 'formal_g0_accepted',
                  'legacy_entrypoints_included', 'global_execution_enforcement'):
            self.assertIs(data[k], False)
        self.assertEqual({p.name: sha(p.read_bytes()) for p in stage.iterdir()}, before)

    def test_legacy_paths_and_import_aliases_absent_in_real_subprocess(self):
        stage, _ = self.build()
        for name in (*ALIASES, 'tools', 'src', 'Cargo.toml', 'lexigen', 'lexigen.exe'):
            self.assertFalse((stage / name).exists())
            self.assertFalse((stage / (name + '.py')).exists())
            self.assertFalse((stage / (name + '.sh')).exists())
        code = ('import importlib.util,sys; sys.path.insert(0,sys.argv[1]); '
                'assert all(importlib.util.find_spec(n) is None for n in sys.argv[2:])')
        result = self.run_python(['-c', code, stage, *ALIASES], cwd=stage)
        self.assertEqual(result.returncode, 0, result.stderr)
        # The new bootstrap itself cannot be used as an importable API alias.
        result = self.run_python(['-c', "import importlib,sys;sys.path.insert(0,sys.argv[1]);importlib.import_module('lexigen-synthetic')", stage], cwd=stage)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'use the staged launcher', result.stderr)
        for name in ('product_user_query_resolve_v2.py', 'product_user_adoption_v2.py', 'product_user_lifecycle_v2.py'):
            missing = stage / 'tools' / name
            self.assertFalse(missing.exists())
            # Never execute an actual old script: only the verified absent path.
            self.assertNotEqual(self.run_python([missing, '--apply'], cwd=stage).returncode, 0)

    def test_unsupported_cli_and_arbitrary_paths(self):
        stage, pin = self.build()
        sentinel = self.root / 'synthetic-marker.txt'
        sentinel.write_bytes(b'unchanged public marker')
        for options in (('--resolve',), ('--adopt',), ('--edit',), ('--revoke',),
                        ('--lookup',), ('--history',), ('--apply',), ('--child',),
                        ('--inspect',), ('--synthetic-demo',), ('--synthetic-smoke', '--db-path', str(sentinel)),
                        ('--verify', '--command', 'arbitrary'), ('--verify', '--authorized'),
                        ('--verify', '--verify'), ('--verify', '--synthetic-smoke'), ('--ver',),
                        ('--verify', '--manifest-sha256', pin)):
            with self.subTest(options=options):
                self.assert_rejected(self.invoke(stage, pin, *options))
        self.assert_rejected(self.invoke(stage, '0' * 64, '--synthetic-smoke'))
        self.assert_rejected(self.invoke(stage, pin, '--synthetic-smoke', isolated=False))
        self.assert_rejected(self.run_python([self.builder, '--destination', str(sentinel)]))
        self.assertEqual(sentinel.read_bytes(), b'unchanged public marker')
        self.assertEqual({p.name for p in stage.iterdir()}, EXPECTED)

    def test_tampered_payload_extra_missing_and_resealed_manifest(self):
        stage, pin = self.build()
        payload = stage / 'transaction.bin'
        original = payload.read_bytes()
        # Malicious bytes are never executed; even a coherently resealed
        # manifest cannot change the launcher's embedded exact transaction pin.
        payload.write_bytes(b"raise AssertionError('tampered payload executed')\n")
        self.assert_rejected(self.invoke(stage, pin, '--synthetic-smoke'))
        manifest_path = stage / 'manifest.json'
        old_manifest = manifest_path.read_bytes()
        doc = json.loads(old_manifest)
        raw = payload.read_bytes()
        doc['files']['transaction.bin'] = dict(bytes=len(raw), sha256=sha(raw),
            git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest())
        forged = canonical(doc)
        manifest_path.write_bytes(forged)
        self.assert_rejected(self.invoke(stage, sha(forged), '--synthetic-smoke'))
        payload.write_bytes(original)
        manifest_path.write_bytes(old_manifest)
        duplicate = old_manifest.replace(b'"schema": 1', b'"schema": 1, "schema": 1')
        manifest_path.write_bytes(duplicate)
        self.assert_rejected(self.invoke(stage, sha(duplicate), '--synthetic-smoke'))
        manifest_path.write_bytes(old_manifest)
        extra = stage / 'product_user_adoption_v2.py'
        extra.write_bytes(b'# inert public synthetic marker, not legacy source\n')
        self.assert_rejected(self.invoke(stage, pin, '--synthetic-smoke'))
        extra.unlink()
        payload.unlink()
        self.assert_rejected(self.invoke(stage, pin, '--synthetic-smoke'))
        payload.mkdir()
        self.assert_rejected(self.invoke(stage, pin, '--synthetic-smoke'))
        payload.rmdir()
        payload.write_bytes(original)
        self.assertEqual(self.invoke(stage, pin, '--verify').returncode, 0)

    def test_builder_refuses_source_tamper_before_stage_creation(self):
        for name in (LAUNCHER, TX):
            source = self.root / 'tools' / name
            original = source.read_bytes()
            source.write_bytes(original + b'\n')
            self.assert_rejected(self.run_python([self.builder]))
            self.assertEqual(set(self.root.iterdir()), {self.root / 'tools'})
            source.write_bytes(original)
        stage, pin = self.build()
        self.assertEqual(self.invoke(stage, pin, '--verify').returncode, 0)

    def test_exact_bytes_hardlinked_payload_and_bootstrap_change_rejected(self):
        stage, pin = self.build()
        payload = stage / 'transaction.bin'
        original = payload.read_bytes()
        payload.unlink()
        # Even identical public bytes may not enter through a hardlink.
        os.link(self.root / 'tools' / TX, payload)
        self.assertEqual(payload.read_bytes(), original)
        self.assertGreater(payload.stat().st_nlink, 1)
        self.assert_rejected(self.invoke(stage, pin, '--synthetic-smoke'))
        payload.unlink()
        payload.write_bytes(original)
        launcher = stage / 'lexigen-synthetic.py'
        original = launcher.read_bytes()
        launcher.write_bytes(original + b'\n# harmless changed bootstrap bytes\n')
        self.assert_rejected(self.invoke(stage, pin, '--verify'))
        launcher.write_bytes(original)
        self.assertEqual(self.invoke(stage, pin, '--verify').returncode, 0)


if __name__ == '__main__':
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise RuntimeError('use python -I -B -S')
    unittest.main()
