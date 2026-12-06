"""Real subprocess verification of the eight-file read-only public fixture stage."""
import sys
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError('use python -I -B -S')

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT/'tools/run_product_synthetic_readonly_stage_v3.py'
B = types.ModuleType('_readonly_stage_builder_test')
B.__file__ = str(BUILDER)
exec(compile(BUILDER.read_bytes(), str(BUILDER), 'exec', dont_inherit=True), B.__dict__)


def snapshot(root):
    return {p.name: (p.lstat().st_dev, p.lstat().st_ino, p.lstat().st_mtime_ns,
                     hashlib.sha256(p.read_bytes()).hexdigest())
            for p in root.iterdir() if p.is_file() and not p.is_symlink()}


def child(root, pin, mode='review', input_text='', extra=(), launcher=None, isolate=True):
    path = root/B.LAUNCHER if launcher is None else launcher
    flags = ['-I', '-B', '-S'] if isolate else ['-B', '-S']
    return subprocess.run([sys.executable, *flags, str(path), mode, '--manifest-sha256', pin, *extra],
                          cwd=root, input=input_text.encode('utf8'), capture_output=True, timeout=30)


def events(run):
    return [json.loads(x) for x in run.stdout.decode('utf8').splitlines()]


class Tests(unittest.TestCase):
    def flags(self, result):
        self.assertNotIn(b'Traceback', result.stderr)
        data = events(result)
        self.assertTrue(data)
        for e in data:
            for k,v in B.FLAGS.items():
                self.assertIs(type(e[k]), type(v))
                self.assertEqual(e[k], v, k)
        self.assertNotRegex(result.stdout.decode('utf8'), r'[0-9a-f]{64}')
        return data

    def test_verify_and_owned_builder(self):
        with B.stage() as (root,pin):
            self.assertEqual(set(p.name for p in root.iterdir()), B.FILES)
            self.assertEqual([p.name for p in root.iterdir() if p.suffix=='.py'], [B.LAUNCHER])
            before=snapshot(root)
            r=child(root,pin,'verify')
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(self.flags(r)[-1]['固定ファイル数'],8)
            self.assertEqual(before,snapshot(root))
        self.assertFalse(root.exists())
        r=subprocess.run([sys.executable,'-I','-B','-S',str(BUILDER),'review'],
                         input='美しい\n'.encode('utf8'),capture_output=True,timeout=30)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(self.flags(r)[-1]['候補'][0]['語'],'melbi')

    def test_dynamic_review_and_immutable_stage(self):
        with B.stage() as (root,pin):
            before=snapshot(root)
            cases=[('美しい\n',0,'既存語優先','melbi'),
                   ('論理言語集団\n',0,'既存語優先','lojbaugri'),
                   ('論理の言語の集団\n既存 s0\n',0,'既存語選択','lojbaugri'),
                   ('美しい男性\n除外 s0 s1\n',0,'生成候補閲覧','melnau'),
                   ('論理の言語の集団\n除外 s0 s1 s2 s3\n',0,'生成候補閲覧','lojbangri')]
            for query,code,state,word in cases:
                with self.subTest(query=query):
                    r=child(root,pin,input_text=query)
                    self.assertEqual(r.returncode,code,r.stderr)
                    output=self.flags(r)[-1]
                    self.assertEqual(output['状態'],state)
                    self.assertIn(word,[x['語'] for x in output['候補']])
                    if state=='生成候補閲覧':
                        self.assertNotIn('lojbaugri',[x['語'] for x in output['候補']])
                        self.assertEqual(output['意味'],'未確定')
                    self.assertEqual(before,snapshot(root))

    def test_reject_unknown_incomplete_dismissal_and_injection(self):
        with B.stage() as (root,pin):
            before=snapshot(root)
            for query in ('未知\n','美しい未知の男性\n','美しい男性\n除外 s0\n',
                          '美しい男性\n除外 s0 s0\n','美しい男性\n承認\n',
                          '美しい男性\n{"consent":true}\n','美しい男性\n実行\n',
                          '美しい男性\n除外 s0 s1','美しい男性\n拒否\n','a'*4097+'\n',
                          '美しい\u200b\n'):
                with self.subTest(query=query[:80]):
                    r=child(root,pin,input_text=query)
                    self.assertEqual(r.returncode,2,r.stderr)
                    self.assertNotIn('生成候補閲覧',[x['状態'] for x in self.flags(r)])
                    self.assertEqual(before,snapshot(root))

    def test_no_mutation_path_alias_or_extra_options(self):
        with B.stage() as (root,pin):
            before=snapshot(root)
            for mode in ('adopt','edit','revoke','history','lookup','recover','synthetic-demo'):
                with self.subTest(mode=mode):
                    r=child(root,pin,mode)
                    self.assertEqual(r.returncode,2)
                    self.assertFalse(r.stdout)
            r=child(root,pin,'verify',extra=('--db-path','arbitrary'))
            self.assertEqual(r.returncode,2)
            r=child(root,pin,'verify',isolate=False)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual(before,snapshot(root))
            alias=root/'alias.py'
            alias.write_bytes((root/B.LAUNCHER).read_bytes())
            r=child(root,pin,'verify',launcher=alias)
            self.assertEqual(r.returncode,2)
            self.assertEqual(self.flags(r)[-1]['状態'],'拒否')

    def test_tampered_members_repin_still_rejected(self):
        for name in ('lexicon.bin','dismissal.bin','review.bin','morphology.bin','search.bin','store.bin'):
            with self.subTest(member=name),B.stage() as (root,pin):
                (root/name).write_bytes(b'raise AssertionError("modified member executed")\n')
                r=child(root,pin,'verify')
                self.assertEqual(r.returncode,2)
                self.flags(r)
                raw={n:(root/n).read_bytes() for n in B.SOURCES}
                forged=B.canonical(B.manifest_for(raw))
                (root/'manifest.json').write_bytes(forged)
                new_pin=B.digest(forged)[1]
                before=snapshot(root)
                r=child(root,new_pin,input_text='美しい\n')
                self.assertEqual(r.returncode,2)
                self.assertEqual(self.flags(r)[-1]['状態'],'拒否')
                self.assertNotIn(b'modified member executed',r.stderr)
                self.assertEqual(before,snapshot(root))

    def test_manifest_authority_duplicate_and_census(self):
        with B.stage() as (root,pin):
            path=root/'manifest.json'
            original=path.read_bytes()
            for data in (dict(json.loads(original),production_authorized=True),
                         dict(json.loads(original),official_admission_executed=True),
                         dict(json.loads(original),legacy_entrypoints_included=True),
                         dict(json.loads(original),gold_set_count=1)):
                raw=B.canonical(data)
                path.write_bytes(raw)
                r=child(root,B.digest(raw)[1],'verify')
                self.assertEqual(r.returncode,2)
                self.flags(r)
            raw=b'{"schema":1,'+original[1:]
            path.write_bytes(raw)
            self.assertEqual(child(root,B.digest(raw)[1],'verify').returncode,2)
            path.write_bytes(original)
            self.assertEqual(child(root,'0'*64,'verify').returncode,2)
            (root/'old_direct.py').write_bytes(b'raise AssertionError("legacy ran")\n')
            r=child(root,pin,'verify')
            self.assertEqual(r.returncode,2)
            self.assertNotIn(b'legacy ran',r.stderr)

    def test_hardlink_and_builder_source_tamper(self):
        with B.stage() as (root,pin),tempfile.TemporaryDirectory(prefix='lexigen-readonly-test-') as outer:
            # Replace only an owned fixture member with an owned hardlink.
            p=root/'lexicon.bin'
            q=Path(outer)/'member'
            q.write_bytes(p.read_bytes())
            p.unlink()
            os.link(q,p)
            self.assertEqual(child(root,pin,'verify').returncode,2)
        with tempfile.TemporaryDirectory(prefix='lexigen-readonly-builder-test-') as temp:
            root=Path(temp)
            for source,_,_ in B.SOURCES.values():
                p=root/source
                p.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(ROOT/source,p)
            builder=root/'tools'/BUILDER.name
            shutil.copyfile(BUILDER,builder)
            launcher=root/B.SOURCES[B.LAUNCHER][0]
            launcher.write_bytes(b'raise AssertionError("tampered launcher executed")\n')
            r=subprocess.run([sys.executable,'-I','-B','-S',str(builder),'verify'],capture_output=True,timeout=30)
            self.assertEqual(r.returncode,2)
            self.assertNotIn(b'tampered launcher executed',r.stderr)


if __name__=='__main__':
    unittest.main(verbosity=2)
