"""Actual isolated CLI subprocesses, public fixture only."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import __main__ as workflow

ENTRY=Path(workflow.__file__).resolve()
QUERY='青い花の架空概念'
PREFIX=[QUERY,'除外 s0 s1','選択 melbau']


class Tests(unittest.TestCase):
    def invoke(self,lines,*,entry=ENTRY,options=None,isolated=True):
        command=[sys.executable,*(['-I','-B','-S'] if isolated else ['-B','-S']),str(entry),*(options or ['synthetic-demo'])]
        p=subprocess.run(command,input=('\n'.join(lines)+'\n').encode('utf8'),capture_output=True,timeout=150,check=False)
        text=p.stdout.decode('utf8');events=[]
        for line in text.splitlines():
            try:d=json.loads(line)
            except ValueError:continue
            if type(d) is dict and '状態' in d:events.append(d)
        return p,events,text

    def assert_no_authority(self,events,text):
        self.assertFalse(re.search(r'\b[0-9a-f]{64}\b',text),'internal digest leaked')
        for d in events:
            for key,val in workflow.FLAGS.items():
                if key in d:self.assertIs(d[key],val)

    def test_actual_lifecycle_with_recreated_harness_and_service(self):
        p,e,t=self.invoke(PREFIX+['承認','実行','履歴','検索 melbau','編集','承認','実行',
            '取消','承認','実行','検索 melbau','履歴','終了'])
        self.assertEqual(p.returncode,0,p.stderr.decode('utf8',errors='replace'));self.assertEqual(p.stderr,b'')
        self.assert_no_authority(e,t)
        rows=[x for x in e if x['状態']=='合成操作完了'];self.assertEqual([x['操作'] for x in rows],['adopt','edit','revoke'])
        self.assertEqual([x['版'] for x in rows],[1,2,3]);self.assertEqual([len(x['履歴']) for x in rows],[1,2,3])
        self.assertEqual([x['完全一致'] is not None for x in rows],[True,True,False])
        self.assertEqual([x['操作'] for x in rows[-1]['履歴']],['採用','編集','取消'])
        self.assertEqual([x['状態'] for x in e].count('承認準備済み'),3)
        self.assertEqual(e[-1]['合成完了件数'],3)
        self.assertEqual([x['結果'] for x in e if x['状態']=='完全一致検索'][-1],None)

    def test_exact_existing_precedes_composition(self):
        p,e,t=self.invoke(['青い','除外 s0 s1','承認','実行'])
        self.assertEqual(p.returncode,0);self.assertEqual(e[-1]['状態'],'既存語優先')
        self.assertEqual(e[-1]['候補'][0]['語'],'blanu');self.assertFalse(e[-1]['生成'])
        self.assertNotIn('合成操作完了',[x['状態'] for x in e]);self.assert_no_authority(e,t)

    def test_nonexact_existing_selection(self):
        p,e,t=self.invoke([QUERY,'既存 s1'])
        self.assertEqual(p.returncode,0);self.assertEqual(e[-1]['候補'][0]['語'],'xrula')
        self.assertEqual(e[-1]['状態'],'既存語選択');self.assert_no_authority(e,t)

    def test_incomplete_dismissal_or_candidate_substitution_rejected(self):
        for lines in ([QUERY,'除外 s0'],[QUERY,'除外 s0 s0'],[QUERY,'除外 s0 s1','選択 blanu']):
            with self.subTest(lines=lines):
                p,e,t=self.invoke(lines);self.assertEqual(p.returncode,2);self.assertEqual(e[-1]['状態'],'拒否')
                self.assertNotIn('合成操作完了',[x['状態'] for x in e]);self.assert_no_authority(e,t)

    def test_consent_refusal_and_missing_execution(self):
        for suffix in (['拒否'],['実行'],['承認','拒否'],['承認']):
            with self.subTest(suffix=suffix):
                p,e,t=self.invoke(PREFIX+suffix);self.assertEqual(p.returncode,2);self.assertEqual(e[-1]['状態'],'拒否')
                self.assertNotIn('合成操作完了',[x['状態'] for x in e]);self.assert_no_authority(e,t)

    def test_edit_refusal_does_not_apply_edit(self):
        p,e,t=self.invoke(PREFIX+['承認','実行','編集','拒否'])
        self.assertEqual(p.returncode,2);self.assertEqual(e[-1]['合成完了件数'],1)
        self.assertEqual([x['操作'] for x in e if x['状態']=='合成操作完了'],['adopt']);self.assert_no_authority(e,t)

    def test_source_tamper_before_compile_and_unsupported_cli(self):
        with tempfile.TemporaryDirectory(prefix='public-workflow-source-test-') as d:
            path=Path(d).resolve()/'tools';path.mkdir();entry=path/ENTRY.name;entry.write_bytes(ENTRY.read_bytes())
            (path/'run_product_v3_official_admission.py').write_bytes(b'raise AssertionError("untrusted source executed")\n')
            p,e,t=self.invoke([],entry=entry);self.assertEqual(p.returncode,2);self.assertEqual(e[-1]['状態'],'拒否')
            self.assertNotIn(b'untrusted source executed',p.stderr)
        for options in (['synthetic-demo','--db-path','arbitrary'],['production'],['synthetic-demo','--bundle-sha256','a'*64]):
            p,_,_=self.invoke([],options=options);self.assertEqual(p.returncode,2)
        p,e,t=self.invoke([],isolated=False);self.assertEqual(p.returncode,2);self.assert_no_authority(e,t)

    def test_offline_guard(self):
        for name in ('socket.connect','socket.getaddrinfo','os.system','os.exec','sqlite3.load_extension'):
            with self.assertRaises(PermissionError):workflow.offline(name,())

    def test_partial_dependency_actual_admission(self):
        r=workflow.module('product_runtime_admission_v2');f=workflow.module('test_product_runtime_admission_v2')
        prior=workflow.module('test_product_v2_execution_boundary');route=workflow.module('test_product_v2_route_gate')
        q=f.fixture_inputs();b=f.fixture_inputs('bekko/a8m')
        primary=route.bundle(route.pack(prior.prospective(q),q))
        def check():
            raw=workflow.joint_envelope('resolve',primary,workflow.companion_bundle(r,b))
            p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),'admission','--bundle-sha256',r.sha(raw)],
                input=raw,capture_output=True,timeout=150,check=False)
            self.assertEqual(p.returncode,2,p.stderr);self.assertEqual(p.stderr,b'')
            return json.loads(p.stdout)
        out=check();self.assertEqual(out['status'],'BLOCKED');self.assertEqual(out['検証済み宣言数'],706)
        self.assertEqual(out['不足固定依存'],['onnxruntime']);self.assertEqual(out['不足選択依存'],['onnxruntime','psutil'])
        self.assertEqual(out['到達不能候補数'],10);self.assertFalse(out['execution_authorized'])
        receipt=r.parse(b['receipt_bytes'])
        edge=next(e for e in receipt['decisions'] if e['parent']=='anyio' and e['child']=='typing-extensions')
        edge.update(marker_decision='inactive',version_decision='not-applicable')
        f.replace_doc(b,'receipt',receipt);f.reseal_policy(b)
        out=check();self.assertEqual(out['状態'],'拒否');self.assertNotIn('検証済み宣言数',out)
        self.assertFalse(out['execution_authorized'])

