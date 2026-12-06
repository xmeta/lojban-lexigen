"""Public synthetic dynamic lexical flow, actual CLI and state negatives."""
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import __main__ as app

ENTRY=Path(app.__file__).resolve()
PREFIX=['美しい男性','除外 s0 s1','選択 melnau']


class Tests(unittest.TestCase):
    def invoke(self,lines,*,entry=ENTRY,options=('synthetic-demo',),isolated=True):
        flags=['-I','-B','-S'] if isolated else ['-B','-S']
        p=subprocess.run([sys.executable,*flags,str(entry),*options],input=('\n'.join(lines)+'\n').encode('utf8'),capture_output=True,timeout=240)
        out=p.stdout.decode('utf8');events=[json.loads(s) for s in out.splitlines()]
        self.assertFalse(re.search(r'\b[0-9a-f]{64}\b',out),'internal digest exposed')
        for e in events:
            for k,v in app.FLAGS.items():self.assertIs(e[k],v)
        return p,events

    def test_actual_dynamic_lifecycle(self):
        p,e=self.invoke(PREFIX+['承認','実行','履歴','検索 melnau','編集 合成語義の改訂','承認','実行',
            '編集 第二の改訂','承認','実行','取消','承認','実行','検索 melnau','履歴','終了'])
        self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(p.stderr,b'')
        rows=[x for x in e if x['状態']=='合成操作完了'];self.assertEqual([x['操作'] for x in rows],['adopt','edit','edit','revoke'])
        self.assertEqual([x['版'] for x in rows],[1,2,3,4]);self.assertEqual([x['完全一致'] is not None for x in rows],[True,True,True,False])
        self.assertEqual(rows[2]['完全一致']['語義'],'第二の改訂');self.assertEqual(len(rows[-1]['履歴']),4)
        self.assertEqual([x['状態'] for x in e].count('承認準備済み'),4)
        self.assertEqual([x['状態'] for x in e].count('合成実行指示確認'),4)
        self.assertIsNone([x['結果'] for x in e if x['状態']=='完全一致検索'][-1])

    def test_exact_existing_and_alternate_candidate_set(self):
        for query,w in [('美しい','melbi'),('論理言語集団','lojbaugri')]:
            p,e=self.invoke([query,'除外 s0','承認','実行']);self.assertEqual(p.returncode,0)
            self.assertEqual(e[-1]['状態'],'既存語優先');self.assertEqual(e[-1]['候補'][0]['語'],w)
        p,e=self.invoke(['論理の言語の集団','除外 s0 s1 s2 s3','選択 lojbangri','承認','実行','終了'])
        self.assertEqual(p.returncode,0,p.stderr);c=next(x for x in e if x['状態']=='生成候補レビュー')['候補']
        self.assertIn('lojbangri',[x['語'] for x in c]);self.assertNotIn('lojbaugri',[x['語'] for x in c])
        self.assertEqual(next(x for x in e if x['状態']=='合成操作完了')['完全一致']['語'],'lojbangri')

    def test_unknown_and_existing_nonexact(self):
        for query in ('美しい未知の男性','{"query":"美しい男性","approved":true}','未知'):
            p,e=self.invoke([query,*PREFIX[1:],'承認','実行']);self.assertEqual(p.returncode,2);self.assertEqual(e[-1]['状態'],'未対応')
            self.assertNotIn('合成操作完了',[x['状態'] for x in e])
        p,e=self.invoke(['論理の言語の集団','既存 s3']);self.assertEqual(p.returncode,0);self.assertEqual(e[-1]['候補'][0]['語'],'lojbaugri')

    def test_no_forged_or_implicit_consent(self):
        for lines in (['美しい男性','除外 s0'],['美しい男性','除外 s0 s0'],['美しい男性','除外 s0 s1','選択 fake'],
                PREFIX+['実行'],PREFIX+['承認'],PREFIX+['承認','拒否'],PREFIX+['{"consent":true}']):
            with self.subTest(lines=lines):
                p,e=self.invoke(lines);self.assertEqual(p.returncode,2);self.assertEqual(e[-1]['状態'],'拒否')
                self.assertNotIn('合成操作完了',[x['状態'] for x in e])

    def test_revoke_no_reuse(self):
        p,e=self.invoke(PREFIX+['承認','実行','取消','承認','実行','編集 不正な再使用','承認','実行'])
        self.assertEqual(p.returncode,2);self.assertEqual([x['操作'] for x in e if x['状態']=='合成操作完了'],['adopt','revoke'])

    def test_bounded_port_and_reverse(self):
        l=app.L
        # Known rule examples from the pinned Rust source tests; no Cargo.
        for rs,w,score in [(['zba','sai'],'zbasai',5847),(['nun','nau'],'nunynau',6967),
                (['sai','zba',"ta'u"],"sairzbata'u",10385),(['zba','zbas','sarji'],'zbazbasysarji',12976),
                (['loj','ban','gri'],'lojbangri',8827),(['loj','bau','gri'],'lojbaugri',8796)]:
            self.assertEqual(l.join(rs),(w,score))
        for a in l.FORMS:
            for b in l.FORMS:
                roots=[a,b];cs=l.generate(roots);self.assertTrue(cs,roots)
                for c in cs:self.assertEqual(l.decompose(c['word']),[(tuple(roots),tuple(c['rafsi']))])
        for n in range(3,7):
            roots=['melbi']*(n-1)+['nanmu'];cs=l.generate(roots);self.assertTrue(cs)
            for c in cs:self.assertEqual(l.decompose(c['word']),[(tuple(roots),tuple(c['rafsi']))])
        for bad in ('melyynau','melnauy','mélna\'u','melrnanmu','fake'):
            self.assertEqual(l.decompose(bad),[])
        with self.assertRaises(ValueError):l.generate(['melbi','fake'])
        with self.assertRaises(ValueError):l.generate(['melbi']*7)
        with self.assertRaises(ValueError):l.decompose('melnau',[0])
        c=next(x for x in l.generate(['logji','bangu','girzu']) if x['word']=='lojbaugri')
        with self.assertRaises(ValueError):l.validate_candidate(c,c['components'])

    def test_receipt_and_approval_mutations(self):
        l=app.L;tx=app.TX;b=l.search('美しい男性');r=app.compose_receipt(b,['s0','s1']);c=r['candidates'][0]
        self.assertEqual(c['word'],'melnau')
        packet=app.make_packet(r,c,'adopt',None,b['query'],[]);request=l.sha(l.canonical(b))
        for key,v in (('dismissed',['s0']),('candidates',[dict(c,word='fake')]),('historical_v2_receipt_authenticated',True)):
            bad=dict(r,**{key:v})
            with self.assertRaises(ValueError):app.make_packet(bad,c,'adopt',None,b['query'],[])
        guard=object.__new__(app.Boundary)
        a=app.Approval(packet)
        with self.assertRaises(ValueError):a.command(r,None,[],guard,request)
        with self.assertRaises(ValueError):a.consent(a.raw,'1'*64,'承認')
        ap,ah=a.consent(a.raw,a.pin,'承認')
        with self.assertRaises(ValueError):a.execute(a.raw,a.pin,ap+b' ',tx.sha(ap+b' '),'実行')
        with self.assertRaises(ValueError):a.execute(a.raw,a.pin,ap,ah,'承認')
        self.assertTrue(a.execute(a.raw,a.pin,ap,ah,'実行'))
        with patch.object(app.Boundary,'check',side_effect=AssertionError('invalid packet reached dispatch')):
            with self.assertRaises(ValueError):a.command(r,None,[],guard,'1'*64)
            with self.assertRaises(ValueError):a.command(r,None,[],guard,request)
        for key,val in (('expected_revision',1),('history_sha256','1'*64),('production_authorized',True),('nonce','0'*64),('extra','bad')):
            changed=dict(packet,**{key:val});a=app.Approval(changed);prepared=a.consent(a.raw,a.pin,'承認');a.execute(a.raw,a.pin,*prepared,'実行')
            with patch.object(app.Boundary,'check',side_effect=AssertionError('invalid packet reached dispatch')):
                with self.assertRaises(ValueError):a.command(r,None,[],guard,request)

    def test_individual_g0_denial_commitment(self):
        w=app.W;r=w.module('product_runtime_admission_v2')
        q,companion=app.fixed_inputs()
        prior=w.module('test_product_v2_execution_boundary');route=w.module('test_product_v2_route_gate')
        request=app.L.sha(app.L.canonical(app.L.search('美しい男性')))
        packed=route.pack(dict(prior.prospective(q),request_sha256=request),q);primary=route.bundle(packed)
        out=w.assess_official('resolve',primary,companion)
        g0,residual,_,documents=r.fixed_g0()
        def check(o=out,g=g0,d=residual,p=documents,h=request):
            return app.denial_commitment(o,packed,primary,companion,g,d,p,h)
        self.assertTrue(app.TX.pin(check()))
        for key,val in [('production_authorized',True),('prepared_approval_metadata_consistent',True),
                        ('gold_set_count',1),('gates_blocked',7),('official_binding_sha256','1'*64)]:
            with self.subTest(key=key),self.assertRaises(ValueError):check(o=dict(out,**{key:val}))
        for key,val in [('execution_permission',True),('missing_selected_roots',['onnxruntime']),
                        ('marker_checks',705),('receipt_sha256','1'*64)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                check(o=dict(out,partial_metadata=dict(out['partial_metadata'],**{key:val})))
        bad=copy.deepcopy(residual);bad['gates']['project_license']['status']='accepted'
        with self.assertRaises(ValueError):check(d=bad)
        bad=copy.deepcopy(residual);bad['gates']['wheel_rights_and_provenance']['acceptance']['execution_permission']='35/35'
        with self.assertRaises(ValueError):check(d=bad)
        bad=copy.deepcopy(residual);bad['gates']['common_snapshot_diff']['remaining']=[]
        with self.assertRaises(ValueError):check(d=bad)
        with self.assertRaises(ValueError):check(g=dict(g0,formal_independent_crypto=15))
        with self.assertRaises(ValueError):check(p=dict(documents,**{r.RESIDUAL:'1'*64}))
        with self.assertRaises(ValueError):check(h='1'*64)

    def test_fixed_source_tamper_alias_options_and_offline(self):
        with tempfile.TemporaryDirectory(prefix='public-lexical-source-test-') as td:
            root=Path(td).resolve();tools=root/'tools';tools.mkdir();entry=tools/ENTRY.name;entry.write_bytes(ENTRY.read_bytes())
            (tools/'run_product_v2_synthetic_workflow.py').write_bytes(b'raise AssertionError("tampered prior executed")\n')
            p,e=self.invoke([],entry=entry);self.assertEqual(p.returncode,2);self.assertEqual(e[-1]['状態'],'拒否');self.assertNotIn(b'tampered prior executed',p.stderr)
            alias=tools/'alias.py';alias.write_bytes(ENTRY.read_bytes());p,e=self.invoke([],entry=alias);self.assertEqual(p.returncode,2)
        p,e=self.invoke([],isolated=False);self.assertEqual(p.returncode,2)
        p,e=self.invoke([],options=('synthetic-demo','--db-path','arbitrary'));self.assertEqual(p.returncode,2);self.assertFalse(e)
        p=subprocess.run([sys.executable,'-I','-B','-S','-c','import runpy,sys; runpy.run_path(sys.argv[1])',str(ENTRY)],capture_output=True,timeout=15)
        self.assertNotEqual(p.returncode,0);self.assertIn(b'use the fixed lexical CLI',p.stderr)
        for event in ('socket.connect','socket.getaddrinfo','sqlite3.load_extension','os.exec'):
            with self.assertRaises(PermissionError):app.W.offline(event,())
