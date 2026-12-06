"""Synthetic v2 resolve receipt tests; never invoke Q, WSL, or a real DB."""
from contextlib import ExitStack, redirect_stdout
import copy
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import product_user_query as v1
import product_user_query_dismissal_v2 as policy
import product_user_query_resolve_v2 as v2

raw=v1.raw
o=v1.o
u=v1.u


class ResolveV2Tests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack()
        self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.base=self.root/".local-user-query"
        self.base.mkdir()
        self.v2base=self.root/".local-user-query-dismissal-v2"
        self.v2base.mkdir()
        for module,key,value in ((v1,"ROOT",self.root),(v1,"BASE",self.base),
                                 (v2,"ROOT",self.root),(v2,"BASE",self.v2base),
                                 (raw,"ROOT",self.root),(raw,"FIXED_ROOT",str(self.root))):
            self.stack.enter_context(patch.object(module,key,value))
        self.q=dict(query="青い花の架空概念",hints=[],retrieval="lexical",index_sha256=None,embedding_sha256=None)
        self.qp=v1.write(v1.request_path(1),self.q)
        self.oldpins=dict(request_sha256=self.qp,r_build_sha256="b"*64)
        oldsrc={"fixture":"c"*64}
        self.oldinputs=dict(request=self.q,request_sha256=self.qp,build={"fixture":True},source_sha256=oldsrc,
                            db_sha256="d"*64,gismu_sha256="e"*64,rafsi_sha256="f"*64)
        self.src=dict(oldsrc,**{k:"a"*64 for k in v2.NEW})
        self.stack.enter_context(patch.object(v1,"fixed",return_value=self.oldinputs))
        self.stack.enter_context(patch.object(v2,"sources",return_value=self.src))
        self.gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=4*o.GIB,
                       gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
        self.resources=dict(cpu_percent=20,available_ram_bytes=4*o.GIB,disk_free_bytes=10*o.GIB)
        self.net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,
                      ipv6_nonloopback_usable_routes=0)
        self.probe=dict(ipv4=101,ipv6=99)
        self.existing=[self.allowed("s0","blanu","青い"),self.allowed("s1","xrula","花")]
        self.roots=[self.allowed("g0","melbi","美しい"),self.allowed("g1","bangu","言語")]
        self.req=dict(schema_version=1,query=self.q["query"],hints=[],corpus_sha256="1"*64,
                      provenance_sha256="2"*64,retrieval="lexical",existing=self.existing,roots=self.roots)
        self.reqpin=raw.sha(json.dumps(self.req,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8"))
        self.baseline=dict(request=self.req,request_sha256=self.reqpin,result=dict(
            outcome="ambiguous",existing_candidates=[self.evidence(a) for a in self.existing],new_candidates=[],
            model_status="not_requested",semantic_status="unknown",place_status="unknown",syntax_status="unknown",
            approval_status="unapproved",reason=raw.BASE_REASON))
        self.oldraw=raw.wire(self.baseline)
        self.bp=self.inspect_receipt()
        self.sel=dict(scope=policy.SCOPE,request_sha256=self.qp,baseline_evidence_sha256=self.bp,
                      baseline_request_sha256=self.reqpin,baseline_stdout_sha256=raw.sha(self.oldraw),
                      mode="compose",dismissed_existing_ids=["s0","s1"],ids=["g0","g1"],
                      relation="modifier_of_head",definition="合成語義")
        self.sp=v1.write(v2.selection_path(1),self.sel)
        self.pins=dict(self.oldpins,baseline_evidence_sha256=self.bp,selection_sha256=self.sp)
        self.f,self.draft,_=v2.inputs(1,self.pins)
        dec=self.draft["decision"]["selection"]
        self.replay=dict(request=copy.deepcopy(self.req),request_sha256=self.reqpin,result=dict(
            self.baseline["result"],outcome="ambiguous",model_status="untrusted_decision_validated",
            selected_existing=[],component_evidence=[self.evidence(a) for a in self.roots],
            new_candidates=[dict(word="melbau",components=["melbi","bangu"],rafsi=["mel","bau"],score=100)],
            model_requested_decision="compose",proposed_relation=dec["relation"],proposed_definition=dec["definition"],
            proposed_places=[],proposed_place_evidence=[],proposed_examples=[],uncertainty=dec["uncertainty"],
            grounded_detail_drafts=[raw.grounded_draft(self.roots[-1]["row"],"melbau",True)],
            gismu_sha256=self.oldinputs["gismu_sha256"],rafsi_sha256=self.oldinputs["rafsi_sha256"],
            morphology_scope=raw.MORPH_SCOPE,reason=raw.COMPOSE_REASON))

    @staticmethod
    def allowed(id,word,gloss):
        return dict(id=id,row=dict(source_id="fixture",sense_id=id,word=word,language="ja",kind="gismu",gloss=gloss))

    @staticmethod
    def evidence(a):
        row=a["row"]
        return dict(candidate_id=a["id"],row=row,definition_evidence=raw.definition_evidence(row),approval=None,
                    manifests=[dict(schema_version=1,sha256="a"*64,row_count=4,source_id="fixture",language="ja",
                                    canonical_url="https://example.invalid/fixture",revision=None,license_status="local_use_permitted")])

    @staticmethod
    def proc(cmd,data,err=b""):
        return dict(exit_code=0,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,
                    command_sha256=raw.sha(raw.wire(cmd)),streams=dict(stdout=raw.identity(data),stderr=raw.identity(err)))

    def stage(self,d,stage,data,cmd):
        (d/stage).mkdir()
        out,err=v1.stage_paths(d,stage)
        raw.write_new(out,data)
        raw.write_new(err,b"")
        return self.proc(cmd,data)

    def outer(self,d,ch,cmd):
        data=b"net:[1]\n"+u.canonical(dict(child_sha256=ch,complete=True))
        raw.write_new(d/"outer-stdout.bin",data)
        raw.write_new(d/"outer-stderr.bin",b"")
        return self.proc(cmd,data)

    def inspect_receipt(self,n=1):
        d=v1.folder(n,"inspect")
        d.mkdir()
        for name in ("home","tmp"):(d/name).mkdir()
        a=dict(scope=v1.SCOPE,attempt=n,mode="inspect",pins=self.oldpins,host=self.gate,
               disk_free_bytes=10*o.GIB,inputs=self.oldinputs,selection=None)
        ap=v1.write(d/"admission.json",a)
        processes={"baseline":self.stage(d,"baseline",self.oldraw,v1.command(n,self.q))}
        c=dict(v1.FLAGS,scope=v1.SCOPE,attempt=n,mode="inspect",admission_sha256=ap,complete=True,
               processes=processes,namespace=self.net,route_probe=self.probe,
               wsl_stages={k:self.resources for k in ("prerequisites","baseline","post")})
        ch=v1.write(d/"child.json",c)
        h=dict(v1.FLAGS,scope=v1.SCOPE,attempt=n,mode="inspect",pins=self.oldpins,complete=True,
               admission_sha256=ap,child_sha256=ch,outer_process=self.outer(d,ch,v1.outer_command(n,"inspect",ap)),
               post_host=self.gate,post_disk_free_bytes=10*o.GIB)
        return v1.write(d/"evidence.json",h)

    def admission(self):
        d=v2.folder(1)
        d.mkdir()
        ap=v1.write(d/"admission.json",dict(scope=v2.SCOPE,attempt=1,pins=self.pins,host=self.gate,
                    disk_free_bytes=10*o.GIB,inputs=self.f,dismissal=self.draft))
        return d,ap

    def v2_receipt(self,*,fresh=None,replay=None,decision=None,child_change=None,host_change=None):
        d,ap=self.admission()
        for n in ("home","tmp"):(d/n).mkdir()
        raw.write_new(d/"decision.json",u.canonical(self.draft["decision"]) if decision is None else decision)
        values={"baseline":self.oldraw if fresh is None else fresh,
                "replay":raw.wire(self.replay if replay is None else replay)}
        processes={stage:self.stage(d,stage,data,v2.command(1,d,self.q,stage)) for stage,data in values.items()}
        c=dict(v2.FLAGS,scope=v2.SCOPE,attempt=1,admission_sha256=ap,complete=True,processes=processes,
               namespace=self.net,route_probe=self.probe,wsl_stages={k:self.resources for k in ("prerequisites",*v2.STAGES,"post")})
        if child_change:child_change(c)
        ch=v1.write(d/"child.json",c)
        h=dict(v2.FLAGS,scope=v2.SCOPE,attempt=1,pins=self.pins,complete=True,admission_sha256=ap,child_sha256=ch,
               outer_process=self.outer(d,ch,v2.outer_command(1,ap)),post_host=self.gate,post_disk_free_bytes=10*o.GIB)
        if host_change:host_change(h)
        return v1.write(d/"evidence.json",h)

    def test_complete_receipt_binds_actual_v1_validator_and_no_adoption(self):
        ep=self.v2_receipt()
        v=v2.verify_completed(1,self.pins,ep)
        self.assertEqual(v["scope"],v2.SCOPE)
        self.assertNotEqual(v["scope"],v1.SCOPE)
        self.assertTrue(v["explicit_dismissal"])
        self.assertFalse(v["adoption_eligible"])
        self.assertFalse(v["approval"])
        self.assertFalse(v["auto_published"])
        self.assertEqual(v["baseline_sha256"],raw.sha(self.oldraw))
        self.assertEqual(v["replay_sha256"],raw.sha(raw.wire(self.replay)))
        self.assertEqual(v["dismissal"]["dismissed_existing_ids"],["s0","s1"])
        self.assertEqual(v["result"]["result"]["existing_candidates"],self.baseline["result"]["existing_candidates"])
        self.assertEqual(v["result"]["result"]["outcome"],"ambiguous")
        self.assertFalse(v1.verify_completed(1,"inspect",self.oldpins,self.bp)["explicit_selection"])
        with self.assertRaises((ValueError,OSError)):
            v1.verify_completed(1,"resolve",self.pins,ep)

    def test_fresh_process_receipt_recomputed_but_bytes_changed(self):
        ep=self.v2_receipt(fresh=self.oldraw+b" ")
        with self.assertRaisesRegex(ValueError,"fresh_baseline_changed"):
            v2.verify_completed(1,self.pins,ep)

    def test_replay_cannot_drop_existing_evidence(self):
        r=copy.deepcopy(self.replay)
        r["result"]["existing_candidates"].pop()
        ep=self.v2_receipt(replay=r)
        with self.assertRaisesRegex(ValueError,"user_existing_changed"):
            v2.verify_completed(1,self.pins,ep)

    def test_replay_cannot_promote_to_proposed(self):
        r=copy.deepcopy(self.replay)
        r["result"]["outcome"]="proposed"
        ep=self.v2_receipt(replay=r)
        with self.assertRaisesRegex(ValueError,"user_outcome_binding"):
            v2.verify_completed(1,self.pins,ep)

    def test_replay_cannot_return_existing_word_as_new(self):
        r=copy.deepcopy(self.replay)
        r["result"]["new_candidates"][0]["word"]="blanu"
        ep=self.v2_receipt(replay=r)
        with self.assertRaisesRegex(ValueError,"v2_existing_word_collision"):
            v2.verify_completed(1,self.pins,ep)

    def test_replay_cannot_change_components(self):
        r=copy.deepcopy(self.replay)
        r["result"]["new_candidates"][0]["components"]=["bangu","melbi"]
        ep=self.v2_receipt(replay=r)
        with self.assertRaisesRegex(ValueError,"user_candidate_binding"):
            v2.verify_completed(1,self.pins,ep)

    def test_replay_no_candidates_fails_closed(self):
        r=copy.deepcopy(self.replay)
        r["result"]["new_candidates"]=[]
        r["result"]["grounded_detail_drafts"]=[]
        ep=self.v2_receipt(replay=r)
        with self.assertRaisesRegex(ValueError,"v2_nonempty_compose_required"):
            v2.verify_completed(1,self.pins,ep)

    def test_decision_replaced(self):
        d=copy.deepcopy(self.draft["decision"])
        d["selection"]["component_ids"].reverse()
        ep=self.v2_receipt(decision=u.canonical(d))
        with self.assertRaisesRegex(ValueError,"v2_decision_changed"):
            v2.verify_completed(1,self.pins,ep)

    def test_child_permission_promotion_rejected(self):
        ep=self.v2_receipt(child_change=lambda c:c.update(adoption_eligible=True))
        with self.assertRaises(ValueError):v2.verify_completed(1,self.pins,ep)

    def test_host_approval_promotion_rejected(self):
        ep=self.v2_receipt(host_change=lambda h:h.update(approval=True))
        with self.assertRaises(ValueError):v2.verify_completed(1,self.pins,ep)

    def test_tampered_v1_receipt_or_raw_or_selection_or_v2_raw(self):
        ep=self.v2_receipt()
        paths=(v1.folder(1,"inspect")/"evidence.json",v1.stage_paths(v1.folder(1,"inspect"),"baseline")[0],
               v2.selection_path(1),v1.stage_paths(v2.folder(1),"replay")[0],v2.folder(1)/"outer-stdout.bin")
        for path in paths:
            old=path.read_bytes()
            try:
                path.write_bytes(old+b" ")
                with self.subTest(path=path.name),self.assertRaises(ValueError):v2.verify_completed(1,self.pins,ep)
            finally:path.write_bytes(old)
        self.assertFalse(v2.verify_completed(1,self.pins,ep)["approval"])

    def test_partial_duplicate_unknown_selection_rejected_before_replay(self):
        for ids in ([],["s0"],["s0","s0"],["s0","s9"]):
            with self.subTest(ids=ids):
                s=dict(self.sel,dismissed_existing_ids=ids)
                data=policy.canonical(s)
                v2.selection_path(1).write_bytes(data)
                with self.assertRaisesRegex(ValueError,"dismissal_census"):
                    v2.inputs(1,dict(self.pins,selection_sha256=raw.sha(data)))

    def test_exact_hit_in_independently_verified_v1_receipt_rejected(self):
        self.existing[0]["row"]["gloss"]=self.q["query"]
        self.reqpin=raw.sha(json.dumps(self.req,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8"))
        self.baseline["request_sha256"]=self.reqpin
        self.baseline["result"]["existing_candidates"]=[self.evidence(a) for a in self.existing]
        self.oldraw=raw.wire(self.baseline)
        self.assertEqual(v1.write(v1.request_path(2),self.q),self.qp)
        bp=self.inspect_receipt(2)
        s=dict(self.sel,baseline_evidence_sha256=bp,baseline_request_sha256=self.reqpin,
               baseline_stdout_sha256=raw.sha(self.oldraw))
        sp=v1.write(v2.selection_path(2),s)
        with self.assertRaisesRegex(ValueError,"exact_existing_requires_review"):
            v2.inputs(2,dict(self.oldpins,baseline_evidence_sha256=bp,selection_sha256=sp))

    def test_hybrid_fallback_in_independently_verified_v1_receipt_rejected(self):
        self.q=dict(self.q,retrieval="hybrid",index_sha256="3"*64,embedding_sha256="4"*64)
        qp=v1.write(v1.request_path(2),self.q)
        self.oldpins=dict(self.oldpins,request_sha256=qp)
        self.oldinputs.update(request=self.q,request_sha256=qp)
        self.baseline["index_status"]="index_unavailable_invalid_or_stale_lexical_fallback"
        self.oldraw=raw.wire(self.baseline)
        bp=self.inspect_receipt(2)
        self.assertTrue(v1.verify_completed(2,"inspect",self.oldpins,bp)["fallback"])
        s=dict(self.sel,request_sha256=qp,baseline_evidence_sha256=bp,baseline_stdout_sha256=raw.sha(self.oldraw))
        sp=v1.write(v2.selection_path(2),s)
        with self.assertRaisesRegex(ValueError,"v2_v1_inspect_required"):
            v2.inputs(2,dict(self.oldpins,baseline_evidence_sha256=bp,selection_sha256=sp))

    def run_child_fixture(self,*,changed=False):
        d,ap=self.admission()
        calls=[]
        def sample(folder,c,stage,**kw):
            c.setdefault("wsl_stages",{})[stage]=self.resources
        def capture(sd,stage,cmd,env,root,seconds,**kw):
            calls.append(sd.name)
            data=(self.oldraw+b" " if changed else self.oldraw) if sd.name=="baseline" else raw.wire(self.replay)
            out,err=v1.stage_paths(d,sd.name)
            raw.write_new(out,data)
            raw.write_new(err,b"")
            return self.proc(cmd,data)
        with ExitStack() as st:
            st.enter_context(patch.object(v2,"sys",SimpleNamespace(platform="linux")))
            st.enter_context(patch.object(raw,"FIXED_ROOT",str(self.root)))
            st.enter_context(patch.object(o.wh,"namespace",return_value=self.net))
            st.enter_context(patch.object(o.m,"route_probe",return_value=self.probe))
            st.enter_context(patch.object(o,"sample",side_effect=sample))
            st.enter_context(patch.object(raw,"_capture",side_effect=capture))
            st.enter_context(redirect_stdout(io.StringIO()))
            code=v2.child(1,"net:[1]",ap)
        return code,calls,d

    def test_child_refuses_changed_fresh_before_replay(self):
        code,calls,d=self.run_child_fixture(changed=True)
        self.assertEqual(code,2)
        self.assertEqual(calls,["baseline"])
        self.assertFalse((d/"replay").exists())

    def test_child_synthetic_positive(self):
        code,calls,d=self.run_child_fixture()
        self.assertEqual(code,0)
        self.assertEqual(calls,["baseline","replay"])
        c=raw.ls.strict_json((d/"child.json").read_bytes())
        self.assertTrue(c["complete"])
        self.assertFalse(c["adoption_eligible"])

    def test_host_refusal_before_any_inputs_or_capture(self):
        with patch.object(v2,"os",SimpleNamespace(name="nt")), \
                patch.object(v2.shutil,"disk_usage",return_value=SimpleNamespace(free=4*o.GIB)), \
                patch("openvino_reference.resource_gate",return_value=dict(admitted=False,cpu_percent=10,available_ram_bytes=1,gpu_observation=[])), \
                patch.object(v2,"inputs") as inputs,patch.object(raw,"_capture") as capture,redirect_stdout(io.StringIO()):
            self.assertEqual(v2.host(1,self.pins),2)
            inputs.assert_not_called()
            capture.assert_not_called()
        self.assertFalse((v2.folder(1)/"admission.json").exists())


if __name__=="__main__":
    unittest.main(verbosity=2)
