"""Read-only verification against the frozen, synthetic v2 lineage fixtures."""
from contextlib import ExitStack, closing, redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import verify_product_user_chain_v2 as v
import test_product_user_adoption_v2 as adoption
import test_product_user_lifecycle_v2 as lineage

a=v.a;l=v.l;raw=v.raw


def flags(n,step,p):
    return ["--attempt",str(n),"--step",str(step)]+[
        item for k,value in sorted(p.items()) for item in ("--"+k.replace("_","-"),value)]


def pins(n,p,pp,ap,ep,step):
    if step==0:
        return dict(p,adoption_packet_sha256=pp,adoption_approval_sha256=ap,adoption_evidence_sha256=ep)
    result={k:p[k] for k in l.PINS}
    if step==2:
        for suffix in ("packet","approval","evidence"):
            result["step1_"+suffix+"_sha256"]=p["prior_lifecycle_"+suffix+"_sha256"]
    result.update({"step"+str(step)+"_"+key+"_sha256":value for key,value in
                   zip(("packet","approval","evidence"),(pp,ap,ep))})
    return result


class BoundaryTests(unittest.TestCase):
    def test_sources(self):
        self.assertEqual(len(v.sources()),29)
        self.assertTrue(all(v.sources()[k]==h for k,h in v.FIXED.items()))

    def test_strict_pins(self):
        for step,n_pins in ((0,8),(1,11),(2,14)):
            p={k:"a"*64 for k in v.pin_fields(step)}
            self.assertEqual(len(p),n_pins)
            self.assertEqual(v.parse_args(flags(1,step,p)),(1,step,p))
            for k in p:
                with self.assertRaises(ValueError):v.pins_ok(1,step,{n:x for n,x in p.items() if n!=k})
            with self.assertRaises(ValueError):v.pins_ok(1,step,dict(p,unknown_sha256="a"*64))
            with self.assertRaises(ValueError):v.pins_ok(1,step,dict(p,request_sha256="A"*64))
            with self.assertRaises(ValueError):v.pins_ok(True,step,p)
        p={k:"a"*64 for k in v.pin_fields(2)}
        for step in (True,3,-1,0,1):
            with self.assertRaises(ValueError):v.pins_ok(1,step,p)
        with redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            v.parse_args(flags(1,2,p)+["--request-sha256","b"*64])
        with redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            v.parse_args(flags(1,2,p)+["--unknown-sha256","b"*64])

    def test_cli_side_effect_guard(self):
        for event,args in (("subprocess.Popen",()),("os.system",()),("os.mkdir",()),
                           ("open",("x","wb",os.O_WRONLY)),("sqlite3.connect",("test.sqlite",)),
                           ("socket.connect",()),("sqlite3.load_extension",())):
            with self.subTest(event=event),self.assertRaises(PermissionError):v.reject_side_effect(event,args)
        v.reject_side_effect("open",("x","rb",os.O_RDONLY))
        v.reject_side_effect("sqlite3.connect",("file:test.sqlite?mode=ro&immutable=1",))


class ChainTests(unittest.TestCase):
    def verify_readonly(self,n,step,p):
        # Trap the actual execution and resource entrypoints; keep all receipt
        # and SQL validators real. SQLite connections must be immutable/RO.
        connect=sqlite3.connect
        def safe_connect(path,*args,**kwargs):
            self.assertTrue(kwargs.get("uri"))
            v.reject_side_effect("sqlite3.connect",(path,))
            return connect(path,*args,**kwargs)
        iopen=io.open;osopen=os.open
        def safe_io(path,mode="r",*args,**kwargs):
            self.assertFalse(any(c in mode for c in "wax+"))
            return iopen(path,mode,*args,**kwargs)
        def safe_os(path,flags,*args,**kwargs):
            v.reject_side_effect("open",(path,None,flags))
            return osopen(path,flags,*args,**kwargs)
        def fail(*args,**kwargs):raise AssertionError("side_effect")
        # Fixtures only, never traverse actual repository or data.
        root=a.ROOT
        before={str(f.relative_to(root)):raw.sha(f.read_bytes()) for f in root.rglob("*") if f.is_file()}
        with ExitStack() as st:
            for module,name,value in ((v,"admit_reader",lambda:None),(v,"sources",lambda:{"fixture":"a"*64}),
                (a,"gate",fail),(raw,"_capture",fail),(subprocess,"Popen",fail),
                (sqlite3,"connect",safe_connect),(io,"open",safe_io),(os,"open",safe_os)):
                st.enter_context(patch.object(module,name,value))
            result=v.verify(n,step,p)
        after={str(f.relative_to(root)):raw.sha(f.read_bytes()) for f in root.rglob("*") if f.is_file()}
        self.assertEqual(before,after)
        self.assertTrue(result["verified"])
        self.assertTrue(result["read_only"])
        for k in ("auto_published","latest_state_verified","live_operational_admission_verified",
                  "user_identity_authenticated","approval_time_authenticated"):
            self.assertFalse(result[k])
        self.assertEqual(result["external_pins"],p)
        self.assertEqual(result["dismissed_existing_ids"],["s0","s1"])
        self.assertEqual(len(result["history"]),step+1)
        self.assertEqual(set(result["validated_stdout_sha256"]),{"lookup","history","export"})
        return result

    def test_all_tips_of_actual_lineage(self):
        original_a=a.verify_completed;original_l=l.verify_completed
        observed={}
        def check(n,step,p):
            result=self.verify_readonly(n,step,p)
            observed[step]=(n,p,result)
            current=result["current"]
            self.assertEqual(current["revision"]["revision"],step+1)
            self.assertEqual(current["active"],step<2)
            self.assertEqual(result["exact_lookup"]["target_present"],step<2)
            self.assertEqual(result["fts"]["live_row_present"],step<2)
            if step<2:
                self.assertEqual(result["exact_lookup"]["target"]["word"],"melbau")
                self.assertIn("melbau",result["fts"]["matched_terms"])
                self.assertEqual(result["export_target"],result["history"][-1])
            else:
                self.assertIsNone(result["exact_lookup"]["target"])
                self.assertIsNone(result["fts"]["stored_tokens"])
                self.assertIn("melbau",result["fts"]["absent_prior_terms"])
                self.assertIsNone(result["export_target"])
                self.assertEqual([h["action"] for h in result["history"]],["approved","edited","revoked"])
                self.assertEqual([s["operation"] for s in result["stages"]],["adopt","edit","revoke"])
                # Test a coherent full pin census with wrong predecessor,
                # and withdrawal of the original or either lifecycle approval.
                with patch.object(v,"admit_reader"),patch.object(v,"sources",return_value={"fixture":"a"*64}):
                    with self.assertRaises(ValueError):
                        v.verify(n,2,dict(p,step1_evidence_sha256=p["step2_evidence_sha256"]))
                    for path in (a.approval_path(n),l.approval_path(n,1),l.approval_path(n,2)):
                        old=path.read_bytes()
                        try:
                            path.unlink()
                            with self.assertRaises((ValueError,OSError)):
                                v.verify(n,2,p)
                        finally:path.write_bytes(old)
        def observe_a(n,p,pp,ap,ep):
            accepted=original_a(n,p,pp,ap,ep)
            if 0 not in observed:check(n,0,pins(n,p,pp,ap,ep,0))
            return accepted
        def observe_l(n,p,pp,ap,ep,step=1):
            accepted=original_l(n,p,pp,ap,ep,step)
            if step not in observed:check(n,step,pins(n,p,pp,ap,ep,step))
            return accepted
        fixture=lineage.LineageTests()
        self.addCleanup(fixture.doCleanups)
        with patch.object(a,"verify_completed",side_effect=observe_a),patch.object(l,"verify_completed",side_effect=observe_l):
            fixture.test_actual_adoption_receipt_to_edit_revoke()
        self.assertEqual(set(observed),{0,1,2})
        n,p,_=observed[2]
        # The original fixture corrupts the adoption database at its end.
        with patch.object(v,"admit_reader"),patch.object(v,"sources",return_value={"fixture":"a"*64}):
            with self.assertRaises(ValueError):v.verify(n,2,p)

    def test_direct_revoke_and_cli(self):
        f=adoption.AdoptionTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        home=f.root/".local-user-lifecycle-v2"
        home.mkdir()
        for key,value in (("ROOT",f.root),("BASE",home),("sources",lambda:{"fixture":"a"*64}),
                          ("os",SimpleNamespace(name="nt"))):
            f.stack.enter_context(patch.object(l,key,value))
        original=a.verify_completed
        seen=[]
        def observe(n,p,pp,ap,ep):
            accepted=original(n,p,pp,ap,ep)
            if seen:return accepted
            seen.append(True)
            lp=pins(n,p,pp,ap,ep,0)
            pkt=l.packet(n,lp,"revoke",None)
            rev=l.next_revision(pkt)
            def capture(folder,stage,cmd,env,cwd,seconds,**kwargs):
                code=0
                if stage=="outer":
                    with patch.object(l,"sys",SimpleNamespace(platform="linux")),redirect_stdout(io.StringIO()) as out:
                        code=l.child(n,"net:[1]",cmd[-1],1)
                    data=b"net:[1]\n"+out.getvalue().encode("ascii")
                else:
                    db=folder.parent/"candidate.sqlite"
                    if folder.name=="mutation":
                        with closing(sqlite3.connect(db)) as c:
                            c.execute("INSERT INTO approval_history VALUES(?,?,?,?,?,?)",
                                      (rev["sense_id"],rev["revision"],rev["action"],rev["word"],rev["definition"],json.dumps(rev["evidence"])))
                            for table,col in (("search_fts","rowid"),("approval_evidence","sense_row"),("senses","id")):
                                c.execute("DELETE FROM "+table+" WHERE "+col+"=?",(pkt["row_id"],))
                            c.commit()
                        doc=dict(revision=2,sense_id=rev["sense_id"],approval_status="revoked")
                    else:
                        state=l.state(l.base_db(n),db,pkt)
                        doc=(state["lookup"] if folder.name=="lookup" else dict(history=state["history"])
                             if folder.name=="history" else dict(scope="local_approved_only",entries=state["exports"]))
                    data=raw.wire(doc)
                raw.write_new(folder/(stage+"-stdout.bin"),data)
                raw.write_new(folder/(stage+"-stderr.bin"),b"")
                proc=f.f.proc(cmd,data);proc["exit_code"]=code
                return proc
            l.review_dir(n).mkdir()
            pp1=l.write(l.review_dir(n)/"packet.json",pkt)
            ap1=l.write(l.approval_path(n),l.approval_fields(pkt,pp1))
            with patch.object(raw,"_capture",side_effect=capture),redirect_stdout(io.StringIO()):
                self.assertEqual(l.host(n,lp,pp1,ap1),0)
            ep1=raw.sha(raw.raw_file(l.output(n)/"evidence.json"))
            p1=pins(n,lp,pp1,ap1,ep1,1)
            result=self.verify_readonly(n,1,p1)
            self.assertEqual([h["action"] for h in result["history"]],["approved","revoked"])
            self.assertFalse(result["current"]["active"])
            self.assertFalse(result["exact_lookup"]["target_present"])
            self.assertEqual(result["fts"]["matched_terms"],[])
            with patch.object(v,"admit_reader"),patch.object(v,"sources",return_value={"fixture":"a"*64}),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(v.main(flags(n,1,p1)),0)
            self.assertEqual(json.loads(out.getvalue()),result)
            # New coherent step2 pins cannot extend a directly revoked tip.
            p2=dict(p1,step2_packet_sha256=pp1,step2_approval_sha256=ap1,step2_evidence_sha256=ep1)
            with patch.object(v,"admit_reader"),patch.object(v,"sources",return_value={"fixture":"a"*64}):
                with self.assertRaises((ValueError,OSError)):v.verify(n,2,p2)
            return accepted
        with patch.object(a,"verify_completed",side_effect=observe):
            f.synthetic_run()
        self.assertEqual(seen,[True])


if __name__=="__main__":
    unittest.main()
