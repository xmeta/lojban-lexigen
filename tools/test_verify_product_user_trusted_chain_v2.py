"""Reuse PR92's full live temporary synthetic lineage; actual validators."""
from contextlib import ExitStack,contextmanager,redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import verify_product_user_trusted_chain_v2 as v
import test_full_receipt_approval_trust_v2 as full
import test_verify_product_user_chain_v2 as historical_fixture
import test_preflight_approval_trust_v2 as trust_fixture

c=v.chain;t=v.trust;a=v.a;l=v.l;raw=v.raw
canonical=v.canonical;sha=v.sha


def forbidden(*args,**kwargs):
    raise AssertionError("unexpected operational side effect")


@contextmanager
def readonly():
    """Test guard: immutable SQLite only, no Python writes/native calls."""
    connect=sqlite3.connect;io_open=io.open;os_open=os.open
    def safe_connect(path,*args,**kwargs):
        if kwargs.get("uri") is not True:raise AssertionError("non-URI DB")
        c.reject_side_effect("sqlite3.connect",(path,))
        return connect(path,*args,**kwargs)
    def safe_io(path,mode="r",*args,**kwargs):
        if any(x in mode for x in "wax+"):raise AssertionError("file write")
        return io_open(path,mode,*args,**kwargs)
    def safe_os(path,flags,*args,**kwargs):
        c.reject_side_effect("open",(path,None,flags))
        return os_open(path,flags,*args,**kwargs)
    with ExitStack() as st:
        for obj,name,fn in ((sqlite3,"connect",safe_connect),(io,"open",safe_io),(os,"open",safe_os),
            (subprocess,"Popen",forbidden),(a,"gate",forbidden),(raw,"_capture",forbidden),
            (a,"host",forbidden),(l,"host",forbidden),(a,"child",forbidden),(l,"child",forbidden)):
            st.enter_context(patch.object(obj,name,fn))
        yield


def census(root):
    return {str(p.relative_to(root)):sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}


def external_only(d):
    docs={k:canonical(d[k]) for k in v.EXTERNAL}
    return docs,{k:sha(value) for k,value in docs.items()}


def exercise_live(callback):
    """Call callback(n,step,p,documents,external_pins,result) in live PR92 fixture.

    Source/resource boundary substitutions only: the frozen fixture already
    redirects module roots and source manifests to temporary synthetic inputs.
    Real source maps are checked before setup; historical and trust validators
    themselves are never mocked. Native subprocess execution is trapped.
    """
    source=v.sources();cs=c.sources();ts=t.sources()
    if len(source)!=31:raise AssertionError("actual source map")
    original=l.verify_completed
    called=[]
    def observe(n,p,pp,ap,ep,step=1):
        accepted=original(n,p,pp,ap,ep,step)
        if step!=2 or called:return accepted
        called.append(True)
        cp=historical_fixture.pins(n,p,pp,ap,ep,2)
        docs={};pins={}
        for i in range(3):
            packet,approval,receipt,packet_pin,approval_pin,evidence_pin=v.read_stage(n,i,cp)
            pkt=raw.ls.strict_json(packet);apdoc=raw.ls.strict_json(approval)
            stage=dict(attempt=n,step=i,operation="adopt" if i==0 else pkt["operation"],
                pp=packet_pin,ap=approval_pin,ep=evidence_pin,packet=pkt,approval=apdoc,
                packet_raw=packet,approval_raw=approval,host_base=pkt["base_db_sha256"],
                candidate_db=receipt["candidate_db_sha256"],lineage=receipt["pins"])
            external=full.external_documents(stage)
            docs[i],pins[i]=external_only(external)
        with ExitStack() as st:
            for mod,key,value in ((v,"sources",lambda:source),(c,"sources",lambda:cs),
                (t,"sources",lambda:ts),(c,"admit_reader",lambda:None)):
                st.enter_context(patch.object(mod,key,value))
            before=census(a.ROOT)
            with readonly():result=v.verify(n,2,cp,docs,pins)
            if before!=census(a.ROOT):raise AssertionError("verification changed fixture")
            callback(n,2,cp,docs,pins,result)
        return accepted
    with patch.object(subprocess,"Popen",side_effect=forbidden),patch.object(l,"verify_completed",side_effect=observe):
        full.FullReceiptTrustTests().collect()
    if called!=[True]:raise AssertionError("missing live callback")


class Tests(unittest.TestCase):
    def test_sources_and_census(self):
        self.assertEqual(len(v.sources()),31)
        self.assertTrue(all(v.sources()[k]==h for k,h in v.FIXED.items()))
        d={0:{k:b"{}\n" for k in v.EXTERNAL}}
        p={0:{k:sha(x) for k,x in d[0].items()}}
        v.external_census(0,d,p)
        for docs,pins in (({},p),(d,{}),(dict(d,unexpected=d[0]),p),
            ({False:d[0]},p),(d,{0:dict(p[0],extra="0"*64)}),
            (d,{0:dict(p[0],policy="0"*64)})):
            with self.assertRaises(ValueError):v.external_census(0,docs,pins)

    def test_full_live_chain(self):
        def run(n,step,p,docs,pins,result):
            self.assertTrue(result["verified"]);self.assertTrue(result["read_only"])
            self.assertTrue(result["consistent_with_supplied_evidence"])
            self.assertTrue(result["supplied_chain_duplicates_absent"])
            self.assertTrue(result["synthetic"])
            self.assertTrue(all(result[k] is False for k in v.FALSE_FLAGS))
            self.assertEqual([s["operation"] for s in result["stages"]],["adopt","edit","revoke"])
            self.assertEqual(result["chain_sha256"],sha(canonical(result["historical_chain"])))
            b=result["selected_adoption_binding"]
            self.assertEqual(result["selected_adoption_binding_sha256"],sha(canonical(b)))
            packet,approval,_,pp,ap,ep=v.read_stage(n,0,p)
            pkt=raw.ls.strict_json(packet);approved=raw.ls.strict_json(approval)
            self.assertEqual(b["candidate"],approved["candidate"])
            self.assertEqual(b["candidates"],pkt["candidates"])
            self.assertEqual(b["request"],pkt["request"])
            self.assertEqual(b["product_elf_sha256"],pkt["product_elf_sha256"])
            self.assertEqual((b["packet_sha256"],b["approval_sha256"],b["evidence_sha256"]),(pp,ap,ep))
            self.assertEqual(result["historical_chain"]["history"][-1]["action"],"revoked")
            self.assertEqual(result["evaluated_at"],150)
            for i,s in enumerate(result["stages"]):
                self.assertEqual(s["trust"]["external_pins"],dict(pins[i],packet=s["packet_sha256"],approval=s["approval_sha256"]))
                self.assertTrue(all(s["trust"][k] is False for k in v.FALSE_FLAGS))
            def reject(changes,reason):
                modified=copy.deepcopy(docs);mp=copy.deepcopy(pins)
                i=2
                d={k:raw.ls.strict_json(x) for k,x in modified[i].items()}
                changes(d)
                # Preserve stage-level external hash links while corrupting
                # the independent semantic claim or chain-wide invariant.
                d["result"]["context_sha256"]=sha(canonical(d["context"]))
                d["result"]["subject_sha256"]=sha(canonical(d["subject"]))
                modified[i],mp[i]=external_only(d)
                before=census(a.ROOT)
                with readonly(),self.assertRaises(ValueError) as caught:v.verify(n,step,p,modified,mp)
                self.assertIn(reason,str(caught.exception));self.assertEqual(before,census(a.ROOT))
            nonce=raw.ls.strict_json(docs[0]["context"])["nonce"]
            def repeated_nonce(d):
                for k in ("context","subject","result"):d[k]["nonce"]=nonce
            reject(repeated_nonce,"duplicate:nonce")
            signature=raw.ls.strict_json(docs[0]["context"])["signature_sha256"]
            def repeated_signature(d):
                for k in ("context","result"):d[k]["signature_sha256"]=signature
            reject(repeated_signature,"duplicate:signature_sha256")
            reject(lambda d:d["result"].update(approval_status="revoked"),"external_result_status")
            reject(lambda d:d["result"].update(nonce_status="used"),"external_result_status")
            reject(lambda d:d["context"].update(evaluated_at=156),"external_time_window")
            reject(lambda d:d["context"].update(evaluated_at=151),"common_evaluation")
            reject(lambda d:d["subject"].update(scope=a.SCOPE),"scope_mode")
            def wrong_lineage(d):
                for k in ("context","subject"):
                    d[k]["binding"]["lineage"]["prior_lifecycle_approval_sha256"]=p["adoption_approval_sha256"]
            reject(wrong_lineage,"operation_binding")
            def stale_approval(d):
                for k in ("context","subject"):
                    d[k]["binding"]["approval_sha256"]=p["step1_approval_sha256"]
            reject(stale_approval,"operation_binding")
            # Actual predecessor file missing/altered, rather than just a
            # fabricated assertion. Restore for the original fixture checks.
            path=l.approval_path(n,1);old=path.read_bytes()
            try:
                path.unlink()
                with readonly(),self.assertRaises((ValueError,OSError)):v.verify(n,step,p,docs,pins)
                path.write_bytes(canonical(dict(raw.ls.strict_json(old),confirm_local_lifecycle=False)))
                with readonly(),self.assertRaises((ValueError,OSError)):v.verify(n,step,p,docs,pins)
            finally:path.write_bytes(old)
            # Check CLI wrapper against the independently pinned full bundle.
            with tempfile.TemporaryDirectory(prefix="trusted-chain-bundle-") as tmp:
                path=Path(tmp)/"bundle.json"
                data=canonical(dict(scope=v.SCOPE,attempt=n,step=step,chain_pins=p,
                    stages={str(i):dict(documents={k:raw.ls.strict_json(x) for k,x in docs[i].items()},pins=pins[i])
                            for i in range(step+1)}))
                path.write_bytes(data)
                argv=historical_fixture.flags(n,step,p)+["--bundle",str(path),"--bundle-sha256",sha(data)]
                before=census(a.ROOT)
                with readonly(),redirect_stdout(io.StringIO()) as out:self.assertEqual(v.main(argv),0)
                self.assertEqual(json.loads(out.getvalue()),result)
                self.assertEqual(before,census(a.ROOT));self.assertEqual(path.read_bytes(),data)
                path.unlink()
                with readonly(),redirect_stdout(io.StringIO()) as out:self.assertEqual(v.main(argv),2)
                self.assertFalse(json.loads(out.getvalue())["mutation_authorized"])
        exercise_live(run)


if __name__=="__main__":
    unittest.main()
