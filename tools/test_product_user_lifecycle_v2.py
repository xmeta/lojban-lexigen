"""Exercise the complete synthetic v2 adoption -> edit -> revoke lineage."""
from contextlib import closing,redirect_stdout
import io
import json
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import product_user_lifecycle_v2 as l
import test_product_user_adoption_v2 as fixtures

a=l.x
raw=l.raw


class LineageTests(unittest.TestCase):
    def test_actual_adoption_receipt_to_edit_revoke(self):
        # Reuse the frozen adoption fixture's real SQLite host/child and
        # parent receipt validators. Intercept only the successful verification
        # observation, after calling the original verifier unchanged.
        f=fixtures.AdoptionTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        root=f.root
        home=root/".local-user-lifecycle-v2"
        home.mkdir()
        src=dict(f.source,product_native_user_lifecycle_py="8"*64)
        for key,value in (("ROOT",root),("BASE",home),("sources",lambda:src),
                          ("os",SimpleNamespace(name="nt"))):
            f.stack.enter_context(patch.object(l,key,value))
        original=a.verify_completed
        seen=[]
        sealed=[]

        def observe(n,p,pp,ap,ep):
            accepted=original(n,p,pp,ap,ep)
            if seen:
                return accepted
            seen.append(accepted)
            lp=dict(p,adoption_packet_sha256=pp,adoption_approval_sha256=ap,
                    adoption_evidence_sha256=ep)
            first=l.packet(n,lp,"edit","赤い文")
            self.assertEqual(first["dismissed_existing_ids"],accepted["dismissed_existing_ids"])
            self.assertEqual(first["existing_candidates"],accepted["existing_candidates"])
            self.assertEqual(first["base_db_sha256"],accepted["candidate_db_sha256"])
            active={1:first}

            def capture(folder,stage,cmd,env,cwd,seconds,**kw):
                code=0
                if stage=="outer":
                    with patch.object(l,"sys",SimpleNamespace(platform="linux")),redirect_stdout(io.StringIO()) as out:
                        code=l.child(n,"net:[1]",cmd[-1],int(cmd[-2]))
                    data=b"net:[1]\n"+out.getvalue().encode("ascii")
                else:
                    step=2 if folder.parent==l.output(n,2) else 1
                    pkt=active[step]
                    rev=l.next_revision(pkt)
                    kind=folder.name
                    db=folder.parent/"candidate.sqlite"
                    if kind=="mutation":
                        with closing(sqlite3.connect(db)) as c:
                            c.execute("INSERT INTO approval_history VALUES(?,?,?,?,?,?)",
                                      (rev["sense_id"],rev["revision"],rev["action"],rev["word"],rev["definition"],json.dumps(rev["evidence"])))
                            c.execute("DELETE FROM search_fts WHERE rowid=?",(pkt["row_id"],))
                            if step==1:
                                c.execute("UPDATE senses SET gloss=? WHERE id=?",(rev["definition"],pkt["row_id"]))
                                c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(?,'melbau 赤 い 文')",(pkt["row_id"],))
                            else:
                                c.execute("DELETE FROM approval_evidence WHERE sense_row=?",(pkt["row_id"],))
                                c.execute("DELETE FROM senses WHERE id=?",(pkt["row_id"],))
                            c.commit()
                        doc=(dict(revision=rev["revision"],sense_id=rev["sense_id"],semantic_status="unknown",place_status="unknown")
                             if step==1 else dict(revision=rev["revision"],sense_id=rev["sense_id"],approval_status="revoked"))
                    else:
                        state=l.state(l.base_db(n,step),db,pkt)
                        doc=(state["lookup"] if kind=="lookup" else dict(history=state["history"]) if kind=="history"
                             else dict(scope="local_approved_only",entries=state["exports"]))
                    data=raw.wire(doc)
                raw.write_new(folder/(stage+"-stdout.bin"),data)
                raw.write_new(folder/(stage+"-stderr.bin"),b"")
                proc=f.f.proc(cmd,data)
                proc["exit_code"]=code
                return proc

            def apply(step,pins,pkt):
                l.review_dir(n,step).mkdir()
                lp2=l.write(l.review_dir(n,step)/"packet.json",pkt)
                approval=l.approval_fields(pkt,lp2)
                lh=l.write(l.approval_path(n,step),approval)
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(l.host(n,pins,lp2,lh,step),0)
                e=raw.sha(raw.raw_file(l.output(n,step)/"evidence.json"))
                result=l.verify_completed(n,pins,lp2,lh,e,step)
                self.assertEqual(result["dismissed_existing_ids"],accepted["dismissed_existing_ids"])
                self.assertEqual(result["existing_candidates"],accepted["existing_candidates"])
                self.assertFalse(result["auto_published"])
                return lp2,lh,e,result

            with patch.object(raw,"_capture",side_effect=capture):
                p1,h1,e1,r1=apply(1,lp,first)
                self.assertEqual((r1["operation"],r1["revision"]),("edit",2))
                nextp=dict(lp,prior_lifecycle_packet_sha256=p1,prior_lifecycle_approval_sha256=h1,
                           prior_lifecycle_evidence_sha256=e1)
                second=l.packet(n,nextp,"revoke",None,2)
                active[2]=second
                self.assertEqual(second["base_db_sha256"],r1["candidate_db_sha256"])
                p2,h2,e2,r2=apply(2,nextp,second)
                self.assertEqual((r2["operation"],r2["revision"],r2["approval_status"]),("revoke",3,"revoked"))
                self.assertEqual(a.db_hash(a.output(n)/"candidate.sqlite"),accepted["candidate_db_sha256"])
                self.assertEqual(a.db_hash(l.output(n,1)/"candidate.sqlite"),r1["candidate_db_sha256"])
                sealed.append((n,nextp,p2,h2,e2))
            return accepted

        with patch.object(a,"verify_completed",side_effect=observe):
            f.synthetic_run()
        self.assertEqual(len(sealed),1)
        # Frozen fixture then corrupts the adoption snapshot: every downstream
        # receipt must be invalid even though edit/revoke copies remain sealed.
        with self.assertRaises(ValueError):
            l.verify_completed(*sealed[0],step=2)


if __name__=="__main__":
    unittest.main()
