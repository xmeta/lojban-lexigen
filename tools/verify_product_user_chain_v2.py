"""Read-only verification of one explicitly pinned accepted v2 chain.

The selected tip is a historical local snapshot, not a global latest-state
assertion. No Q invocation, WSL, resource-probe subprocess, approval creation,
or snapshot mutation. The existing verify_completed wrappers call a live GPU
probe; use their identical pinned-receipt validate bodies instead, with a
separate Windows RAM/disk precheck for this non-LLM reader. Recorded resource
and isolation checks remain intact; no live CPU/GPU admission is asserted.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys

def reject_side_effect(event,args):
    """CLI defense in depth; not an OS sandbox or SQLite VFS."""
    if event=="open":
        flags=args[2]
        if flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):
            raise PermissionError("chain_file_write_forbidden")
    elif event=="sqlite3.connect":
        path=args[0]
        if not isinstance(path,str) or not path.startswith("file:") or not path.endswith("?mode=ro&immutable=1"):
            raise PermissionError("chain_nonimmutable_sqlite_forbidden")
    elif event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.startfile","os.startfile/2",
                   "os.spawn","os.fork","os.forkpty","os.mkdir","os.remove","os.rmdir","os.rename",
                   "os.link","os.symlink","os.chmod","os.chown","os.truncate","os.utime",
                   "os.setxattr","os.removexattr","shutil.copyfile","shutil.copymode","shutil.copystat",
                   "shutil.copytree","shutil.rmtree","sqlite3.load_extension") or event.startswith("socket."):
        raise PermissionError("chain_side_effect_forbidden")


# Install before importing project modules in the actual CLI process.
# Imported use is intentionally free of global interpreter mutations.
if __name__=="__main__":
    sys.dont_write_bytecode=True
    sys.addaudithook(reject_side_effect)
import product_user_adoption_v2 as a
import product_user_lifecycle_v2 as l

raw=a.raw
require=a.require
equal=a.equal
ROOT=a.ROOT
SCOPE="current-Q accepted nonexact dismissal chain read-only verification v2"
FIXED={
    "product_user_adoption_v2.py":"b61023fde37461be5027c0a8554aa272ea16ea795d2897e19ab92526969b1cf6",
    "product_user_adoption_v2.sh":"7226afa8f78c4ecd2559f4f7022aaa2ddd33e22701c21b8eb889e266915ce6eb",
    "product_user_lifecycle_v2.py":"22b3b0582c3aad47432e2929072f0d8499695dc08a4eb5c6a18479bbb90ea479",
    "product_user_lifecycle_v2.sh":"f61ae2c8a828fc9802ff5a79739f1e79e308e96c8ee040d95f0efaaa64d35b2d",
}
ADOPTION=set(l.PINS)
STEP1={"step1_packet_sha256","step1_approval_sha256","step1_evidence_sha256"}
STEP2={"step2_packet_sha256","step2_approval_sha256","step2_evidence_sha256"}
ALL_PINS=ADOPTION|STEP1|STEP2


def pin_fields(step):
    require(type(step) is int and step in (0,1,2),"chain_step")
    return ADOPTION|(STEP1 if step>=1 else set())|(STEP2 if step==2 else set())


def pins_ok(n,step,p):
    a.v1.attempt_ok(n)
    require(isinstance(p,dict) and set(p)==pin_fields(step)
            and all(raw.hash_ok(v) for v in p.values()),"chain_external_pins")
    a.pins_ok(n,{k:p[k] for k in a.PINS})


def sources():
    require(ROOT==a.ROOT==l.ROOT and Path(__file__).resolve()==ROOT/"tools/verify_product_user_chain_v2.py",
            "chain_source_root")
    result=l.sources()
    require(len(result)==28 and all(result.get(n)==h for n,h in FIXED.items()),"chain_fixed_sources")
    return dict(result,**{"verify_product_user_chain_v2.py":
        a.b.digest(a.b.safe_under(ROOT,"tools/verify_product_user_chain_v2.py"),2**20)})


def admit_reader():
    """Resource floor for reading only; never launch the operational gate."""
    require(os.name=="nt","chain_windows_reader_required")
    class MemoryStatus(ctypes.Structure):
        _fields_=[("length",ctypes.c_uint32),("load",ctypes.c_uint32),
                  *[(name,ctypes.c_uint64) for name in ("total_phys","avail_phys","total_page",
                    "avail_page","total_virtual","avail_virtual","avail_extended")]]
    mem=MemoryStatus()
    mem.length=ctypes.sizeof(mem)
    api=ctypes.WinDLL("kernel32",use_last_error=True).GlobalMemoryStatusEx
    api.argtypes=[ctypes.POINTER(MemoryStatus)]
    api.restype=ctypes.c_int
    require(api(ctypes.byref(mem))!=0 and mem.avail_phys>=3*a.o.GIB
            and shutil.disk_usage(ROOT).free>=4*a.o.GIB,"chain_reader_resource_floor")


def trio(p,prefix):
    return tuple(p[prefix+"_"+k+"_sha256"] for k in ("packet","approval","evidence"))


def lifecycle_pins(p,step):
    result={k:p[k] for k in l.PINS}
    if step==2:
        result.update(dict(zip(("prior_lifecycle_packet_sha256","prior_lifecycle_approval_sha256",
                                "prior_lifecycle_evidence_sha256"),trio(p,"step1"))))
    return result


def paths(n,step):
    if step==0:
        return a.output(n),a.review_dir(n)/"packet.json",a.approval_path(n)
    return l.output(n,step),l.review_dir(n,step)/"packet.json",l.approval_path(n,step)


def accepted_tip(n,step,p):
    """Same receipt binding as verify_completed; no live probe."""
    folder,_,_=paths(n,step)
    pp,ap,ep=trio(p,"adoption" if step==0 else "step"+str(step))
    h=a.read(folder/"evidence.json",ep)
    if step==0:
        result=a.validate(folder,h,n,{k:p[k] for k in a.PINS},pp,ap)
        require(result["local_adoption_verified"] is True,"chain_adoption_required")
    else:
        result=l.validate(folder,h,n,lifecycle_pins(p,step),pp,ap,step)
        require(result["local_lifecycle_verified"] is True,"chain_lifecycle_required")
    a.read(folder/"evidence.json",ep)
    require(result["auto_published"] is False,"chain_unpublished_required")
    return result


def stage_documents(n,step,p):
    folder,packet_path,approval_path=paths(n,step)
    pp,ap,ep=trio(p,"adoption" if step==0 else "step"+str(step))
    h=a.read(folder/"evidence.json",ep)
    pkt=a.read_canonical(packet_path,pp)
    approval=a.read_canonical(approval_path,ap)
    expected=a.SCOPE if step==0 else l.SCOPE
    stage_pins={k:p[k] for k in a.PINS} if step==0 else lifecycle_pins(p,step)
    require(h["scope"]==pkt["scope"]==expected and type(h["attempt"]) is type(pkt["attempt"]) is int
            and h["attempt"]==pkt["attempt"]==n and equal(h["pins"],stage_pins)
            and equal(pkt["pins"],stage_pins) and h["packet_sha256"]==pp and h["approval_sha256"]==ap
            and h["complete"] is True and h["quarantined"] is False,"chain_stage_binding")
    if step==0:
        a.validate_approval(approval,pkt,pp)
    else:
        require(type(pkt["step"]) is type(h["step"]) is int and pkt["step"]==h["step"]==step,"chain_stage_step")
        l.validate_approval(approval,pkt,pp)
    db=folder/"candidate.sqlite"
    require(a.db_hash(db)==h["candidate_db_sha256"] and a.db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"],
            "chain_stage_db")
    return folder,h,pkt,approval


def lookup_evidence(folder,h,pkt,approval,step):
    # Reuse independently validated SQL/FTS state; re-bind its exact target
    # lookup/history/export to the previously captured stdout receipts.
    base=folder/"initial.sqlite";db=folder/"candidate.sqlite"
    if step==0:
        state=a.state(base,db,approval)
        history=[state["revision"]]
        row_id=state["row_id"]
        previous=None
    else:
        state=l.state(base,db,pkt)
        history=state["history"]
        row_id=pkt["row_id"]
        previous=pkt["current"]
    current=history[-1]
    word=current["word"];sid=current["sense_id"]
    live=current["action"]!="revoked"
    tokens=a.x.tokens(word+" "+current["definition"]) if live else []
    old=a.x.tokens(word+" "+previous["definition"]) if previous else []
    checked=lambda seq:sorted({t for t in seq if any(ch.isalnum() for ch in t)})
    matched=checked(tokens)
    absent=sorted(set(checked(old))-set(matched))
    target=[r for r in state["lookup"]["candidates"] if r["source_id"]=="approved" and r["sense_id"]==sid]
    provenance=[r for r in state["lookup"]["provenance"] if r["source_id"]=="approved" and r["sense_id"]==sid]
    require(len(target)==len(provenance)==int(live),"chain_target_lookup")
    exports=[r for r in state["exports"] if r["sense_id"]==sid]
    require(equal(exports,[current] if live else []),"chain_target_export")
    c=a.read(folder/"child.json",h["child_sha256"])
    capture_pins={}
    commands=a.commands(folder,pkt,approval) if step==0 else l.commands(folder,pkt)
    for stage in ("lookup","history","export"):
        receipt=c["processes"][stage]
        d=folder/stage
        out=raw.raw_file(d/"baseline-stdout.bin",expected=receipt["streams"]["stdout"]["sha256"])
        err=raw.raw_file(d/"baseline-stderr.bin",expected=receipt["streams"]["stderr"]["sha256"])
        a.w.process_receipt(receipt,commands[stage],out,err,30)
        if step==0:
            a.check_cli(stage,out,pkt,approval,state)
        else:
            l.check_cli(stage,out,pkt,state)
        capture_pins[stage]=raw.sha(out)
    require(a.db_hash(db)==h["candidate_db_sha256"] and a.db_hash(base)==pkt["base_db_sha256"],"chain_final_db")
    return dict(history=history,current=dict(revision=current,active=live,
        approval_status="approved_local_only" if live else "revoked"),
        exact_lookup=dict(query=word,target=target[0] if live else None,
            target_provenance=provenance[0] if live else None,
            target_first=live,target_present=live,returned_candidates=len(state["lookup"]["candidates"]),
            scope="selected approved sense only; other lookup candidates omitted"),
        fts=dict(row_id=row_id,live_row_present=live,stored_tokens=" ".join(tokens) if live else None,
            matched_terms=matched,absent_prior_terms=absent,
            scope="target row and alphanumeric MATCH terms checked by existing SQL validators"),
        export_target=exports[0] if live else None,validated_stdout_sha256=capture_pins)


def verify(n,step,p):
    pins_ok(n,step,p)
    admit_reader()
    src=sources()
    accepted=accepted_tip(n,step,p)
    stages=[];previous=None;dismissed=None;existing=None
    for i in range(step+1):
        folder,h,pkt,approval=stage_documents(n,i,p)
        if i==0:
            dismissed=pkt["dismissed_existing_ids"];existing=pkt["existing_candidates"]
        else:
            require(pkt["base_db_sha256"]==previous and pkt["prior_scope"]==(a.SCOPE if i==1 else l.SCOPE)
                    and pkt["query_scope"]==a.v2.SCOPE,"chain_predecessor")
        require(equal(pkt["dismissed_existing_ids"],dismissed) and equal(pkt["existing_candidates"],existing),
                "chain_dismissal_binding")
        operation="adopt" if i==0 else pkt["operation"]
        require((i!=2 or operation=="revoke") and (i!=1 or step!=2 or operation=="edit"),"chain_operation")
        pp,ap,ep=trio(p,"adoption" if i==0 else "step"+str(i))
        previous=h["candidate_db_sha256"]
        stages.append(dict(step=i,operation=operation,packet_sha256=pp,approval_sha256=ap,evidence_sha256=ep,
                           base_db_sha256=pkt["base_db_sha256"],candidate_db_sha256=previous))
    require(previous==accepted["candidate_db_sha256"] and equal(dismissed,accepted["dismissed_existing_ids"])
            and equal(existing,accepted["existing_candidates"]),"chain_tip_binding")
    evidence=lookup_evidence(folder,h,pkt,approval,step)
    require(len(evidence["history"])==step+1 and evidence["current"]["approval_status"]==accepted["approval_status"],
            "chain_history_binding")
    # Revalidate the full selected chain, including all approvals/ancestors,
    # after reading the target state, not merely the top receipt hash.
    require(equal(accepted_tip(n,step,p),accepted) and sources()==src,"chain_changed_during_read")
    admit_reader()
    return dict(a.FLAGS,scope=SCOPE,attempt=n,step=step,verified=True,read_only=True,
        selected_snapshot_only=True,latest_state_verified=False,live_operational_admission_verified=False,
        approval_time_authenticated=False,external_pins=p,source_sha256=src,stages=stages,
        dismissed_existing_ids=dismissed,existing_candidates=existing,**evidence)


class Once(argparse.Action):
    def __call__(self,parser,namespace,values,option_string=None):
        if getattr(namespace,self.dest,None) is not None:
            parser.error("duplicate argument: "+option_string)
        setattr(namespace,self.dest,values)


def parse_args(argv=None):
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    parser.add_argument("--attempt",type=int,required=True,action=Once)
    parser.add_argument("--step",type=int,choices=(0,1,2),required=True,action=Once)
    for k in sorted(ALL_PINS):
        parser.add_argument("--"+k.replace("_","-"),action=Once)
    args=parser.parse_args(argv)
    p={k:getattr(args,k) for k in ALL_PINS if getattr(args,k) is not None}
    pins_ok(args.attempt,args.step,p)
    return args.attempt,args.step,p


def main(argv=None):
    try:
        result=verify(*parse_args(argv))
    except (ValueError,OSError,KeyError,TypeError,AttributeError,sqlite3.Error) as exc:
        print(json.dumps(dict(verified=False,scope=SCOPE,error=type(exc).__name__),sort_keys=True))
        return 2
    print(json.dumps(result,sort_keys=True,ensure_ascii=True,allow_nan=False))
    return 0


if __name__=="__main__":
    sys.exit(main())
