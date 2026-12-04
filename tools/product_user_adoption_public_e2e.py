"""Public X regression with actual CLI and separate test-only Rust morphology.

Never an operational entry, never reads private assets. Synthetic morphology
hashes are substituted only in this test process, not in the product CLI.
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import sys
import tempfile
from unittest.mock import patch

import product_native_user_adoption as x

raw=x.raw
require=x.require


def run(binary,harness,folder):
    base=folder/"base.sqlite";db=folder/"candidate.sqlite"
    g=folder/"gismu.txt";rf=folder/"rafsi.txt"
    raw.write_new(g,b"melbi\nnanmu\nnamcu")
    raw.write_new(rf,b"mel melbi\nnau nanmu\nna'u namcu")
    rows=[dict(source_id="fixture",sense_id="m",word="melbi",language="ja",kind="gismu",gloss="美しい"),
          dict(source_id="fixture",sense_id="n",word="nanmu",language="ja",kind="gismu",gloss="男性")]
    rp=folder/"rows.json";mp=folder/"manifest.json"
    h=raw.write_new(rp,raw.wire(rows))
    raw.write_new(mp,raw.wire(dict(schema_version=1,sha256=h,row_count=len(rows),source_id="fixture",
        language="ja",canonical_url="https://example.invalid/fixture",revision="synthetic-X",license_status="local_use_permitted")))
    actual=0;test_only=0
    def call(*args,ok=True,fixture=False):
        nonlocal actual,test_only
        d=folder/("call-"+str(actual+test_only));d.mkdir()
        if fixture:
            test_only+=1;env=dict(os.environ,LEXIGEN_PUBLIC_FIXTURE_ARGS=raw.wire(list(map(str,args))).decode())
            cmd=[str(harness),"--exact","public_fixture_bridge","--nocapture"]
        else:
            actual+=1;env=None;cmd=[str(binary),*map(str,args)]
        proc=raw._capture(d,"baseline",cmd,env,folder,10,native=True)
        require(proc["complete"] is True and proc["timeout"] is False and proc["overflow"] is False,"public_capture")
        stdout=raw.raw_file(d/"baseline-stdout.bin");stderr=raw.raw_file(d/"baseline-stderr.bin")
        if fixture:
            require(proc["exit_code"]==0 and not stderr,"fixture_exit")
            prefix=b"PUBLIC_FIXTURE_RESPONSE "
            lines=[z[len(prefix):] for z in stdout.splitlines() if z.startswith(prefix)]
            require(len(lines)==1,"fixture_response")
            result=raw.ls.strict_json(lines[0])
            require(set(result)=={"ok","value"} and result["ok"] is ok,"fixture_status")
            return result["value"]
        require(proc["exit_code"]==(0 if ok else 1) and not (stderr if ok else stdout),"actual_exit")
        return raw.ls.strict_json(stdout if ok else stderr)
    require(call("import",base,mp,rp)["imported"]==2,"import")
    pin=x.db_hash(base);x.u.ck.copy_checkpoint(base,db,pin)
    candidate=call("decompose-multi",g,rf,"melnau",fixture=True)["candidates"][0]
    require(candidate["word"]=="melnau" and candidate["components"]==["melbi","nanmu"],"fixture_morphology")
    pkt=dict(base_db_sha256=pin,candidates=[candidate])
    pp="a"*64
    approval=dict(scope=x.SCOPE,packet_sha256=pp,base_db_sha256=pin,candidate=candidate,
        definition="美しい・男性",sense_id="public-X",confirm_local_adoption=True)
    args=["approve-multi",db,g,rf,candidate["word"],approval["definition"],approval["sense_id"],*candidate["components"]]
    require(call(*args,"--approve",ok=False)["error"]=="dictionary hash mismatch","production_pin")
    call(*args,ok=False)
    require(x.db_hash(db)==pin,"unapproved_mutation")
    x.validate_approval(approval,pkt,pp)
    result=call(*args,"--approve",fixture=True)
    # Test-only synthetic lexicon, never a production accepted pin.
    with patch.dict(raw.old.PINS,{x.G:raw.sha(g.read_bytes()),x.R:raw.sha(rf.read_bytes())}):
        expected=x.state(base,db,approval)
        require(raw.equal(result["evidence"],expected["revision"]["evidence"]),"fixture_proof")
        uri="file:"+db.as_posix()+"?mode=ro&immutable=1"
        for stage,value in (
            ("lookup",call("lookup",uri,candidate["word"])),
            ("history",call("history",uri,approval["sense_id"])),
            ("export",call("export-approved",uri,"--local-export"))):
            x.check_cli(stage,raw.wire(value),pkt,approval,expected)
        require(x.db_hash(base)==pin and x.db_hash(db)!=pin,"copy_boundary")
        with closing(sqlite3.connect(db)) as c:
            c.execute("UPDATE search_fts SET tokens='stale' WHERE rowid=?",(expected["row_id"],));c.commit()
        try:x.state(base,db,approval)
        except ValueError:pass
        else:raise ValueError("stale_fts_accepted")
    require(x.db_hash(base)==pin,"original_changed")
    print(json.dumps(dict(scope="public synthetic X actual CLI and separate test-only morphology",
        actual_cli_calls=actual,test_only_calls=test_only,production_morphology_success=False,
        real_q_elf_executed=False,new_model_inference=False,formal_quality_gate=False)))


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--binary",required=True,type=Path);p.add_argument("--fixture-harness",required=True,type=Path)
    a=p.parse_args();binary=a.binary.resolve(strict=True);harness=a.fixture_harness.resolve(strict=True)
    require(sys.platform=="linux" and binary.is_file() and harness.is_file() and binary!=harness,"separate_public_executables")
    with tempfile.TemporaryDirectory(prefix="lexigen-public-X-") as tmp:run(binary,harness,Path(tmp).resolve())
