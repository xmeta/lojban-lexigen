"""Exploratory independent morphology comparison, no formal acceptance.
Use only synthetic root combinations; npm install separately with --ignore-scripts.
"""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
import bekko_reference as ref

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parser",required=True)
    p.add_argument("--gismu",required=True);p.add_argument("--rafsi",required=True)
    a=p.parse_args()
    parser=ref.local_path(a.parser)
    package=parser/"node_modules"/"lojban"
    if json.loads((package/"package.json").read_text(encoding="utf8"))["version"]!="2.0.48":
        raise ValueError("unexpected parser version")
    lock=(parser/"package-lock.json").read_bytes()
    if json.loads(lock)["packages"]["node_modules/lojban"]["integrity"]!="sha512-NxH1Vl6xI6pBi1BNQ7KdygWQE58HqJcKC77+lbQfj+zNugHl9qPeJ+6wc5KzhNSfoY5EBEoNps1cvrcqe0eLCw==":
        raise ValueError("unexpected parser package integrity")
    exe=ref.ROOT/"target"/"debug"/("lexigen.exe" if os.name=="nt" else "lexigen")
    roots=["melbi","nanmu","namcu"]*2
    import tempfile
    all_words=[];groups=[]
    with tempfile.TemporaryDirectory(prefix="morph-",dir=parser.parent) as tmp:
        db=Path(tmp)/"empty.sqlite"
        for n in range(2,7):
            result=subprocess.run([str(exe),"compose-multi",str(db),str(ref.local_path(a.gismu)),str(ref.local_path(a.rafsi)),"test-only concept",*roots[:n]],capture_output=True,check=True,timeout=120)
            words=[c["word"] for c in json.loads(result.stdout)["candidates"]]
            if not words:raise ValueError("empty candidate group")
            groups.append((n,len(all_words),len(words)));all_words.extend(words)
    script="const fs=require('fs');const l=require(process.argv[1]);const xs=JSON.parse(fs.readFileSync(0,'utf8'));console.log(JSON.stringify(xs.map(w=>l.xulujvo(w))))"
    result=subprocess.run(["node","-e",script,str(package)],input=json.dumps(all_words).encode(),capture_output=True,check=True,timeout=120)
    flags=json.loads(result.stdout)
    if len(flags)!=len(all_words) or any(type(v) is not bool for v in flags):raise ValueError("invalid comparison response")
    rows=[{"n":n,"count":count,"accepted":sum(flags[start:start+count])} for n,start,count in groups]
    print(json.dumps({"scope":"synthetic_root_prefixes_not_full_cll","node":subprocess.check_output(["node","--version"]).decode().strip(),"groups":rows,"total":len(flags),"accepted":sum(flags),"lock_sha256":hashlib.sha256(lock).hexdigest()}))

if __name__=="__main__":main()
