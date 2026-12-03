import argparse,json,math,os,subprocess,tempfile,time,struct
from pathlib import Path
import bekko_reference as ref
import sqlite_vectors as sv

def quantiles(xs):
    xs=sorted(xs)
    return {"n":len(xs),"p50_s":xs[math.ceil(.5*len(xs))-1],"p95_s":xs[math.ceil(.95*len(xs))-1]}

def main():
    p=argparse.ArgumentParser(description="Exploratory local timings, not the fixed quality evaluation")
    p.add_argument("--db",required=True);p.add_argument("--index",required=True)
    p.add_argument("--model",choices=ref.MODELS,required=True)
    p.add_argument("--queries",required=True);p.add_argument("--repeats",type=int,default=3)
    a=p.parse_args()
    db=ref.local_path(a.db);idx=ref.local_path(a.index)
    qs=json.loads(ref.local_path(a.queries).read_text(encoding="utf-8"))
    if not isinstance(qs,list) or not 1<=len(qs)<=20 or not all(isinstance(q,str) and 0<len(q.encode("utf8"))<=4096 for q in qs) or not 1<=a.repeats<=20:
        raise ValueError("invalid exploratory inputs")
    exe=ref.ROOT/"target"/"release"/("lexigen.exe" if os.name=="nt" else "lexigen")
    t=time.perf_counter();enc=sv.Encoder(a.model);load=time.perf_counter()-t
    profile=sv.profile(a.model);times={};corpus=None
    def record(k,v):times.setdefault(k,[]).append(v)
    def cli(args):
        t=time.perf_counter()
        result=subprocess.run([str(exe),*map(str,args)],capture_output=True,check=True,timeout=120)
        return json.loads(result.stdout),time.perf_counter()-t
    with tempfile.TemporaryDirectory(prefix="bench-",dir=idx.parent) as tmp:
        ep=Path(tmp)/"query.json"
        for _ in range(a.repeats):
            for q in qs:
                blob,stages=enc.embed(q)
                for key,v in zip(("tokenize","inference","pooling"),stages):record(key,v)
                ep.write_bytes(sv.canonical(dict(profile,ordered_text_sha256=sv.sha(sv.canonical([q])),sample_count=1,vectors=[struct.unpack("<384f",blob)])))
                _,dt=cli(["lookup",db,q]);record("lexical_cli",dt)
                r,dt=cli(["hybrid-sqlite",db,q,idx,ep]);record("hybrid_cli",dt)
                record("hybrid_plus_embed",dt+sum(stages))
                for key,v in r["timings"].items():record(key,v)
                c=r["metadata"]["corpus_sha256"]
                if corpus is not None and c!=corpus:raise ValueError("corpus changed")
                corpus=c
    print(json.dumps({"status":"exploratory_no_gold","model":a.model,"corpus_sha256":corpus,"query_file_sha256":sv.sha(ref.local_path(a.queries).read_bytes()),"model_load_s":load,"index_bytes":idx.stat().st_size,"timings":{k:quantiles(v) for k,v in times.items()}},sort_keys=True))

if __name__=="__main__":
    main()
