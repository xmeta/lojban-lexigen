"""Dev-only exploratory retrieval pilot, never a frozen or expert gold set.
The authored Japanese glosses and target gismu are provisional. No gold
is passed to the search program. All individual outcomes stay local.
"""
import argparse, hashlib, json, math, os, sqlite3, struct, subprocess, tempfile, time
from pathlib import Path
import bekko_reference as ref
import sqlite_vectors as sv

# Independent concepts; not a random sample, and not the formal dev96/test144.
PILOT=[
    ("走る","bajra"),("泳ぐ","limna"),("読む","tcidu"),("書く","ciska"),
    ("飲む","pinxe"),("食べる","citka"),("眠る","sipna"),("歌う","sanga"),
    ("見る","viska"),("聞く","tirna"),("知る","djuno"),("学ぶ","cilre"),
    ("赤い","xunre"),("青い","blanu"),("白い","blabi"),("黒い","xekri"),
]
def stats(xs):
    if not xs:return None
    ordered=sorted(xs)
    return dict(n=len(xs),p50_s=ordered[math.ceil(.5*len(xs))-1],p95_s=ordered[math.ceil(.95*len(xs))-1])
def rank_metrics(records,mode):
    n=len(records);missing=0;rr=0.;hits={k:0 for k in (1,5,20)};word_hits={k:0 for k in hits}
    timings=[]
    for r in records:
        item=r["arms"].get(mode)
        if item is None:
            missing+=1;continue
        ranks=item["keys"];words=item["words"]
        target=r["target_key"];word=r["target_word"]
        for k in hits:
            hits[k]+=int(target in ranks[:k]);word_hits[k]+=int(word in words[:k])
        rr+=1/(ranks.index(target)+1) if target in ranks else 0.
        timings.append(item["elapsed_s"])
    return dict(denominator=n,missing=missing,sense_hit_counts=hits,target_word_hit_counts=word_hits,
                sense_mrr=None if missing or not n else rr/n,latency=stats(timings),formal_gate=False)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",required=True);p.add_argument("--a8m-index",required=True);p.add_argument("--a25m-index",required=True);p.add_argument("--output",required=True)
    a=p.parse_args()
    db=ref.local_path(a.db);out=ref.local_path(a.output)
    if out.exists():raise ValueError("output already exists")
    exe=ref.ROOT/"target"/"release"/("lexigen.exe" if os.name=="nt" else "lexigen")
    conn=sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)
    conn.execute("BEGIN")
    wordmap={(src,sense):word for src,sense,word in conn.execute("SELECT source_id,sense_id,word FROM senses")}
    records=[]
    for i,(q,w) in enumerate(PILOT):
        target=["LLG-G","gismu:"+w]
        if wordmap.get(tuple(target))!=w:raise ValueError("draft target missing in corpus")
        records.append(dict(group_id=f"pilot-{i:02d}",query=q,target_word=w,target_key=target,arms={}))
    def cli(*args):
        t=time.perf_counter()
        r=subprocess.run([str(exe),*map(str,args)],capture_output=True,check=True,timeout=120)
        return json.loads(r.stdout),time.perf_counter()-t
    def keys(rows):
        return [[v["source_id"],v["sense_id"]] for v in rows]
    def arm(ks,elapsed):
        return dict(keys=ks,words=[wordmap[tuple(k)] for k in ks],elapsed_s=elapsed)
    for r in records:
        x,dt=cli("lookup",db,r["query"])
        r["arms"]["lexical"]=arm(keys(x["candidates"]),dt)
    builds={}
    with tempfile.TemporaryDirectory(prefix="pilot-",dir=out.parent) as temp:
        artifact=Path(temp)/"query.json"
        corpus=None
        for model,index in [("a8m",a.a8m_index),("a25m",a.a25m_index)]:
            idx=ref.local_path(index)
            t=time.perf_counter();encoder=sv.Encoder(model);load=time.perf_counter()-t
            profile=sv.profile(model);encoder.embed("warmup")
            builds[model]=dict(load_s=load,index_bytes=idx.stat().st_size,profile=profile)
            for r in records:
                q=r["query"];blob,stage=encoder.embed(q)
                artifact.write_bytes(sv.canonical(dict(profile,ordered_text_sha256=sv.sha(sv.canonical([q])),sample_count=1,vectors=[struct.unpack("<384f",blob)])))
                x,dt=cli("hybrid-sqlite",db,q,idx,artifact)
                identity=(x["metadata"]["corpus_sha256"],x["metadata"]["provenance_sha256"])
                if corpus is not None and identity!=corpus:raise ValueError("corpus changed")
                corpus=identity
                dense=keys([v["key"] for v in x["dense"]])
                fused=keys([v["row"] for v in x["candidates"]])
                # Dense ranking is measured within the hybrid CLI: no invented
                # isolated end-to-end dense latency.
                r["arms"][model+"_dense"]=arm(dense,sum(stage)+x["timings"]["validated_dense_scan_s"])
                r["arms"][model+"_hybrid"]=arm(fused,sum(stage)+dt)
                r["arms"][model+"_hybrid"]["stage_s"]=dict(x["timings"],tokenize_s=stage[0],embedding_s=stage[1],pooling_s=stage[2])
            del encoder
    conn.close()
    summary={"scope":"authored_dev_pilot_not_formal_gold","groups":len(records),"corpus_sha256":corpus[0],"provenance_sha256":corpus[1],
             "model_load":builds,"metrics":{m:rank_metrics(records,m) for m in ("lexical","a8m_dense","a8m_hybrid","a25m_dense","a25m_hybrid")},
             "dense_latency_scope":"embedding stages plus validated dense scan within hybrid; excludes other stages",
             "hybrid_latency_scope":"embedding stages plus fresh CLI; excludes load/artifact write","human_gate":False,"gates_pass":False}
    payload=sv.canonical(dict(summary=summary,records=records))
    with out.open("xb") as f:f.write(payload)
    print(json.dumps(dict(summary,raw_sha256=hashlib.sha256(payload).hexdigest()),ensure_ascii=True),flush=True)
if __name__=="__main__":main()
