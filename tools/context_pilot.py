"""Development-only real corpus context-ranking smoke, no human gold."""
import argparse
import json
import os
import subprocess
import hashlib
import eval_exposure_audit as ex
import curation_workflow as cw

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",required=True)
    p.add_argument("--exposures-output",required=True)
    a=p.parse_args()
    out,exposures=map(ex.output_path,(a.output,a.exposures_output))
    if out==exposures or out.exists() or exposures.exists():raise ValueError("new outputs required")
    # Explicitly exposed draft concepts, illustrative contexts, never fixed test.
    pairs=[("はし","橋を渡る"),("はし","箸で食べる"),("かみ","紙に書く"),("かみ","髪を切る"),("あめ","雨が降る"),("あめ","飴を食べる")]
    base=json.loads(cw.read(ex.local_path(".local-slice-g/dev-curation-intake.json")))
    known={c["query"] for c in base["cases"]}
    if any(q not in known for q,_ in pairs):raise ValueError("query is not in development intake")
    db=ex.local_path(".local-slice-c-dictionary/store.sqlite")
    exe=ex.ROOT/"target"/"release"/("lexigen.exe" if os.name=="nt" else "lexigen")
    records=[]
    for q,c in pairs:
        proc=subprocess.run([str(exe),"context-candidates",str(db),q,c],capture_output=True,check=True,timeout=60)
        r=json.loads(proc.stdout)
        if (r["corpus_sha256"]!=base["provisional_corpus_sha256"] or r["provenance_sha256"]!=base["provisional_provenance_sha256"] or r["semantic_status"]!="unknown" or r["selected_existing"] or r["new_candidates"]):
            raise ValueError("unexpected ranking result")
        ranks=r["candidates"]
        records.append(dict(query=q,context=c,candidate_count=len(ranks),context_overlap=sum(x["context_rank"] is not None for x in ranks),changed_positions=sum(x["rank"]!=x["query_rank"] for x in ranks),top_changed=bool(ranks and ranks[0]["query_rank"]!=1),result=r))
    registry=sorted({s for q,c in pairs for s in (q,c,q+" "+c)})
    data=dict(scope="exposed development smoke; no gold or quality claim",corpus_sha256=base["provisional_corpus_sha256"],provenance_sha256=base["provisional_provenance_sha256"],records=records,summary=dict(cases=len(records),candidates=sum(r["candidate_count"] for r in records),context_overlap=sum(r["context_overlap"] for r in records),changed_positions=sum(r["changed_positions"] for r in records),top_changed=sum(r["top_changed"] for r in records),human_gate=False))
    out.parent.mkdir(parents=True,exist_ok=True)
    exposures.parent.mkdir(parents=True,exist_ok=True)
    with out.open("xb") as f:f.write(ex.canonical(data))
    with exposures.open("xb") as f:f.write(ex.canonical(registry))
    print(json.dumps({**data["summary"],"sha256":hashlib.sha256(out.read_bytes()).hexdigest(),"exposure_count":len(registry),"exposure_sha256":hashlib.sha256(exposures.read_bytes()).hexdigest()},sort_keys=True))

if __name__=="__main__":main()
