"""Exploratory local-only dictionary morphology audit. No raw words printed.
The external parser is a comparison implementation, not a certified oracle.
"""
import argparse, collections, json, re, subprocess, sys
from pathlib import Path
import normalize_community as norm
import bekko_reference as ref

LOCK_SHA="2f9ec75c83c28787e75fcd7db2ab63329052fa58d2a77c22ec8c47402c475766"
# The parser emits hyphens to mark internal morphemes; compare the exact
# input with the reconstructed lexical surface, never strip input punctuation.
NODE=r"""
const fs=require('fs'), l=require(process.argv[1]);
const xs=JSON.parse(fs.readFileSync(0,'utf8'));
const out=xs.map(([kind,word])=>{
 try {
  const r=l.romoi_lahi_cmaxes(word), a=r["te spuda"];
  if(r.tcini!=="snada")return "parser_rejected";
  if(!Array.isArray(a))return "unknown";
  if(a.length!==1 || !Array.isArray(a[0]) || a[0][0]!==kind)return "type_or_token_disagreement";
  if(typeof a[0][1]!=="string")return "unknown";
  return a[0][1].replace(/-/g,"")===word?"exact_match":"surface_disagreement";
 } catch(e){return "unknown";}
});
console.log(JSON.stringify(out));
"""
def old_shape(w):
    return isinstance(w,str) and bool(norm.WORD.fullmatch(w)) and len(w)>=5 and w[-1] in "aeiou" and w[0] in "bcdfgjklmnprstvxz"

def eligible_surface(w):
    # Broaden only the ASCII single-token surface, including vowel-initial
    # words and y-initial candidates. No case folding, pauses, apostrophe
    # replacement, whitespace or punctuation normalization.
    return isinstance(w,str) and len(w)>=5 and w[-1] in "aeiou" and bool(norm.WORD.fullmatch(w))

def classify(word, status):
    if status=="exact_match" and eligible_surface(word):
        return "agreement_retained" if old_shape(word) else "recoverable_excluded"
    if status=="unknown":
        return "unknown_retained" if old_shape(word) else "unknown_excluded"
    if status=="exact_match":
        return "noncanonical_excluded"
    return "disputed_retained" if old_shape(word) else "disputed_excluded"

def parser_path(path):
    p=ref.local_path(path)
    lock=(p/"package-lock.json").read_bytes()
    if norm.sha(lock)!=LOCK_SHA:raise ValueError("unexpected parser lock")
    pkg=p/"node_modules"/"lojban"
    if json.loads((pkg/"package.json").read_text(encoding="utf8"))["version"]!="2.0.48":
        raise ValueError("unexpected parser version")
    return pkg

def audit(language, pkg, node="node"):
    source=norm.SOURCES[language]
    raw=(norm.ROOT/".local-source-audit"/source["filename"]).read_bytes()
    if norm.sha(raw)!=source["sha256"]:raise ValueError("raw hash mismatch")
    data=norm.read_json(raw)
    if len(data)!=source["count"]:raise ValueError("raw count mismatch")
    ids=set();rows=[];audit_rows=[];counts=collections.Counter()
    for x in data:
        ident=x.get("definition_id")
        if type(ident) is not int or ident<=0 or ident in ids:raise ValueError("invalid definition ID")
        ids.add(ident)
        if x["word_type"] not in norm.KINDS:continue
        if not isinstance(x.get("word"),str) or len(x["word"].encode("utf8"))>512:
            counts[(x["word_type"],"unknown_input")]+=1
            continue
        rows.append(x)
    for start in range(0,len(rows),256):
        batch=rows[start:start+256]
        inp=[[x["word_type"],x["word"]] for x in batch]
        p=subprocess.run([node,"-e",NODE,str(pkg)],input=json.dumps(inp).encode(),capture_output=True,timeout=90,check=True)
        flags=json.loads(p.stdout)
        if len(flags)!=len(batch):raise ValueError("parser response count mismatch")
        for x,status in zip(batch,flags):
            if status not in {"exact_match","unknown","parser_rejected","type_or_token_disagreement","surface_disagreement"}:
                raise ValueError("unknown parser response")
            label=classify(x["word"],status)
            valid=norm.valid_definition(x.get("definition"))
            counts[(x["word_type"],label)]+=1
            if label=="recoverable_excluded" and valid:
                counts[(x["word_type"],"recoverable_valid_definition")]+=1
            audit_rows.append(dict(definition_id=x["definition_id"],kind=x["word_type"],word=x["word"],
                                   parser_status=status,classification=label,valid_definition=valid))
    return {"raw_sha256":source["sha256"],"total":len(rows),"counts":[dict(kind=k,status=s,count=v) for (k,s),v in sorted(counts.items())]},audit_rows

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--parser");p.add_argument("--output");p.add_argument("--node",default="node");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        assert classify("spageti","exact_match")=="agreement_retained"
        assert classify("asparagi","exact_match")=="recoverable_excluded"
        assert classify("spageti","parser_rejected")=="disputed_retained"
        assert classify("melnau","unknown")=="unknown_retained"
        assert classify(".asparagi","exact_match")=="noncanonical_excluded"
        assert classify("bad word","exact_match")=="noncanonical_excluded"
        print("6 synthetic classification tests passed");return
    pkg=parser_path(a.parser);out=ref.local_path(a.output)
    if out.relative_to(ref.ROOT).parts[0].casefold() in {".local-models",".local-source-audit"}:
        raise ValueError("reserved output directory")
    version=subprocess.check_output([a.node,"--version"],timeout=10).decode().strip()
    major=int(version.lstrip("v").split(".")[0]);out.mkdir()
    summaries={}
    for language in norm.SOURCES:
        summary,rows=audit(language,pkg,a.node)
        payload=norm.json_bytes(rows)
        (out/(language+"-audit.json")).write_bytes(payload)
        summaries[language]=dict(summary,audit_sha256=norm.sha(payload))
        print(json.dumps({language:summaries[language]}),flush=True)
    (out/"summary.json").write_bytes(norm.json_bytes(dict(scope="exploratory_not_certified",parser_lock_sha256=LOCK_SHA,node_version=version,declared_node_requirement_met=major>=25,results=summaries)))
if __name__=="__main__":main()
