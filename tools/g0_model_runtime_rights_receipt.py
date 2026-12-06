"""Model selection rights metadata preflight; claims are not permissions.
Only fixed public metadata and externally pinned claim bytes; no model files.
"""
import hashlib
import json
import argparse
import base64
import os
import re
import types
from pathlib import Path
import stat
import sys

BASE="bda2675a1f63341d378ea9e8c2f60e98bec27938"
ROOT=Path(__file__).resolve().parents[1]
PINS={
 "tools/verify_g0_model_artifact_metadata.py":("11a9530a4df0b7d561036602357808a56e3d01f8","807c794597de72d0b2dacb5e175f189793e8a9cab82cf20be5d1e174847ec6d2"),
 "docs/evidence/g0-model-artifact-metadata-20261206.json":("dbcbe1f45497cdb7a51d19a4c371434e6aaf407c","eb5a5ff5c605eab2f6366578b582ca3ae7ff6233b7b7fe0531772d849d0bfaee"),
 "docs/evidence/g0-runtime-configuration-20261206.json":("4864af07d72fd3701af7e0b37b27c146ca3eeed8","7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8"),
 "tools/g0_selected_closure_semantics.py":("d8c649f21f3f5603e3a24c730f2bbc4ca49ee365","87deac9f391958ed4fbbee8e800940603396fd3f2db7eece8465b1b22325d63e"),
 "docs/evidence/g0-wheel-source-rights.json":("4ae93f762f473cfdb9d91a40a5a763356f73a455","a838da2f235e71b4026cbbf1d4ee1f72ab0a9a1dac6b14df82a84f9459f8bad0"),
 "docs/evidence/g0-fixed-wheel-lock-projection.json":("ad47128799ef401dd03431ccbf57529a9d7ee4b2","861c570fa84bfe2fd6100f8aeb376472ccc391f963c4df2403c629245484bf48"),
 "docs/evidence/g0-pep658-dependency-declarations-20261206.json":("74162d93dcf4cbe3db7ae5476053849633708e1a","d200e75ed23c019a9a3ec5248949cb839690b6d17fc53afb016e060f39ef50a0"),
 "docs/evidence/g0-35-wheel-public-provenance.json":("430690abe20eed972d489563acac266985cc5463","14af355ac1a9ed6a90bf73b3df1805e799c9c14f45494a5126ecaba8db350a41"),
}
LIMIT=65536
PUBLIC_LIMIT=2*2**20
LOCK="22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
PROVENANCE_BLOB="430690abe20eed972d489563acac266985cc5463"
PROVENANCE_PATH="docs/evidence/g0-35-wheel-public-provenance.json"
PURPOSE="local-offline-runtime-selection"

def require(ok,why):
    if not ok:raise ValueError(why)

def sha(b):return hashlib.sha256(b).hexdigest()

def pin(v):
    return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None and v!="0"*64

def identity(v):
    return type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}",v) is not None

def obj(d,keys):
    require(type(d) is dict and set(d)==set(keys.split()),"schema")

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate JSON key")
        d[k]=v
    return d

def reject(_):raise ValueError("nonfinite JSON")

def load(raw,h):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(h) and sha(raw)==h,"external byte pin")
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject)

def bounded_read(p,maximum):
    p=Path(p).absolute()
    for q in (*reversed(p.parents),p):
        s=q.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not (getattr(s,"st_file_attributes",0)&0x400),"fixed source link")
    before=p.lstat()
    require(p.resolve(strict=True)==p and stat.S_ISREG(before.st_mode) and
            0<before.st_size<=maximum,"fixed source type/size")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    def identity(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,"st_file_attributes",0))
    with os.fdopen(os.open(p,flags),"rb") as f:
        opened=os.fstat(f.fileno())
        require(identity(opened)==identity(before),"fixed source changed")
        b=f.read(maximum+1)
        after=os.fstat(f.fileno())
        require(identity(opened)==identity(after) and opened.st_ctime_ns==after.st_ctime_ns
                and len(b)==opened.st_size,"fixed source changed")
    final=p.lstat()
    require(identity(final)==identity(before) and final.st_ctime_ns==before.st_ctime_ns,"fixed source changed")
    return b

def pinned_read(path,pins):
    b=bounded_read(path,LIMIT if path.suffix==".py" else PUBLIC_LIMIT)
    blob,h=pins
    require(sha(b)==h and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==blob,"fixed source pin")
    return b

def fixed_read(path):
    require(path in PINS,"fixed path")
    return pinned_read(ROOT/path,PINS[path])

def fixed_module(path):
    require(path in ("tools/verify_g0_model_artifact_metadata.py","tools/g0_selected_closure_semantics.py"),
            "fixed verifier path")
    data=fixed_read(path)
    module=types.ModuleType("_fixed_"+Path(path).stem)
    module.__file__=str(ROOT/path)
    exec(compile(data,module.__file__,"exec",dont_inherit=True),module.__dict__)
    require(module.ROOT==ROOT,"fixed verifier origin")
    return module

def profiles():
    path="tools/verify_g0_model_artifact_metadata.py"
    m=fixed_module(path)
    # Invoke the unchanged prior semantic validator on exact pinned captured
    # bytes rather than its unbounded path-based convenience loader.
    raw={p:fixed_read(p) for p in (m.PATH,m.PRIOR)}
    d,prior=m.parse(raw[m.PATH]),m.parse(raw[m.PRIOR])
    require(m.semantics(d,prior)["configured_file_and_license_references"]==33,"model metadata census")
    out={}
    runtime=prior["runtime_selection"]
    for row in d["profiles"]:
        kind,key=row["kind"],row["profile"]
        group=runtime["qwen_generation" if kind=="qwen" else "bekko_embedding"]
        c=next(c for c in group["candidates"] if c["key"]==key)
        config=dict(group["common_tokenizer_and_license_files"],**c["files"]) if kind=="qwen" else {
            "onnx/model.onnx":{"sha256":c["model_sha256"],"bytes":c["model_bytes"]},
            "tokenizer.json":group["tokenizer"]}
        index={x["path"]:x for x in row["entries"]}
        files={}
        for p in row["runtime_expected_paths"]:
            item=index[p];cp=config[p]
            files[p]={"path":p,"git_oid":item["oid"],"size":item["size"],
                "lfs_sha256":item.get("lfs",{}).get("oid"),"configured_sha256":cp.get("sha256"),
                "configured_git_oid":cp.get("git_blob_sha1")}
        out[kind+"/"+key]={"repository":row["repository"],"revision":row["revision"],"files":files}
    require(all(fixed_read(p)==data for p,data in raw.items()),"fixed source changed")
    fixed_read(path)
    return out

def validate(*,selection_bytes,selection_sha256,claim_bytes,claim_pins):
    """External pins must come from an independent source; no actual rights verified.
    One claim per configured path per purpose, including configured license references.
    Unknown/deny claims are preserved as blockers, not silently upgraded.
    """
    s=load(selection_bytes,selection_sha256)
    obj(s,"schema evidence_kind profile repository revision purpose producer files conversion_lineage")
    require(type(s["schema"]) is int and s["schema"]==1 and s["evidence_kind"] in ("synthetic","external-claim"),"selection schema")
    require(s["purpose"]==PURPOSE and identity(s["producer"]),"selection purpose/producer")
    all_profiles=profiles()
    require(type(s["profile"]) is str and s["profile"] in all_profiles,"unknown profile")
    expected=all_profiles[s["profile"]]
    require((s["repository"],s["revision"])==(expected["repository"],expected["revision"]),"profile identity")
    require(type(s["files"]) is list and len(s["files"])==len(expected["files"]),"file census")
    seen=set()
    for f in s["files"]:
        obj(f,"path git_oid size lfs_sha256 configured_sha256 configured_git_oid")
        p=f["path"]
        require(type(p) is str and p in expected["files"] and p not in seen,"duplicate/unknown file")
        require(type(f["size"]) is int and f==expected["files"][p],"file identity")
        seen.add(p)
    keys={p+"|"+purpose for p in seen for purpose in ("execute","redistribute")}
    lineage=s["conversion_lineage"]
    obj(lineage,"status")
    require(lineage["status"] in ("unknown","external-claim"),"conversion status")
    if lineage["status"]=="external-claim":keys.add("conversion-lineage")
    require(type(claim_bytes) is dict and type(claim_pins) is dict and set(claim_bytes)==set(claim_pins)==keys,"claim census")
    require(all(pin(h) for h in claim_pins.values()) and len(set(claim_pins.values()))==len(keys),"distinct claim pins")
    decisions={"execute":[],"redistribute":[]}
    for k in sorted(keys):
        c=load(claim_bytes[k],claim_pins[k])
        common="schema evidence_kind selection_sha256 profile repository revision claimant producer"
        if k=="conversion-lineage":
            obj(c,common+" purpose lineage_evidence_sha256")
        else:
            obj(c,common+" purpose file decision")
        require(type(c["schema"]) is int and c["schema"]==1 and c["evidence_kind"]==s["evidence_kind"],"claim schema")
        require(c["selection_sha256"]==selection_sha256 and (c["profile"],c["repository"],c["revision"],c["producer"])==
                (s["profile"],s["repository"],s["revision"],s["producer"]),"claim selection binding")
        require(identity(c["claimant"]) and c["claimant"].casefold()!=s["producer"].casefold(),"independent claimant label")
        if k=="conversion-lineage":
            require(c["purpose"]=="conversion-lineage" and pin(c["lineage_evidence_sha256"]),"lineage claim")
            continue
        p,purpose=k.rsplit("|",1)
        require(c["purpose"]==purpose and type(c["file"]) is dict and
                type(c["file"].get("size")) is int and c["file"]==expected["files"][p],"claim file/purpose binding")
        require(c["decision"] in ("allow","deny","unknown"),"rights decision")
        decisions[purpose].append(c["decision"])
    return {"metadata_consistent":True,"evidence_kind":s["evidence_kind"],"profile":s["profile"],
        "selection_sha256":selection_sha256,"claim_pins":dict(claim_pins),
        "file_references":len(seen),"rights_claims":2*len(seen),
        "execute_claims_all_allow":all(x=="allow" for x in decisions["execute"]),
        "redistribute_claims_all_allow":all(x=="allow" for x in decisions["redistribute"]),
        "rights_claim_decision_counts":{k:{v:items.count(v) for v in ("allow","deny","unknown")}
                                         for k,items in decisions.items()},
        "conversion_lineage_claim_status":lineage["status"],
        "claimant_authenticated":False,"rights_authenticated":False,"actual_payload_verified":False,
        "conversion_lineage_verified":False,"training_data_rights_verified":False,
        "execution_authorized":False,"redistribution_authorized":False,
        "selected_release_profile_frozen":False,"formal_g0_accepted":False}

def provenance_row(p,q,m,r):
    """Validate recorded public metadata identity, not signatures or payload."""
    require(tuple(p[k] for k in ("name","version","filename","lock_sha256","lock_size_bytes"))==
            tuple(q[k] for k in ("name","version","filename","lock_sha256","lock_size_bytes")) and
            type(p["lock_size_bytes"]) is int,"provenance row identity")
    sidecar=p["previous_pep658_sidecar_sha256"]
    require(pin(sidecar) and sidecar==m["metadata_sha256"],"provenance sidecar identity")
    require(all(p[k] is False for k in ("local_execution_authorized","redistribution_authorized",
            "actual_archive_RECORD_NOTICE_audit_completed","wheel_payload_downloaded_or_opened_by_this_audit",
            "independent_cryptographic_verification_performed")),"provenance permission promotion")
    require(type(q["attestation_expected"]) is bool and
            r["attestation_expected"] is q["attestation_expected"],"provenance expectation mismatch")
    name=q["name"];status=p["pypi_provenance_status"]
    if name=="torch":
        require(p["index"]=="PyTorch CPU simple index; not PyPI" and status=="not_applicable_external_host"
                and p["pypi_artifact_match"]=="not_applicable_external_host"
                and "pypi_publish_attestation_present" not in p and not q["attestation_expected"]
                and p["index_sha256"]==q["lock_sha256"] and p["index_sha256_matches_lock"] is True
                and p["index_core_metadata_sha256"]==p["index_dist_info_metadata_sha256"]=="sha256="+sidecar
                and p["index_sidecar_sha256_matches_existing"] is True
                and p["data_provenance_attribute_present"] is False
                and p["slsa_build_provenance_in_pypi_bundle"] is None,"external index metadata")
        return "external-index","fixed-lock-size-only"
    require(p["index"]=="PyPI" and p["pypi_exact_filename_match"] is True
            and p["pypi_sha256_matches_lock"] is True and p["pypi_sha256"]==q["lock_sha256"]
            and p["slsa_build_provenance_in_pypi_bundle"] is False,"PyPI artifact identity")
    if name in ("numpy","httpx"):
        require(p["pypi_size_bytes_exact_api_value"] is None and "pypi_size_matches_lock" not in p
                and p["pypi_size_evidence"]=={"numpy":"16.6 MB (rounded display)",
                                              "httpx":"73.5 kB (rounded display)"}[name],
                "historical rounded size evidence")
        size_status="fixed-lock-size; public-rounded-only"
    else:
        require(type(p["pypi_size_bytes_exact_api_value"]) is int and
                p["pypi_size_bytes_exact_api_value"]==q["lock_size_bytes"]
                and p["pypi_size_matches_lock"] is True,"public exact size mismatch")
        size_status="public-exact-size-matches-lock"
    present=p["pypi_publish_attestation_present"]
    require(type(present) is bool and present is q["attestation_expected"],"provenance expectation mismatch")
    if present:
        require(status=="present" and p["attestation_subject_matches_lock"] is True,"publish metadata status")
        evidence=p["provenance"]
        if name=="numpy":
            require("pypi_integrity_http_status" not in p and
                    evidence["predicate_type"]=="https://docs.pypi.org/attestations/publish/v1"
                    and evidence["subject"]==[{"name":q["filename"],"digest":{"sha256":q["lock_sha256"]}}],
                    "historical NumPy subject identity")
        else:
            require(p["pypi_integrity_http_status"]==200 and
                    evidence["independent_cryptographic_verification"]=="not_performed" and
                    evidence["attestation_subjects"]==[{"name":q["filename"],"sha256":q["lock_sha256"]}],
                    "publish metadata subject identity")
        return "present-metadata-only",size_status
    require(((name=="httpx" and "provenance" not in p and status=="absent" and "pypi_integrity_http_status" not in p
              and p["attestation_subject_matches_lock"] is False) or
             (name!="httpx" and p["provenance"] is None and status=="not_found_404" and p["pypi_integrity_http_status"]==404
              and p["attestation_subject_matches_lock"] is None)),"missing publish metadata status")
    return "missing",size_status

def wheel_rights_projection(receipt):
    """Join selected nodes to exact fixed metadata, not to actual artifacts.

    Primary source text references are recorded in the pinned ledger; source
    revision-to-build linkage remains conditional. The provenance ledger is
    joined as fixed metadata only; no cryptographic verification is performed.
    """
    paths=("docs/evidence/g0-wheel-source-rights.json",
           "docs/evidence/g0-fixed-wheel-lock-projection.json",
           "docs/evidence/g0-pep658-dependency-declarations-20261206.json",PROVENANCE_PATH)
    raw={p:fixed_read(p) for p in paths}
    require(len(raw[PROVENANCE_PATH])==219134,"provenance ledger size")
    rights,lock,pep,provenance=(json.loads(raw[p].decode("utf8"),object_pairs_hook=unique,parse_constant=reject) for p in paths)
    require(rights["lock_sha256"]==lock["lock_sha256"]==pep["lock_sha256"]==provenance["lock"]["sha256"]==LOCK,
            "wheel ledger lock identity")
    require(pep["source"]["source_blob"]==PROVENANCE_BLOB and
            pep["source"]["source_path"]==PROVENANCE_PATH,
            "provenance reference identity")
    def index(rows):
        require(type(rows) is list and len(rows)==35,"wheel ledger census")
        out={}
        for r in rows:
            require(identity(r["name"]),"wheel ledger name")
            name=re.sub(r"[-_.]+","-",r["name"]).lower()
            require(name not in out,"wheel ledger duplicate")
            out[name]=r
        return out
    ri,li,pi,vi=(index(d["rows"]) for d in (rights,lock,pep,provenance))
    require(ri.keys()==li.keys()==pi.keys()==vi.keys(),"wheel ledger census")
    require(provenance["lock"]["wheel_count"]==lock["wheel_count"]==35 and
            provenance["lock"]["total_size_bytes"]==lock["total_size_bytes"]==
            sum(q["lock_size_bytes"] for q in li.values())==241117600,"wheel ledger size census")
    formal=provenance["formal_metrics_unchanged"]
    require(all(formal[k]=="0/35" for k in ("actual_archive_record_notice_audit",
            "local_execution_authorized","redistribution_authorized")) and
            all(formal[k] is False for k in ("rights_authorized","freeze","formal_gate","formal_g0_accepted")) and
            provenance["collection"]["independent_cryptographic_verifications"]==0 and
            provenance["collection"]["pypi_slsa_build_provenance_bundles"]==0,"provenance gate promotion")
    flags=("actual_archive_notice_verified","execution_permission","redistribution_permission",
           "complete_third_party_notice_census","obligations_complete")
    statuses={};sizes={}
    for k,r in ri.items():
        q=li[k];m=pi[k]
        require((r["version"],r["filename"],r["lock_sha256"],r["lock_size_bytes"])==
                (q["version"],q["filename"],q["lock_sha256"],q["lock_size_bytes"]) and
                (m["version"],m["filename"],m["wheel_sha256"])==
                (q["version"],q["filename"],q["lock_sha256"]),"wheel ledger artifact identity")
        require(all(r[f] is False for f in flags) and type(r["attestation_expected"]) is bool,
                "wheel ledger permission promotion")
        statuses[k],sizes[k]=provenance_row(vi[k],q,m,r)
    status_counts={s:list(statuses.values()).count(s) for s in ("present-metadata-only","missing","external-index")}
    require(status_counts=={"present-metadata-only":15,"missing":19,"external-index":1}
            and list(sizes.values()).count("public-exact-size-matches-lock")==32,"provenance metadata census")
    require(provenance["collection"]["pypi_publish_attestations"]==15 and
            provenance["collection"]["pypi_integrity_404"]==19 and
            provenance["collection"]["external_non_pypi_index_records"]==1,"provenance recorded census")
    selected=[];seen=set()
    for n in receipt["nodes"]:
        k=n["name"]
        require(k in ri and k not in seen,"selected wheel ledger census")
        seen.add(k);r=ri[k];m=pi[k]
        require((n["version"],n["filename"],n["wheel_sha256"],n["metadata_sha256"])==
                (r["version"],r["filename"],r["lock_sha256"],m["metadata_sha256"]),
                "selected wheel ledger artifact identity")
        selected.append(dict(name=k,version=n["version"],filename=n["filename"],wheel_sha256=n["wheel_sha256"],
            metadata_sha256=n["metadata_sha256"],size_bytes=r["lock_size_bytes"],
            artifact_metadata_identity="verified-fixed-metadata",
            source_text_status="recorded" if r["primary_source"] else "missing",
            source_build_binding="conditional",source_binding_claim=r["source_binding_status"],
            publish_attestation_expected=r["attestation_expected"],
            publish_attestation_metadata_status=statuses[k],public_size_evidence_status=sizes[k],
            provenance_verification="fixed-metadata-identity-only",actual_archive_notice_status="missing",
            independent_crypto_verified=False,
            execution_permission=False,redistribution_permission=False))
    require(all(fixed_read(p)==data for p,data in raw.items()),"wheel ledger changed")
    return dict(selected_wheel_ledger_rows=selected,selected_wheel_metadata_identity_count=len(selected),
        wheel_source_ledger_sha256=PINS[paths[0]][1],provenance_reference_blob=PROVENANCE_BLOB,
        provenance_ledger_sha256=PINS[PROVENANCE_PATH][1],provenance_ledger_reverified=True,
        provenance_ledger_metadata_identity_count=len(vi),provenance_sidecar_identity_count=len(vi),
        provenance_publish_metadata_counts=status_counts,
        provenance_selected_publish_metadata_counts={s:sum(statuses[k]==s for k in seen) for s in status_counts},
        provenance_public_exact_size_count=32,independent_crypto_verified=False,
        selected_wheel_execution_permissions=0,selected_wheel_redistribution_permissions=0)

def runtime_profile_check(*,selection_bytes,selection_sha256,claim_bytes,claim_pins,
                          target_bytes,target_sha256,receipt_bytes,receipt_sha256):
    """Local-use claim consistency, never runtime/rights admission."""
    path="tools/g0_selected_closure_semantics.py"
    dep=fixed_module(path)
    m=validate(selection_bytes=selection_bytes,selection_sha256=selection_sha256,
               claim_bytes=claim_bytes,claim_pins=claim_pins)
    b=dep.base
    require(type(target_bytes) is bytes and b.digest(target_sha256) and b.sha(target_bytes)==target_sha256,
            "target pin")
    t=b.parse(target_bytes)
    expected="qwen_generation" if m["profile"].startswith("qwen/") else "bekko_embedding"
    require(t.get("profile")==expected,"model/dependency profile mismatch")
    r=dep.validate(target_bytes=target_bytes,target_sha256=target_sha256,
                   receipt_bytes=receipt_bytes,receipt_sha256=receipt_sha256)
    require(r["bounded_marker_version_consistent"] is True and r["evidence_kind"]==m["evidence_kind"],
            "model/dependency evidence kind")
    require(m["execute_claims_all_allow"] is True,"incomplete or denied local execution claims")
    ledger=wheel_rights_projection(b.parse(receipt_bytes))
    require(ledger["selected_wheel_metadata_identity_count"]==r["selected_nodes"],"selected wheel count")
    fixed_read(path)
    return dict(m,dependency_profile=expected,dependency_target_sha256=target_sha256,
                dependency_receipt_sha256=receipt_sha256,bounded_marker_version_consistent=True,
                dependency_semantics=r,**ledger,
                selected_runtime_claims_consistent=True,actual_install_verified=False,
                selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,
                runtime_verified=False,formal_g0_accepted=False)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--check-source-pins",action="store_true")
    p.add_argument("--bundle",type=Path)
    p.add_argument("--bundle-sha256")
    a=p.parse_args(argv)
    try:
        if a.check_source_pins:
            require(a.bundle is None and a.bundle_sha256 is None,"source-only mode")
            for path in PINS:fixed_read(path)
            ps=profiles();out=dict(fixed_source_pins_verified=len(PINS),profiles=len(ps),
                file_references=sum(len(v["files"]) for v in ps.values()),formal_g0_accepted=False)
        else:
            require(a.bundle is not None and pin(a.bundle_sha256),"external bundle pin required")
            path=a.bundle.absolute()
            maximum=4*2**20
            raw=bounded_read(path,maximum)
            require(0<len(raw)<=maximum and sha(raw)==a.bundle_sha256,"external bundle pin")
            d=json.loads(raw.decode("utf8"),object_pairs_hook=unique,parse_constant=reject)
            obj(d,"schema purpose selection selection_sha256 claims claim_pins dependency")
            require(type(d["schema"]) is int and d["schema"]==1 and d["purpose"]==PURPOSE,"bundle scope")
            def decode(x,limit=LIMIT):
                require(type(x) is str,"metadata base64")
                v=base64.b64decode(x,validate=True)
                require(base64.b64encode(v).decode("ascii")==x and 0<len(v)<=limit,"canonical metadata bytes")
                return v
            require(type(d["claims"]) is dict and len(d["claims"])<=23,"claim bound")
            args=dict(selection_bytes=decode(d["selection"]),selection_sha256=d["selection_sha256"],
                      claim_bytes={k:decode(x) for k,x in d["claims"].items()},claim_pins=d["claim_pins"])
            if d["dependency"] is None:
                out=validate(**args)
            else:
                dep=d["dependency"];obj(dep,"target target_sha256 receipt receipt_sha256")
                out=runtime_profile_check(**args,target_bytes=decode(dep["target"]),
                     target_sha256=dep["target_sha256"],receipt_bytes=decode(dep["receipt"],2**20),
                     receipt_sha256=dep["receipt_sha256"])
            require(bounded_read(path,maximum)==raw,"bundle changed")
        print(json.dumps(out,sort_keys=True,allow_nan=False));return 0
    except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError,OverflowError) as exc:
        print(json.dumps(dict(metadata_consistent=False,execution_authorized=False,
              redistribution_authorized=False,formal_g0_accepted=False,error=type(exc).__name__)))
        return 2

if __name__=="__main__":sys.exit(main())

