"""Bounded preexecution runtime admission v2: metadata consistency only.

Uses the fixed #96 model/runtime receipt verifier and the fixed G0 acceptance
verifier. No operation dispatch, live resource probe, installation, DB, model,
private source or dictionary access. A consistent result is always BLOCKED.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT=Path(__file__).resolve().parents[1]
BASE="82ad917bc333bdf61896d5aa47ee3baf7eb525ec"
SCOPE="product runtime admission v2 metadata preflight; nonoperational"
MODEL="tools/g0_model_runtime_rights_receipt.py"
G0="tools/verify_g0_runtime_acceptance.py"
RESIDUAL="docs/evidence/g0-residual-gates-20261206.json"
SOURCE_PINS={
    MODEL:("2a081e971ef58e4fdac055461c4d6659e152be65","efdaaafb80a92b9706ed0222c32484983a16927237565987e0f103cec7f741f7"),
    G0:("a73f6abf0533ea7a3e81f1f951cfdac3289a8ca4","68de208c10a402ef6b7389d8971ec0d6e8bb12c7e874148bad8376c04758ad16"),
}
# Exact public main blobs, including all documents consumed by validate_all.
DOC_BLOBS={
    "rights":"7737e84e2653cd99af8a53fc10c86bd42aa4b520",
    "graph":"bf020a851546a1d230b188eb21c6aff5d7a84b41",
    "runtime":"4864af07d72fd3701af7e0b37b27c146ca3eeed8",
    "performance":"e4be53c1983bb8d207344cfdb0475ee39f8b06c5",
    "resources":"79cd155d2cb84d608c2d55ea40a4a57d12870108",
    "residual":"8f6b753a357ff41afa156a68508bbaf4e5143999",
    "wheel_ledger":"4ae93f762f473cfdb9d91a40a5a763356f73a455",
    "hf_linkage_delta":"2a95e866959ebded0ba71b2c937eeefaf2eedbd5",
    "python_import_inventory":"9b41a7b2b3fc8259b1f5bc52d79b770be29dd1f7",
    "manifest_tree":"c0393ef53fb475acc9b90ba596bc23a1e1dc46ec",
}
RESIDUAL_SHA="76d912649fb09b2234d9b97a0940d211c5c8996aa22e568c019b615d2aca5902"
GATES={
    "wheel_rights_and_provenance":"archive_notice_execution_redistribution_and_crypto_unverified",
    "project_license":"owner_license_unapproved",
    "private_rust_assets":"private_reuse_unapproved",
    "dictionary_rights":"approved_dictionary_snapshot_and_field_rights_missing",
    "model_rights_and_selection":"model_payload_conversion_training_rights_unverified",
    "selected_dependency_and_sbom":"installed_closure_native_linkage_and_sbom_unverified",
    "common_snapshot_diff":"authorized_common_snapshot_comparison_missing",
    "runtime_resources_and_performance":"live_resources_and_formal_measurement_unverified",
}
PROFILES={"qwen/0.6b":"qwen_generation","qwen/1.7b":"qwen_generation",
          "qwen/4b":"qwen_generation","bekko/a8m":"bekko_embedding","bekko/a25m":"bekko_embedding"}
LIMIT=2*2**20
BUNDLE_LIMIT=6*2**20
FALSE_FLAGS=("execution_authorized","redistribution_authorized","operation_capability",
             "formal_g0_accepted","formal_gate","freeze_allowed","actual_install_verified",
             "selected_closure_verified","native_linkage_verified","sbom_verified","runtime_verified",
             "live_resources_verified","formal_performance_verified","authorization_authenticated",
             "independent_pin_origin_verified","synthetic_origin_excluded","actual_model_used_verified")


def require(ok,reason):
    if not ok:raise ValueError(reason)


def sha(data):return hashlib.sha256(data).hexdigest()
def blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode("ascii")+b"\0"+data).hexdigest()
def pin(h):return type(h) is str and re.fullmatch(r"[0-9a-f]{64}",h) is not None and h!="0"*64
def canonical(doc):return json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate JSON key")
        d[k]=v
    return d
def reject(_):raise ValueError("nonfinite JSON")
def parse(data):
    return json.loads(data.decode("utf8"),object_pairs_hook=unique,parse_constant=reject)
def pinned_doc(data,digest,maximum=LIMIT):
    require(type(data) is bytes and 0<len(data)<=maximum and pin(digest) and sha(data)==digest,"external byte pin")
    return parse(data)


def bounded_read(path,maximum=LIMIT):
    path=Path(path).absolute()
    for p in (*reversed(path.parents),path):
        s=p.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,"st_file_attributes",0)&0x400),"metadata link")
    before=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and
            0<before.st_size<=maximum,"metadata regular file/size")
    def identity(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,"st_file_attributes",0))
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        opened=os.fstat(f.fileno())
        require(identity(opened)==identity(before),"metadata changed")
        data=f.read(maximum+1)
        after=os.fstat(f.fileno())
        require(identity(opened)==identity(after) and opened.st_ctime_ns==after.st_ctime_ns
                and len(data)==opened.st_size,"metadata changed")
    final=path.lstat()
    require(identity(final)==identity(before) and before.st_ctime_ns==final.st_ctime_ns,"metadata changed")
    return data


def fixed_read(relative,pins):
    path=Path(relative)
    require(not path.is_absolute() and ".." not in path.parts,"fixed relative path")
    raw=bounded_read(ROOT/path)
    require((blob(raw),sha(raw))==pins,"fixed source/evidence pin")
    return raw


def fixed_module(relative):
    require(relative in SOURCE_PINS,"fixed verifier path")
    raw=fixed_read(relative,SOURCE_PINS[relative])
    module=types.ModuleType("_fixed_"+Path(relative).stem)
    module.__file__=str(ROOT/relative)
    exec(compile(raw,module.__file__,"exec",dont_inherit=True),module.__dict__)
    require(module.ROOT==ROOT,"fixed verifier root")
    return module


def fixed_g0():
    """Execute unchanged validate_all on strictly captured fixed public bytes.

    The legacy convenience source-file checker invokes git on an old commit;
    it is intentionally not invoked. No execution of historical runners.
    """
    g=fixed_module(G0)
    require(set(g.FILES)==set(DOC_BLOBS),"G0 document census")
    paths={p:(DOC_BLOBS[k],g.EXPECTED_SHA256[k]) for k,p in g.FILES.items()}
    require(paths[RESIDUAL][1]==RESIDUAL_SHA,"residual pin")
    raw={p:fixed_read(p,h) for p,h in paths.items()}
    docs={k:g.parse_json(raw[p]) for k,p in g.FILES.items()}
    docs["_sha256"]={k:sha(raw[p]) for k,p in g.FILES.items()}
    docs["_git_blob_sha1"]={k:blob(raw[p]) for k,p in g.FILES.items()}
    docs["_canonical_sha256"]={k:sha(canonical(docs[k])) for k in g.FILES}
    result=g.validate_all(docs)
    require(result["formal_g0_accepted"] is False,"G0 promotion")
    for key,(p,h,b) in g.EXTRA_RESIDUAL_REFS.items():
        require(docs["residual"]["evidence_files"][key]=={"path":p,"sha256":h,"git_blob_sha1":b},
                "supplemental reference")
        paths[p]=(b,h);raw[p]=fixed_read(p,paths[p])
    require(len(paths)==14 and all(fixed_read(p,h)==raw[p] for p,h in paths.items()),"G0 evidence changed")
    fixed_read(G0,SOURCE_PINS[G0])
    return result,docs["residual"],docs["runtime"],{p:h[1] for p,h in paths.items()}


def policy_binding(policy_bytes,policy_sha256,selection_bytes,selection_sha256,
                   claim_bytes,claim_pins,target_bytes,target_sha256,receipt_bytes,receipt_sha256):
    policy=pinned_doc(policy_bytes,policy_sha256,65536)
    require(canonical(policy)==policy_bytes,"canonical policy bytes")
    keys={"schema","scope","evidence_kind","model_profile","dependency_profile","authorization_state",
          "selection_sha256","claim_pins","target_sha256","receipt_sha256","residual_sha256"}
    require(type(policy) is dict and set(policy)==keys and type(policy["schema"]) is int and policy["schema"]==1
            and policy["scope"]==SCOPE,"runtime policy schema/scope")
    require(policy["authorization_state"]=="not-authorized","authorization state must remain not-authorized")
    require(policy["evidence_kind"] in ("synthetic","external-claim") and
            type(policy["model_profile"]) is str and policy["model_profile"] in PROFILES and
            policy["dependency_profile"]==PROFILES[policy["model_profile"]],"runtime profile/evidence kind")
    require(type(claim_bytes) is dict and type(claim_pins) is dict and
            0<len(claim_pins)<=23 and set(claim_bytes)==set(claim_pins),"runtime claim pin census")
    require(all(type(k) is str and pin(h) and type(claim_bytes[k]) is bytes and
                0<len(claim_bytes[k])<=65536 and sha(claim_bytes[k])==h for k,h in claim_pins.items()),
            "runtime claim external pin")
    selection=pinned_doc(selection_bytes,selection_sha256,65536)
    target=pinned_doc(target_bytes,target_sha256,65536)
    receipt=pinned_doc(receipt_bytes,receipt_sha256)
    require(policy["selection_sha256"]==selection_sha256 and policy["claim_pins"]==claim_pins
            and policy["target_sha256"]==target_sha256 and policy["receipt_sha256"]==receipt_sha256
            and policy["residual_sha256"]==RESIDUAL_SHA,"runtime policy pin binding")
    require(selection["profile"]==policy["model_profile"] and target["profile"]==policy["dependency_profile"]
            and selection["evidence_kind"]==receipt["evidence_kind"]==policy["evidence_kind"]
            and receipt["target_sha256"]==target_sha256,"runtime input profile/evidence kind binding")
    return policy,selection,target,receipt


def evaluate(*,policy_bytes,policy_sha256,selection_bytes,selection_sha256,claim_bytes,claim_pins,
             target_bytes,target_sha256,receipt_bytes,receipt_sha256):
    """Return a blocked diagnostic; invalid evidence raises, never dispatches."""
    policy,selection,target,receipt=policy_binding(policy_bytes,policy_sha256,selection_bytes,selection_sha256,
        claim_bytes,claim_pins,target_bytes,target_sha256,receipt_bytes,receipt_sha256)
    g0,residual,runtime,document_pins=fixed_g0()
    require(set(residual["gates"])==set(GATES) and residual["status"]=="BLOCKED" and
            all(x["status"]=="blocked" for x in residual["gates"].values()),"eight G0 gates")
    model=fixed_module(MODEL)
    args=dict(selection_bytes=selection_bytes,selection_sha256=selection_sha256,
              claim_bytes=claim_bytes,claim_pins=claim_pins)
    blockers=[dict(gate=k,code=GATES[k],remaining=residual["gates"][k]["remaining"]) for k in sorted(GATES)]
    # The legacy gate verifier has already checked the exact fixed runtime
    # metadata and residual gate census. Report profile-specific missing roots
    # rather than treating a structurally rejected Bekko receipt as a pass.
    dep_profile=policy["dependency_profile"]
    missing_onnx=(dep_profile=="bekko_embedding" and
        runtime["dependency_source_linkage"]["bekko_embedding"]["onnxruntime_in_fixed_35_wheel_lock"] is False)
    if missing_onnx:
        blockers.append(dict(gate="selected_dependency_and_sbom",code="onnxruntime_missing_from_fixed_lock",
                             remaining=["Bekko requires onnxruntime; the fixed candidate lock does not contain it."]))
    joint=None;rejected=None
    try:
        joint=model.runtime_profile_check(**args,target_bytes=target_bytes,target_sha256=target_sha256,
                                          receipt_bytes=receipt_bytes,receipt_sha256=receipt_sha256)
    except ValueError as exc:
        if not missing_onnx or str(exc)!="missing profile roots":raise
        # Validate model claims separately; dependency evidence has NOT
        # passed the actual joint validator. Never promote this diagnostic.
        model_only=model.validate(**args)
        require(model_only["profile"]==policy["model_profile"] and
                model_only["evidence_kind"]==policy["evidence_kind"] and
                model_only["execution_authorized"] is False,"model-only boundary")
        rejected="missing_profile_roots"
    if joint is not None:
        require(joint["selected_runtime_claims_consistent"] is True and
                joint["profile"]==policy["model_profile"] and joint["dependency_profile"]==dep_profile
                and joint["evidence_kind"]==policy["evidence_kind"] and
                joint["selection_sha256"]==selection_sha256 and joint["claim_pins"]==claim_pins
                and joint["dependency_target_sha256"]==target_sha256
                and joint["dependency_receipt_sha256"]==receipt_sha256,"joint receipt binding")
        require(all(joint[k] is False for k in ("execution_authorized","redistribution_authorized",
            "actual_payload_verified","conversion_lineage_verified","rights_authenticated","runtime_verified",
            "native_linkage_verified","sbom_verified","selected_closure_verified","formal_g0_accepted",
            "selected_release_profile_frozen","independent_crypto_verified")) and
            joint["selected_wheel_execution_permissions"]==joint["selected_wheel_redistribution_permissions"]==0,
            "joint receipt nonauthorization")
    fixed_read(MODEL,SOURCE_PINS[MODEL])
    fixed_read(G0,SOURCE_PINS[G0])
    require(sha(policy_bytes)==policy_sha256 and all(sha(claim_bytes[k])==h for k,h in claim_pins.items()),
            "external evidence changed")
    binding=dict(scope=SCOPE,policy_sha256=policy_sha256,model_profile=policy["model_profile"],
        dependency_profile=dep_profile,evidence_kind=policy["evidence_kind"],authorization_state="not-authorized",
        selection_sha256=selection_sha256,claim_pins=dict(claim_pins),target_sha256=target_sha256,
        receipt_sha256=receipt_sha256,residual_sha256=RESIDUAL_SHA,
        model_verifier_sha256=SOURCE_PINS[MODEL][1],g0_verifier_sha256=SOURCE_PINS[G0][1])
    return dict(scope=SCOPE,status="BLOCKED",model_profile=policy["model_profile"],dependency_profile=dep_profile,
        evidence_kind=policy["evidence_kind"],authorization_state="not-authorized",
        joint_metadata_consistent=joint is not None,dependency_rejection=rejected,
        runtime_input_binding=binding,runtime_input_binding_sha256=sha(canonical(binding)),
        gates={k:{"status":"blocked","reason_code":GATES[k]} for k in sorted(GATES)},blockers=blockers,
        g0_metadata_verification=g0,g0_document_sha256=document_pins,model_runtime_metadata=joint,
        **{k:False for k in FALSE_FLAGS})


def require_execution(**kwargs):
    """Explicit rejection entrypoint. No callback, subprocess or operation API."""
    evaluate(**kwargs)
    raise ValueError("execution blocked: all eight G0 gates remain blocked")


def decode(text,maximum):
    require(type(text) is str,"bundle byte encoding")
    data=base64.b64decode(text,validate=True)
    require(0<len(data)<=maximum and base64.b64encode(data).decode("ascii")==text,"bundle byte encoding")
    return data


def bundle_args(data,digest):
    d=pinned_doc(data,digest,BUNDLE_LIMIT)
    require(type(d) is dict and set(d)=={"policy","policy_sha256","selection","selection_sha256","claims",
        "claim_pins","target","target_sha256","receipt","receipt_sha256"},"bundle schema")
    require(type(d["claims"]) is dict and len(d["claims"])<=23,"bundle claim census")
    return dict(policy_bytes=decode(d["policy"],65536),policy_sha256=d["policy_sha256"],
        selection_bytes=decode(d["selection"],65536),selection_sha256=d["selection_sha256"],
        claim_bytes={k:decode(v,65536) for k,v in d["claims"].items()},claim_pins=d["claim_pins"],
        target_bytes=decode(d["target"],65536),target_sha256=d["target_sha256"],
        receipt_bytes=decode(d["receipt"],LIMIT),receipt_sha256=d["receipt_sha256"])


class Once(argparse.Action):
    def __call__(self,parser,namespace,values,option_string=None):
        if getattr(namespace,self.dest,None) is not None:parser.error("duplicate option")
        setattr(namespace,self.dest,values)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--bundle",type=Path,required=True,action=Once)
    p.add_argument("--bundle-sha256",required=True,action=Once)
    a=p.parse_args(argv)
    try:
        raw=bounded_read(a.bundle,BUNDLE_LIMIT)
        result=evaluate(**bundle_args(raw,a.bundle_sha256))
        require(bounded_read(a.bundle,BUNDLE_LIMIT)==raw,"bundle changed")
        code=2  # never an admission-success exit code
    except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError,OverflowError) as e:
        result=dict(scope=SCOPE,status="REJECTED",joint_metadata_consistent=False,
                    blockers=[{"code":"invalid_or_unavailable_metadata","error_type":type(e).__name__}],
                    **{k:False for k in FALSE_FLAGS})
        code=1
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return code


if __name__=="__main__":
    sys.exit(main())
