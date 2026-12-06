"""Bounded partial receipt metadata consistency for a fixed missing-root profile.

Reuses the exact PR95 base and semantic primitives. The full validator's
missing-profile-roots rejection is preserved; this add-on checks the supplied
body that the full validator cannot reach. No solver, permission, installation,
native linkage, environment authentication, or complete closure is claimed.
"""
import hashlib
import os
from pathlib import Path
import stat
import types

ROOT=Path(__file__).resolve().parents[1]
SEMANTICS="tools/g0_selected_closure_semantics.py"
BASE="tools/g0_selected_closure_receipt.py"
PINS={
    SEMANTICS:("d8c649f21f3f5603e3a24c730f2bbc4ca49ee365",
               "87deac9f391958ed4fbbee8e800940603396fd3f2db7eece8465b1b22325d63e"),
    BASE:("722e35f39535da661265cfe0d7d3076df873ccf0",
          "d25e1558a23c504f48da5fe6a5ff951fc13a51235a588411c6c969b3cef54347"),
}
SCOPE="fixed public partial selected dependency metadata; missing profile roots; nonoperational"
SOURCE_LIMIT=65536
FLAGS=("complete_closure_metadata_consistent","structural_metadata_consistent",
       "marker_version_semantics_verified","target_environment_authenticated",
       "selected_closure_verified","native_linkage_verified","runtime_verified",
       "artifact_bytes_verified","sbom_verified","execution_permission",
       "redistribution_permission","execution_authorized","redistribution_authorized",
       "rights_authenticated","independent_crypto_verified","formal_g0_accepted",
       "general_pep508_pep440_compliance","solver_executed")


def require(ok,reason):
    if not ok:raise ValueError(reason)


def read_pinned(path,pin):
    """Capture bounded regular source bytes, validate both pins before exec."""
    path=Path(path).absolute()
    for p in (*reversed(path.parents),path):
        st=p.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,"st_file_attributes",0)&0x400),
                "partial source link")
    before=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode)
            and 0<before.st_size<=SOURCE_LIMIT,"partial source type/size")
    def identity(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,"st_file_attributes",0))
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        a=os.fstat(f.fileno());require(identity(a)==identity(before),"partial source changed")
        raw=f.read(SOURCE_LIMIT+1);b=os.fstat(f.fileno())
        require(identity(a)==identity(b) and a.st_ctime_ns==b.st_ctime_ns and len(raw)==a.st_size,
                "partial source changed")
    final=path.lstat()
    require(identity(final)==identity(before) and final.st_ctime_ns==before.st_ctime_ns,"partial source changed")
    require((hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest(),
             hashlib.sha256(raw).hexdigest())==pin,"partial source pin")
    return raw


def load_semantics():
    # Capture/check BOTH fixed project sources before either can execute.
    raw={p:read_pinned(ROOT/p,pin) for p,pin in PINS.items()}
    s=types.ModuleType("_fixed_partial_receipt_semantics")
    s.__file__=str(ROOT/SEMANTICS)
    # The prior semantics module independently pins and loads its own base.
    exec(compile(raw[SEMANTICS],s.__file__,"exec",dont_inherit=True),s.__dict__)
    require(s.ROOT==s.base.ROOT==ROOT and s.FIXED_VALIDATOR==PINS[BASE] and
            s.base.__file__==str(ROOT/BASE),"partial source origin")
    s.source_pin()
    return s


def validate(*,receipt_bytes,receipt_sha256,target_bytes,target_sha256):
    """Verify supplied metadata only, for an actually missing fixed root.

    All declared active children of supplied nodes must be supplied and
    version-compatible. Missing roots and reachability from available roots
    are separate diagnostics; disconnected nodes are not a validated closure.
    """
    s=load_semantics();b=s.base
    args=dict(receipt_bytes=receipt_bytes,receipt_sha256=receipt_sha256,
              target_bytes=target_bytes,target_sha256=target_sha256)
    # Preserve the exact target, pin, environment and extras checks of the
    # existing full validator. Only its precise missing-fixed-root rejection
    # is eligible for this additional, nonoperational body inspection.
    try:
        b.validate(**args)
    except ValueError as e:
        if str(e)!="missing profile roots":raise
    else:
        raise ValueError("partial validator requires missing fixed profile roots")
    nodes,meta,profiles=b.load_fixed()
    t=b.parse(target_bytes);r=b.parse(receipt_bytes);env=t["environment"]
    roots=set(profiles[t["profile"]])
    missing_fixed=roots-nodes.keys()
    require(bool(missing_fixed) and set(t["roots"])==roots,"partial missing fixed roots")
    # Restrict version parsing even for the case where no active declaration
    # mentions the full Python version.
    s.release(env["python_full_version"])
    b.obj(r,"schema evidence_kind target_sha256 lock_sha256 nodes decisions native_scope runtime_scope")
    require(type(r["schema"]) is int and r["schema"]==1 and r["evidence_kind"] in ("synthetic","external-claim")
            and r["target_sha256"]==target_sha256 and r["lock_sha256"]==b.LOCK,"receipt binding")
    require(r["native_scope"]==r["runtime_scope"]=="unverified","native/runtime promotion")
    require(type(r["nodes"]) is list and 0<len(r["nodes"])<=35,"node census")
    selected={};python_absent=0
    for n in r["nodes"]:
        b.obj(n,"name version filename wheel_sha256 metadata_sha256 python_decision")
        k=n["name"]
        require(type(k) is str and k in nodes and k not in selected,"unknown/duplicate node")
        m=meta[k]
        require((n["version"],n["filename"],n["wheel_sha256"],n["metadata_sha256"])==
                (m["version"],m["filename"],m["wheel_sha256"],m["metadata_sha256"]),"artifact identity")
        require(n["python_decision"]=="compatible-external-claim","Requires-Python unresolved")
        s.version_parts(n["version"])
        rp=m["requires_python"]
        require(rp is None or (type(rp) is str and bool(rp.strip())),"unsupported Requires-Python")
        specs=[] if rp is None else s.parse_specs(rp)
        require(s.matches_version(env["python_full_version"],specs),"Requires-Python mismatch:"+k)
        python_absent+=int(rp is None)
        selected[k]=n
    expected={(k,i):req for k in selected for i,req in enumerate(meta[k]["requires_dist"])}
    require(type(r["decisions"]) is list and len(r["decisions"])==len(expected),"edge census")
    seen=set();adj={k:set() for k in selected}
    active_count=unconstrained=inactive=extras_count=prerelease_count=0
    for e in r["decisions"]:
        b.obj(e,"parent index requirement child marker_decision version_decision")
        require(type(e["parent"]) is str and type(e["index"]) is int,"edge identity")
        key=e["parent"],e["index"]
        require(key in expected and key not in seen and e["requirement"]==expected[key],
                "unknown/duplicate edge")
        seen.add(key)
        child,active,specs,extras=s.declaration(expected[key],env)
        require(type(e["child"]) is str and child==e["child"],"semantic child mismatch")
        require(e["marker_decision"]==("active" if active else "inactive"),
                "marker decision mismatch:"+key[0]+":"+str(key[1]))
        if active:
            require(child in selected,"missing active child")
            require(e["version_decision"]=="compatible-external-claim","unresolved version")
            require(s.matches_version(nodes[child]["version"],specs),
                    "version decision mismatch:"+key[0]+":"+str(key[1]))
            adj[key[0]].add(child)
            active_count+=1;unconstrained+=int(not specs)
        else:
            require(e["version_decision"]=="not-applicable","inactive version")
            inactive+=1;extras_count+=int(extras)
            prerelease_count+=int(any(alpha for _,_,_,alpha in specs))
    require(seen==expected.keys() and active_count+inactive==len(expected),"edge census")
    missing_selected=roots-selected.keys()
    reached=roots & selected.keys();todo=list(reached)
    while todo:
        for child in adj[todo.pop()]-reached:
            reached.add(child);todo.append(child)
    unreachable=selected.keys()-reached
    require(missing_fixed<=missing_selected and bool(missing_selected),"partial root boundary")
    # Repeat source and fixed public evidence checks. No historical helper
    # execution; base.load_fixed only reads the exact eight pinned files.
    s.source_pin()
    require(b.load_fixed()==(nodes,meta,profiles),"fixed metadata changed")
    for p,pin in PINS.items():read_pinned(ROOT/p,pin)
    return dict(scope=SCOPE,status="PARTIAL_METADATA_ONLY",profile=t["profile"],
        evidence_kind=r["evidence_kind"],receipt_sha256=receipt_sha256,target_sha256=target_sha256,
        supplied_metadata_consistent=True,bounded_marker_version_consistent=True,
        full_validator_rejection="missing profile roots",missing_fixed_roots=sorted(missing_fixed),
        missing_selected_roots=sorted(missing_selected),reachable_supplied_nodes=sorted(reached),
        unreachable_supplied_nodes=sorted(unreachable),selected_nodes=len(selected),
        declaration_edges=len(expected),marker_checks=len(seen),requires_python_checks=len(selected),
        requires_python_absent=python_absent,active_version_checks=active_count,
        active_declaration_edges=active_count,unique_active_graph_edges=sum(map(len,adj.values())),
        active_unconstrained=unconstrained,inactive_version_not_evaluated=inactive,
        inactive_dependency_extras_not_evaluated=extras_count,
        inactive_prerelease_constraints_not_evaluated=prerelease_count,
        source_sha256={p:pin[1] for p,pin in dict(b.PINS,**PINS).items()},
        **{k:False for k in FLAGS})
