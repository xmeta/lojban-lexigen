"""Versioned current-Q installation and acceptance; no acquisition or inference.

Retains old O/S/T/audit/rights code and original receipts. Only explicitly
authorized execution after independent resource recovery is supported. External
digests bind evidence, not authority. No redistribution or formal gate credit.
"""
import argparse
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

import native_product_build as b
import native_runtime_inference_acceptance as u
import native_worker_raw as raw

o=u.o;s=u.s;t=u.t
ROOT=o.ROOT
BASE=ROOT/".local-slice-o"
SCOPE="current-q-install-v1"
FLAGS=dict(s.FLAGS)
require=o.require
equal=s.equal
GIB=o.GIB
STAGES={"bootstrap":90,"pip":300,"pip_check":60,"abi":90}
STAGE_NAMES={k:"install-"+k for k in STAGES}
PROCESS_FILES={v+"-"+stream+".bin" for v in STAGE_NAMES.values() for stream in ("stdout","stderr")}
CORE_FILES={"admission.json","child.json","install-evidence.json","closure.json","requirements.txt"}|PROCESS_FILES
OUTER_FILES={"outer-stdout.bin","outer-stderr.bin"}
DIRS={"venv","home","tmp"}
U_PIN="4d6780096046c772b9f150ea0a1c9d9bb01e022c3db6961316bd3682a3b09545"


def out(attempt):
    require(type(attempt) is int and 1<=attempt<=999,"current_attempt")
    return BASE/("current-q-install-v"+str(attempt))


def host_gate(g,disk,initial=False):
    return o.bootstrap.admitted(g,disk) and disk>=(4*GIB if initial else GIB)


def sources():
    """Public source bytes only, not any historical/private evidence."""
    current=u.sources()
    require(b.digest(b.safe_under(ROOT,"tools/native_runtime_inference_acceptance.py"),2**20)==U_PIN,"U_source_changed")
    fixed=dict(o.receipt.SOURCE_PINS,**o.FIXED)
    names=set(fixed)|{"native_runtime_venv_v3.py","native_runtime_venv_v3.sh",
        "lexical_latency.py","offline_slice_k_semantic.py","openvino_reference.py","bekko_reference.py",
        "native_runtime_install.py","native_runtime_install.sh","native_runtime_inference_acceptance.py",
        "native_worker_raw.py","native_product_build.py","native_product_build.sh",
        "native_runtime_current_q_install.py","native_runtime_current_q_install.sh"}
    for n in sorted(names):
        h=b.digest(b.safe_under(ROOT,"tools/"+n),2**20)
        require(n not in fixed or h==fixed[n],"legacy_public_source_changed")
        require(n not in current or h==current[n],"legacy_source_map_changed")
        current[n]=h
    q=b.manifest(b.safe_under(ROOT,b.Q_MANIFEST),b.Q_SHA,b.Q_NAMES)
    b.verify_tree(ROOT,q,False)
    return dict(current,**{"q/"+name:h for name,h in q.items()},q_manifest_sha256=b.Q_SHA)


def historical_inputs():
    """Retain every historical venv and old model input pin after admission."""
    require(raw.J_SOURCE_MANIFEST_SHA==b.J_SHA and raw.old.PINS.get(raw.J_SOURCE_MANIFEST)==b.J_SHA
            and raw.old.PINS.get(raw.old.ELF)==b.J_ELF,"historical_J_cross_binding")
    j=b.historical_j_pins()
    require(raw.verify_historical_j_inputs()==j,"historical_J_map_changed")
    fixed=dict(o.receipt.OLD_PINS,**{"venv/bin/python":o.receipt.PY_SHA})
    for name,h in fixed.items():
        require(b.digest(b.safe_under(o.receipt.OLD,name),512*2**20)==h,"historical_venv_pin")
    n=".local-slice-n/native-lexical-cold-v3/evidence.json"
    nh="8dc7546871ff2619da5cdefd84d335b566832a56b2116c1d498625de243a1979"
    require(b.digest(b.safe_under(ROOT,n),2**20)==nh,"historical_N_pin")
    return dict(j_manifest_sha256=b.J_SHA,j_elf_sha256=b.J_ELF,j_sources=j,
        old_venv_pins=fixed,n_evidence_sha256=nh,old_model_pins=dict(raw.old.PINS))


def validate_inputs(audit_sha,rights_sha):
    require(raw.hash_ok(audit_sha) and raw.hash_ok(rights_sha),"external_audit_rights_required")
    src=sources()
    historical=historical_inputs()
    prereq=s.verify_admission_inputs(audit_sha,rights_sha)
    require(prereq["audit_outcome_sha256"]==audit_sha and prereq["rights_sha256"]==rights_sha
        and prereq["lock_sha256"]==s.LOCK and prereq["external_rights_authenticity_verified"] is False,
        "audit_rights_cross_binding")
    require(sources()==src,"current_public_sources_changed")
    return dict(scope=SCOPE,source_sha256=src,historical=historical,prerequisites=prereq)


def write(folder,name,doc):
    return raw.write_new(folder/name,u.canonical(doc))


def read(folder,name,pin):
    return u.json_file(folder,name,pin)[0]


def read_current(folder,name):
    data=raw.raw_file(folder/name)
    doc=o.ls.strict_json(data)
    require(data==u.canonical(doc),"noncanonical_current_receipt")
    return doc,raw.sha(data)


def commands(folder):
    v=raw.native_path(folder.relative_to(ROOT).as_posix()+"/venv")
    exe=v+"/bin/python"
    req=raw.native_path(folder.relative_to(ROOT).as_posix()+"/requirements.txt")
    pip=[exe,"-I","-B","-m","pip","--isolated","--disable-pip-version-check"]
    return dict(bootstrap=["/usr/bin/python3","-I","-B","-m","venv","--copies",v],
        pip=pip+["install","--no-index","--require-hashes","--only-binary=:all:","--no-deps",
            "--no-compile","--no-cache-dir","--find-links",raw.native_path(".local-runtime/wheelhouse"),"-r",req],
        pip_check=pip+["check"],abi=[exe,"-I","-B","-c",o.ABI_PROBE])


def run_stage(folder,stage,env,captures,report):
    proc=raw._capture(folder,STAGE_NAMES[stage],commands(folder)[stage],env,ROOT,STAGES[stage],native=True)
    captures[stage]=proc
    raw.success_process(proc)
    data=raw.raw_file(folder/(STAGE_NAMES[stage]+"-stdout.bin"),expected=proc["streams"]["stdout"]["sha256"])
    report.setdefault("processes",{})[stage]=dict(exit_code=0,stdout_sha256=proc["streams"]["stdout"]["sha256"],
        stderr_sha256=proc["streams"]["stderr"]["sha256"])
    return data


def verify_processes(folder,c,captures):
    require(set(captures)==set(STAGES) and set(c["processes"])==set(STAGES),"current_process_census")
    cmds=commands(folder)
    for stage,proc in captures.items():
        raw.success_process(proc)
        require(type(proc["elapsed_seconds"]) in (int,float) and 0<proc["elapsed_seconds"]<=STAGES[stage]+5,"current_process_elapsed")
        data={k:raw.raw_file(folder/(STAGE_NAMES[stage]+"-"+k+".bin"),expected=proc["streams"][k]["sha256"])
            for k in ("stdout","stderr")}
        require(equal(proc,dict(exit_code=0,elapsed_seconds=proc["elapsed_seconds"],timeout=False,overflow=False,
            complete=True,command_sha256=raw.sha(raw.wire(cmds[stage])),streams={k:raw.identity(v) for k,v in data.items()})),
            "current_process_raw")
        require(equal(c["processes"][stage],dict(exit_code=0,stdout_sha256=raw.sha(data["stdout"]),stderr_sha256=raw.sha(data["stderr"]))),
            "current_O_process_binding")
        if stage=="abi":
            require(equal(o.ls.strict_json(data["stdout"]),c["abi"]),"current_ABI_raw")


def audit_match(c,folder,inputs):
    p=inputs["prerequisites"]
    audit=s.audit.OUT
    aggregate,_=s.receipt.read_json(audit/"aggregate.json",p["aggregate_sha256"])
    require(aggregate["private_sbom_sha256"]==p["private_sbom_sha256"],"current_SBOM_pin")
    sbom,_=s.receipt.read_json(audit/"private-sbom.json",p["private_sbom_sha256"])
    closure,_=s.receipt.read_json(audit/"closure.json",aggregate["closure_sha256"])
    actual=o.read_pin(folder/"closure.json",c["closure_sha256"])
    require(equal(actual,closure),"current_closure_audit_mismatch")
    rows=sbom["components"]
    records={r["filename"]:r["record"] for r in rows}
    require(len(rows)==len(records)==35 and equal(records,c["records"]),"current_RECORD_audit_mismatch")


def install(folder,a,report,captures,inputs):
    """Versioned O.install algorithm, using its original validators/primitives.

    Only the final current source check and bounded raw subprocess framing
    differ. The full closure, RECORD, hash-locked pip and ABI steps remain.
    """
    require(a["lock_sha256"]==s.LOCK and raw.hash_ok(a["rights_sha256"]),"current_install_pins")
    raw.checked(o.wh.ROOT,True)
    o.sample(folder,report,"closure")
    c=o.closure.closure(o.wh.ROOT,a["lock_sha256"])
    report["closure_sha256"]=o.bootstrap.write_new(folder/"closure.json",c)
    require(c["dependency_closure_verified"] is True and c["wheel_identity_verified"] is True
        and c["lock_sha256"]==a["lock_sha256"],"closure_refused")
    rows=c["rows"];expected=o.versions(rows)
    report.update(dependency_closure_verified=True,lock_sha256=a["lock_sha256"])
    rights=o.read_pin(o.wh.ROOT/"local-execution-rights.json",a["rights_sha256"],262144)
    o.validate_rights(rights,rows,a["lock_sha256"])
    report.update(rights_receipt_verified=True,rights_sha256=a["rights_sha256"],redistribution_permission_verified=False)
    budget=c["budget"]["declared_unpacked_bytes"]*2+c["budget"]["archive_bytes"]+GIB
    require(type(budget) is int and GIB<budget<=20*GIB,"disk_budget")
    o.sample(folder,report,"record",disk=budget)
    records={}
    for row in rows:
        records[row["filename"]]=o.verify_record(o.wh.ROOT/"wheelhouse"/row["filename"],row)
    require(sum(x["unpacked_bytes"] for x in records.values())<=c["budget"]["declared_unpacked_bytes"],"record_budget")
    report["records"]=records
    # Fail before any import/install if the newly verified inventory differs
    # from the externally pinned, independently revalidated audit.
    audit_match(report,folder,inputs)
    o.sample(folder,report,"bootstrap",disk=budget)
    env=o.env_for(folder);venv=folder/"venv";venv.mkdir(mode=0o700)
    run_stage(folder,"bootstrap",env,captures,report)
    exe=venv/"bin/python"
    raw.checked(exe)
    require(o.sha(exe)==o.receipt.PY_SHA,"interpreter_pin")
    req=folder/"requirements.txt"
    raw.write_new(req,o.requirements(rows))
    report["requirements_sha256"]=o.sha(req)
    o.sample(folder,report,"pip",disk=budget)
    run_stage(folder,"pip",env,captures,report)
    o.sample(folder,report,"pip_check")
    run_stage(folder,"pip_check",env,captures,report)
    o.sample(folder,report,"abi")
    abi=o.ls.strict_json(run_stage(folder,"abi",env,captures,report))
    o.validate_abi(abi,expected,venv)
    report.update(abi=abi,import_abi_verified=True,interpreter_sha256=o.sha(exe),package_versions=expected)
    o.sample(folder,report,"inventory")
    report["venv_identity"]=o.tree_identity(venv)
    require(o.sha(req)==report["requirements_sha256"] and sources()==a["source_sha256"]
        and o.sha(o.wh.ROOT/"wheelhouse.lock.json")==a["lock_sha256"]
        and o.sha(o.wh.ROOT/"local-execution-rights.json")==a["rights_sha256"],"post_pins")
    o.target()
    report.update(installed=True,install_admitted=True)


def admission(a,attempt,inputs):
    s.receipt.exact(a,{"scope","core","inputs"},"current_admission_schema")
    require(a["scope"]==SCOPE and equal(a["inputs"],inputs),"current_admission_inputs")
    c=a["core"];o.validate_admission(c,"install",attempt,inputs["source_sha256"])
    require(c["lock_sha256"]==s.LOCK and c["rights_sha256"]==inputs["prerequisites"]["rights_sha256"]
        and host_gate(c["host"],c["disk_free_bytes"],True),"current_admission_core")


def core_validate(folder,core,ap,attempt,inputs):
    s.receipt.exact(core,{"scope","attempt","complete","admission_sha256","child_sha256",
        "preflight_resources","post_resources","captures"},"current_install_schema")
    require(core["scope"]==SCOPE and type(core["attempt"]) is int and core["attempt"]==attempt
        and core["complete"] is True and core["admission_sha256"]==ap,"current_install_binding")
    require(all(o.receipt.strict_resources(core[k]) for k in ("preflight_resources","post_resources"))
        and core["preflight_resources"]["disk_free_bytes"]>=4*GIB,"current_install_resources")
    a=read(folder,"admission.json",ap);admission(a,attempt,inputs)
    c=read(folder,"child.json",core["child_sha256"])
    for name in ("closure.json","requirements.txt"):raw.checked(folder/name)
    for name in DIRS:raw.checked(folder/name,True)
    o.validate_success(folder,c,a["core"],ap,inputs["source_sha256"])
    verify_processes(folder,c,core["captures"])
    audit_match(c,folder,inputs)
    require(equal(read(folder,"admission.json",ap),a) and equal(read(folder,"child.json",core["child_sha256"]),c),
        "current_receipts_changed")
    return c


def child(attempt,parent,ap):
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT and raw.hash_ok(ap),"current_native_required")
    folder=out(attempt);raw.checked(folder,True)
    names={x.name for x in folder.iterdir()}
    require({"admission.json"}<=names<={"admission.json"}|OUTER_FILES,"current_attempt_used")
    for n in names:raw.checked(folder/n)
    a=read(folder,"admission.json",ap)
    captures={};pre={};post={}
    c=dict(o.FLAGS,mode="install",attempt=attempt,admission_sha256=ap,installed=False,new_model_inference=False,
        dependency_closure_verified=False,import_abi_verified=False,rights_receipt_verified=False,
        install_admitted=False,launch_attempted=False)
    try:
        c.update(namespace=o.wh.namespace(parent),route_probe=o.m.route_probe());o.validate_network(c)
        o.sample(folder,pre,"prerequisites",disk=4*GIB)
        require(a["scope"]==SCOPE,"current_scope")
        p=a["inputs"]["prerequisites"]
        inputs=validate_inputs(p["audit_outcome_sha256"],p["rights_sha256"]);admission(a,attempt,inputs)
        c["source_sha256"]=inputs["source_sha256"];o.target()
        install(folder,a["core"],c,captures,inputs)
        o.sample(folder,post,"post")
        require(equal(validate_inputs(p["audit_outcome_sha256"],p["rights_sha256"]),inputs)
            and equal(o.wh.namespace(parent),c["namespace"]) and equal(o.m.route_probe(),c["route_probe"]),"current_post_inputs")
        ch=write(folder,"child.json",c)
        core=dict(scope=SCOPE,attempt=attempt,complete=True,admission_sha256=ap,child_sha256=ch,
            preflight_resources=pre["wsl_stages"]["prerequisites"],post_resources=post["wsl_stages"]["post"],captures=captures)
        core_validate(folder,core,ap,attempt,inputs)
        ih=write(folder,"install-evidence.json",core)
        print(json.dumps(dict(complete=True,install_sha256=ih),sort_keys=True))
        return 0
    except Exception as exc:
        failure=dict(FLAGS,scope=SCOPE,attempt=attempt,complete=False,admission_sha256=ap,
            failure=type(exc).__name__,captures=captures,child_partial=c)
        write(folder,"failure.json",failure)
        return 2


def outer_command(attempt,ap):
    return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/native_runtime_current_q_install.sh",str(attempt),ap]


def census(folder):
    raw.checked(folder,True)
    names={x.name for x in folder.iterdir()}
    expected=CORE_FILES|OUTER_FILES|DIRS
    require(names in (expected,expected|{"audit-evidence.json"}),"current_output_census")
    for name in names:raw.checked(folder/name,name in DIRS)


def validate(folder,h,p,attempt):
    t.pins_ok(p);require(folder==out(attempt),"current_attempt_path");census(folder)
    s.receipt.exact(h,set(FLAGS)|{"scope","attempt","complete","audit_outcome_sha256","rights_sha256","install_sha256",
        "admission_sha256","child_sha256","outer_process","post_host","post_disk_free_bytes"},"current_host_schema")
    s.strict_flags(h,FLAGS)
    require(h["scope"]==SCOPE and type(h["attempt"]) is int and h["attempt"]==attempt and h["complete"] is True
        and all(h[k]==p[k] for k in ("audit_outcome_sha256","rights_sha256","install_sha256"))
        and host_gate(h["post_host"],h["post_disk_free_bytes"]),"current_host_binding")
    core=read(folder,"install-evidence.json",p["install_sha256"])
    require(core["child_sha256"]==h["child_sha256"] and core["admission_sha256"]==h["admission_sha256"],"current_core_binding")
    inputs=validate_inputs(p["audit_outcome_sha256"],p["rights_sha256"])
    c=core_validate(folder,core,h["admission_sha256"],attempt,inputs)
    proc=h["outer_process"];raw.success_process(proc)
    data={k:raw.raw_file(folder/("outer-"+k+".bin"),expected=proc["streams"][k]["sha256"]) for k in ("stdout","stderr")}
    require(type(proc["elapsed_seconds"]) in (int,float) and 0<proc["elapsed_seconds"]<=985
        and equal(proc,dict(exit_code=0,elapsed_seconds=proc["elapsed_seconds"],timeout=False,overflow=False,complete=True,
        command_sha256=raw.sha(raw.wire(outer_command(attempt,h["admission_sha256"]))),streams={k:raw.identity(v) for k,v in data.items()})),
        "current_outer_process_binding")
    expected=c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+u.canonical(dict(complete=True,install_sha256=p["install_sha256"]))
    require(data["stdout"]==expected and not data["stderr"],"current_outer_raw_binding")
    require(equal(read(folder,"install-evidence.json",p["install_sha256"]),core)
        and equal(validate_inputs(p["audit_outcome_sha256"],p["rights_sha256"]),inputs),"current_post_validation")
    census(folder)
    return dict(scope=SCOPE,pins=p,prerequisites=inputs["prerequisites"],runner_sources=inputs["source_sha256"],
        current_q_sources={k[2:]:v for k,v in inputs["source_sha256"].items() if k.startswith("q/")},
        install_admission_sha256=h["admission_sha256"],install_child_sha256=h["child_sha256"],
        external_rights_authenticity_verified=False)


def verify_install(attempt,p):
    """Caller must already hold a current resource admission; never probes."""
    t.pins_ok(p);folder=out(attempt)
    h=read(folder,"audit-evidence.json",p["audit_install_sha256"])
    result=validate(folder,h,p,attempt)
    require(equal(read(folder,"audit-evidence.json",p["audit_install_sha256"]),h),"current_host_changed")
    return result


def host(attempt,audit_sha,rights_sha):
    require(os.name=="nt" and raw.hash_ok(audit_sha) and raw.hash_ok(rights_sha),"current_external_pins")
    folder=out(attempt);folder.parent.mkdir(exist_ok=True);raw.checked(folder.parent,True);folder.mkdir()
    h=dict(FLAGS,scope=SCOPE,attempt=attempt,complete=False,audit_outcome_sha256=audit_sha,rights_sha256=rights_sha)
    try:
        from openvino_reference import resource_gate
        gate=resource_gate();disk=shutil.disk_usage(folder).free
        require(host_gate(gate,disk,True),"current_host_resource_refused")
        inputs=validate_inputs(audit_sha,rights_sha)
        a=dict(scope=SCOPE,inputs=inputs,core=dict(mode="install",attempt=attempt,host=gate,disk_free_bytes=disk,
            source_sha256=inputs["source_sha256"],lock_sha256=s.LOCK,rights_sha256=rights_sha,install_sha256=None))
        admission(a,attempt,inputs);ap=write(folder,"admission.json",a);h["admission_sha256"]=ap
        proc=raw._capture(folder,"outer",outer_command(attempt,ap),None,ROOT,980);h["outer_process"]=proc
        raw.success_process(proc)
        gate2=resource_gate();disk2=shutil.disk_usage(folder).free
        h.update(post_host=gate2,post_disk_free_bytes=disk2)
        require(host_gate(gate2,disk2),"current_post_host_gate")
        core,ih=read_current(folder,"install-evidence.json")
        h.update(complete=True,install_sha256=ih,child_sha256=core["child_sha256"])
        # The host receipt is deliberately not written until validation passes.
        p=dict(audit_install_sha256="0"*64,install_sha256=ih,audit_outcome_sha256=audit_sha,rights_sha256=rights_sha)
        validate(folder,h,p,attempt)
    except Exception as exc:
        h.update(complete=False,failure=type(exc).__name__)
        if "gate" in locals() and "admission_sha256" not in h:h.update(host=gate,disk_free_bytes=disk)
    hp=write(folder,"audit-evidence.json",h)
    print(json.dumps(dict(complete=h["complete"],audit_install_sha256=hp,install_sha256=h.get("install_sha256") if h["complete"] else None)))
    return 0 if h["complete"] else 2


class Tests(unittest.TestCase):
    def test_public_source_map(self):
        src=sources()
        self.assertEqual(src["q_manifest_sha256"],b.Q_SHA)
        self.assertEqual({k[2:] for k in src if k.startswith("q/")},b.Q_NAMES)
        self.assertEqual(src["native_runtime_install.py"],s.rights.INSTALL_SHA)
        self.assertEqual(src["native_runtime_venv_v3.py"],o.FIXED["native_runtime_venv_v3.py"])

    def test_scope_and_paths(self):
        self.assertEqual(out(1).name,"current-q-install-v1")
        for bad in (True,0,1000,"1"):
            with self.assertRaises(ValueError):out(bad)
        gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=3*GIB,
            gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
        self.assertTrue(host_gate(gate,4*GIB,True))
        self.assertFalse(host_gate(gate,4*GIB-1,True))
        self.assertFalse(host_gate(dict(gate,available_ram_bytes=3*GIB-1),4*GIB,True))
        inputs=dict(source_sha256={"fixture":"a"*64},prerequisites=dict(rights_sha256="b"*64))
        a=dict(scope=SCOPE,inputs=inputs,core=dict(mode="install",attempt=1,host=gate,disk_free_bytes=4*GIB,
            source_sha256=inputs["source_sha256"],lock_sha256=s.LOCK,rights_sha256="b"*64,install_sha256=None))
        admission(a,1,inputs)
        for bad in (dict(a,scope="old"),dict(a,inputs={}),dict(a,core=dict(a["core"],attempt=True)),dict(a,core=dict(a["core"],rights_sha256="c"*64))):
            with self.assertRaises(ValueError):admission(bad,1,inputs)

    def test_host_refusal_no_private_reads(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as st:
            root=Path(tmp).resolve()
            st.enter_context(patch(__name__+".BASE",root/".local-slice-o"))
            st.enter_context(patch(__name__+".os",SimpleNamespace(name="nt")))
            st.enter_context(patch.object(shutil,"disk_usage",return_value=SimpleNamespace(free=4*GIB)))
            st.enter_context(patch("openvino_reference.resource_gate",return_value=dict(admitted=False,cpu_percent=20,
                available_ram_bytes=3*GIB-1,gpu_observation=[])))
            inputs=st.enter_context(patch(__name__+".validate_inputs"));capture=st.enter_context(patch.object(raw,"_capture"))
            with redirect_stdout(io.StringIO()):self.assertEqual(host(1,"a"*64,"b"*64),2)
            inputs.assert_not_called();capture.assert_not_called()
            h,_=read_current(out(1),"audit-evidence.json");self.assertFalse(h["complete"])
            self.assertFalse((out(1)/"admission.json").exists())

    def test_raw_process_and_audit_binding(self):
        # Public synthetic process bytes and inventory; no real wheel, import,
        # venv or rights document. Actual retained raw/command/audit validators.
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as st:
            root=Path(tmp).resolve();folder=root/".local-slice-o/current-q-install-v1";folder.mkdir(parents=True)
            audit=root/"audit";audit.mkdir()
            st.enter_context(patch(__name__+".ROOT",root));st.enter_context(patch.object(s.audit,"OUT",audit))
            c=dict(processes={},abi={"fixture":True})
            caps={}
            for k in STAGES:
                data={"stdout":raw.wire(c["abi"]) if k=="abi" else b"fixture","stderr":b""}
                for stream,value in data.items():raw.write_new(folder/(STAGE_NAMES[k]+"-"+stream+".bin"),value)
                caps[k]=dict(exit_code=0,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,
                    command_sha256=raw.sha(raw.wire(commands(folder)[k])),streams={n:raw.identity(v) for n,v in data.items()})
                c["processes"][k]=dict(exit_code=0,stdout_sha256=raw.sha(data["stdout"]),stderr_sha256=raw.sha(data["stderr"]))
            verify_processes(folder,c,caps)
            with self.assertRaises(ValueError):verify_processes(folder,c,dict(caps,abi=dict(caps["abi"],command_sha256="0"*64)))
            with self.assertRaises(ValueError):verify_processes(folder,c,dict(caps,pip=dict(caps["pip"],timeout=True)))
            cl={"fixture":"closure"}
            c["closure_sha256"]=write(folder,"closure.json",cl)
            cp=write(audit,"closure.json",cl)
            records={"fixture-"+str(i):dict(files=1,unpacked_bytes=2,record_sha256="a"*64) for i in range(35)}
            c["records"]=records
            sb=write(audit,"private-sbom.json",dict(components=[dict(filename=n,record=v) for n,v in records.items()]))
            ag=write(audit,"aggregate.json",dict(private_sbom_sha256=sb,closure_sha256=cp))
            inputs=dict(prerequisites=dict(private_sbom_sha256=sb,aggregate_sha256=ag))
            audit_match(c,folder,inputs)
            with self.assertRaises(ValueError):audit_match(dict(c,records={}),folder,inputs)
            p=folder/"closure.json";p.write_bytes(b"{}")
            with self.assertRaises(ValueError):audit_match(c,folder,inputs)


    def test_full_parent_chain(self):
        # Actual O.validate_success, current parent/child/core receipt, raw
        # framing, rights structure and audit comparison on SMALL PUBLIC
        # SYNTHETIC files. Only the expensive external input audit is mocked.
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as st:
            root=Path(tmp).resolve();base=root/".local-slice-o"
            folder=base/"current-q-install-v1";folder.mkdir(parents=True)
            audit=root/"audit";audit.mkdir();wheel=root/".local-runtime";wheel.mkdir()
            for n in DIRS:(folder/n).mkdir()
            exe=folder/"venv/bin/python";exe.parent.mkdir();exe.write_bytes(b"synthetic interpreter")
            pysha=raw.sha(exe.read_bytes())
            st.enter_context(patch(__name__+".ROOT",root));st.enter_context(patch(__name__+".BASE",base))
            st.enter_context(patch.object(o,"ROOT",root));st.enter_context(patch.object(o.wh,"ROOT",wheel))
            st.enter_context(patch.object(o.receipt,"PY_SHA",pysha));st.enter_context(patch.object(s.audit,"OUT",audit))
            roots=set(o.closure.ROOTS)
            names=sorted(roots|set(sorted(set(o.closure.ALLOWED)-roots)[:35-len(roots)]))
            self.assertEqual(len(names),35)
            versions={n:{"torch":"2.11.0+cpu","transformers":"5.8.0"}.get(n,"1.0") for n in names}
            rows=[dict(name=n,version=versions[n],filename=n+"-fixture.whl",size=10,sha256=raw.sha(n.encode())) for n in names]
            lock=dict(schema=2,target=o.closure.TARGET,roots=sorted(roots),wheels=rows)
            locksha=write(wheel,"wheelhouse.lock.json",lock)
            st.enter_context(patch.object(s,"LOCK",locksha))
            rightrows=[dict(filename=r["filename"],sha256=r["sha256"],source_url=
                ("https://download.pytorch.org/"+r["filename"] if r["name"]=="torch" else
                "https://files.pythonhosted.org/packages/"+r["filename"]),
                license_expression="synthetic-only",local_execution_authorized=True,redistribution_authorized=False,
                approval_reference="public synthetic test only") for r in rows]
            rights=write(wheel,"local-execution-rights.json",dict(schema=1,scope="local-install-only",lock_sha256=locksha,rows=rightrows))
            cl=dict(lock_sha256=locksha,dependency_closure_verified=True,wheel_identity_verified=True,
                install_admitted=False,installed=False,import_abi_verified=False,formal_offline_gate=False,
                formal_quality_gate=False,rows=rows,budget=dict(archive_bytes=350,declared_unpacked_bytes=10000))
            chash=write(folder,"closure.json",cl);ca=write(audit,"closure.json",cl)
            records={r["filename"]:dict(files=1,unpacked_bytes=2,record_sha256="a"*64) for r in rows}
            sb=write(audit,"private-sbom.json",dict(components=[dict(filename=n,record=v) for n,v in records.items()]))
            ag=write(audit,"aggregate.json",dict(private_sbom_sha256=sb,closure_sha256=ca))
            auditsha="b"*64
            inputs=dict(scope=SCOPE,source_sha256={"q/src/main.rs":"c"*64},historical={"fixture":True},
                prerequisites=dict(audit_outcome_sha256=auditsha,rights_sha256=rights,lock_sha256=locksha,
                    aggregate_sha256=ag,private_sbom_sha256=sb,external_rights_authenticity_verified=False))
            st.enter_context(patch(__name__+".validate_inputs",return_value=inputs))
            gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=4*GIB,
                gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
            resources=dict(cpu_percent=20,available_ram_bytes=4*GIB,disk_free_bytes=10*GIB)
            a=dict(scope=SCOPE,inputs=inputs,core=dict(mode="install",attempt=1,host=gate,disk_free_bytes=10*GIB,
                source_sha256=inputs["source_sha256"],lock_sha256=locksha,rights_sha256=rights,install_sha256=None))
            ap=write(folder,"admission.json",a)
            prefix=str((folder/"venv").resolve()) if sys.platform=="linux" else raw.FIXED_ROOT+"/"+(folder/"venv").relative_to(root).as_posix()
            abi=dict(version=[3,12,3],prefix=prefix,base="/usr",packages=[list(x) for x in sorted(dict(versions,pip="24.0").items())],
                origins_inside=True,versions={n:versions[n] for n in roots},cuda=None,hip=None,cpu_tensor=3.0,
                qwen_class="Qwen3ForCausalLM",tokenizer="AutoTokenizer")
            req=raw.write_new(folder/"requirements.txt",o.requirements(rows))
            net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
            c=dict(o.FLAGS,mode="install",attempt=1,admission_sha256=ap,installed=True,new_model_inference=False,
                dependency_closure_verified=True,import_abi_verified=True,rights_receipt_verified=True,install_admitted=True,
                launch_attempted=False,namespace=net,route_probe=dict(ipv4=101,ipv6=99),source_sha256=inputs["source_sha256"],
                wsl_stages={k:resources for k in ("closure","record","bootstrap","pip","pip_check","abi","inventory")},
                processes={},closure_sha256=chash,lock_sha256=locksha,rights_sha256=rights,redistribution_permission_verified=False,
                records=records,requirements_sha256=req,abi=abi,interpreter_sha256=pysha,package_versions=versions,
                venv_identity=dict(files=1,bytes=21,symlinks=0,tree_sha256="a"*64))
            caps={}
            for k in STAGES:
                data={"stdout":raw.wire(abi) if k=="abi" else b"fixture","stderr":b""}
                for stream,value in data.items():raw.write_new(folder/(STAGE_NAMES[k]+"-"+stream+".bin"),value)
                caps[k]=dict(exit_code=0,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,
                    command_sha256=raw.sha(raw.wire(commands(folder)[k])),streams={n:raw.identity(v) for n,v in data.items()})
                c["processes"][k]=dict(exit_code=0,stdout_sha256=raw.sha(data["stdout"]),stderr_sha256=raw.sha(data["stderr"]))
            childsha=write(folder,"child.json",c)
            core=dict(scope=SCOPE,attempt=1,complete=True,admission_sha256=ap,child_sha256=childsha,
                preflight_resources=resources,post_resources=resources,captures=caps)
            ih=write(folder,"install-evidence.json",core)
            stdout=b"net:[1]\n"+u.canonical(dict(complete=True,install_sha256=ih))
            raw.write_new(folder/"outer-stdout.bin",stdout);raw.write_new(folder/"outer-stderr.bin",b"")
            proc=dict(exit_code=0,elapsed_seconds=1.,timeout=False,overflow=False,complete=True,
                command_sha256=raw.sha(raw.wire(outer_command(1,ap))),streams=dict(stdout=raw.identity(stdout),stderr=raw.identity(b"")))
            h=dict(FLAGS,scope=SCOPE,attempt=1,complete=True,audit_outcome_sha256=auditsha,rights_sha256=rights,
                install_sha256=ih,admission_sha256=ap,child_sha256=childsha,outer_process=proc,post_host=gate,post_disk_free_bytes=10*GIB)
            hp=write(folder,"audit-evidence.json",h)
            p=dict(audit_install_sha256=hp,install_sha256=ih,audit_outcome_sha256=auditsha,rights_sha256=rights)
            result=verify_install(1,p)
            self.assertEqual(result["install_child_sha256"],childsha)
            self.assertEqual(result["current_q_sources"],{"src/main.rs":"c"*64})
            self.assertFalse(result["external_rights_authenticity_verified"])
            with self.assertRaises((ValueError,OSError)):verify_install(2,p)
            for bad in (dict(h,scope="legacy"),dict(h,complete=False),dict(h,attempt=True),
                dict(h,outer_process=dict(proc,command_sha256="0"*64)),
                dict(h,post_host=dict(gate,available_ram_bytes=1))):
                with self.assertRaises(ValueError):validate(folder,bad,p,1)
            with self.assertRaises(ValueError):verify_install(1,dict(p,rights_sha256="0"*64))
            for name in ("install-abi-stdout.bin","outer-stdout.bin","child.json","install-evidence.json","requirements.txt"):
                path=folder/name;original=path.read_bytes();path.write_bytes(original+b"x")
                with self.assertRaises(ValueError):verify_install(1,p)
                path.write_bytes(original)
            path=folder/"install-pip-stderr.bin";path.unlink()
            with self.assertRaises(ValueError):verify_install(1,p)
            path.write_bytes(b"")
            self.assertEqual(verify_install(1,p),result)

    def test_native_public_capture(self):
        if sys.platform!="linux":
            return
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve()
            cmd=[sys.executable,"-B","-c","import sys;sys.stdout.buffer.write(b'fixture')"]
            proc=raw._capture(folder,"install-bootstrap",cmd,None,folder,5,native=True)
            raw.success_process(proc)
            self.assertEqual(raw.raw_file(folder/"install-bootstrap-stdout.bin"),b"fixture")
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve()
            proc=raw._capture(folder,"install-pip",[sys.executable,"-B","-c","print('x'*4096)"],None,folder,5,limit=16,native=True)
            self.assertTrue(proc["overflow"])
            with self.assertRaises(ValueError):raw.success_process(proc)




if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False,description=__doc__);g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true");g.add_argument("--child",nargs=3)
    p.add_argument("--attempt",type=int);p.add_argument("--audit-outcome-sha256");p.add_argument("--rights-sha256")
    a=p.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:sys.exit(child(int(a.child[0]),*a.child[1:]))
    sys.exit(host(a.attempt,a.audit_outcome_sha256,a.rights_sha256))
