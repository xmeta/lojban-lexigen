"""V: admitted native inference with original worker files, never a legacy replay.

Requires independently authenticated external local execution rights and four
external pins before an operator runs it. Digests do not authenticate authority.
No installation, acquisition, retry, private test, or formal quality credit.
"""
import argparse
from contextlib import ExitStack, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import native_runtime_inference_acceptance as u
import native_worker_raw as raw
import native_runtime_current_q_install as current

t=u.t;s=u.s;o=u.o;require=o.require;equal=s.equal
ROOT=o.ROOT
BASE=ROOT/".local-slice-v"
FLAGS=dict(t.FLAGS)
RESULT_FLAGS=dict(full_model_result_acceptance=False,raw_generated_tokens_available=False)
SCOPE="admitted-native-worker-raw-v2-current-q"
U_PIN="4d6780096046c772b9f150ea0a1c9d9bb01e022c3db6961316bd3682a3b09545"
CURRENT_FIXED={"native_runtime_current_q_install.py":"74215f59242deecf5410dd588091fd2772ecb05c246d02aebf40f67e2eaac1d8",
    "native_runtime_current_q_install.sh":"54a630646399fea03349ba8ad4c3bb13addb0b1461b48f3cacb1fea9a9fa625a"}
NAMES={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","worker-raw"}


def out(attempt):
    require(type(attempt) is int and 1<=attempt<=999,"attempt")
    return BASE/("runtime-infer-current-q-v"+str(attempt))


def sources():
    old=u.sources()
    require(o.sha(ROOT/"tools/native_runtime_inference_acceptance.py")==U_PIN,"U_source_changed")
    current_map=current.sources()
    require(all(current_map.get(k)==v for k,v in CURRENT_FIXED.items()),"V_current_install_source_pin")
    return dict(old,**{n:o.sha(ROOT/"tools"/n) for n in ("native_runtime_inference_acceptance.py",
        "native_runtime_raw_inference.py","native_runtime_raw_inference.sh","native_worker_raw.py")},
        **{"current-install/"+k:h for k,h in current_map.items()})


def admission_header(a,attempt,p):
    t.pins_ok(p)
    u.receipt.exact(a,{"scope","attempt","pins","host","disk_free_bytes","source_sha256","install_binding"},"V_admission_schema")
    require(a["scope"]==SCOPE and type(a["attempt"]) is int and a["attempt"]==attempt and equal(a["pins"],p),"V_admission_binding")
    require(o.bootstrap.admitted(a["host"],a["disk_free_bytes"]) and a["host"]["available_ram_bytes"]>=o.m.MIN_RAM,"V_host_gate")


def admission(a,attempt,p):
    admission_header(a,attempt,p)
    require(a["source_sha256"]==sources(),"V_source_pin")


def install_binding(a):
    verified=current.verify_install(a["attempt"],a["pins"])
    require(verified["scope"]==current.SCOPE and equal(verified,a["install_binding"]),"V_install_binding")
    # The new verifier replays the versioned parent/child/audit chain.
    # A legacy O receipt is not a current-Q admission.
    folder=current.out(a["attempt"])
    c=current.read(folder,"child.json",verified["install_child_sha256"])
    exe=folder/"venv/bin/python"
    require(o.sha(exe)==o.receipt.PY_SHA,"V_interpreter")
    return exe,c


def child_census(folder):
    # Host starts draining its two exclusive outer files before/during WSL
    # startup. Their creation order is not an admission condition. The parent
    # validates their complete raw content only after the child exits.
    u.safe_path(folder,True)
    names={p.name for p in folder.iterdir()}
    require({"admission.json"}<=names<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"V_attempt_used")
    for name in names:u.safe_path(folder/name)


def child(attempt,parent,ap):
    require(sys.platform=="linux" and s.hash_ok(ap),"V_native_child_required")
    folder=out(attempt);child_census(folder)
    a,_=u.json_file(folder,"admission.json",ap,65536)
    c=dict(FLAGS,**RESULT_FLAGS,scope=SCOPE,attempt=attempt,admission_sha256=ap,complete=False,new_model_inference=False,raw_worker_result_verified=False,worker_response_chain_verified=False)
    try:
        c.update(namespace=o.wh.namespace(parent),route_probe=o.m.route_probe())
        o.validate_network(c)
        admission_header(a,attempt,a["pins"])
        o.sample(folder,c,"install_prerequisites",ram=o.m.MIN_RAM)
        admission(a,attempt,a["pins"])
        exe,prior=install_binding(a);o.target()
        c["venv_before"]=o.tree_identity(exe.parent.parent)
        require(c["venv_before"]==prior["venv_identity"],"V_installed_tree_changed")
        o.sample(folder,c,"model_launch",ram=o.m.MIN_RAM)
        v=raw.run_native(folder,exe,parent)
        c.update(native_result=v["native_result"],raw_evidence_sha256=v["raw_evidence_sha256"])
        o.sample(folder,c,"post_validation",ram=o.m.MIN_RAM)
        verified=raw.verify_raw(folder,c["raw_evidence_sha256"],c["native_result"],
            expected_manifest=o.ls.verified_files("0.6b"),expected_versions=prior["package_versions"],expected_python=exe)
        require(verified["raw_worker_result_verified"] is True,"V_worker_raw_refused")
        c["venv_after"]=o.tree_identity(exe.parent.parent)
        require(c["venv_after"]==c["venv_before"] and install_binding(a)==(exe,prior) and sources()==a["source_sha256"] and
                o.sha(folder/"admission.json")==ap and equal(o.wh.namespace(parent),c["namespace"]),"V_post_pins")
        c.update(complete=True,new_model_inference=True,raw_worker_result_verified=True,worker_response_chain_verified=True)
    except Exception as exc:
        c.update(complete=False,new_model_inference=False,raw_worker_result_verified=False,worker_response_chain_verified=False,failure=type(exc).__name__)
    ch=o.bootstrap.write_new(folder/"child.json",c)
    print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True))
    return 0 if c["complete"] else 2


def census(folder):
    u.safe_path(folder,True)
    require({p.name for p in folder.iterdir()} in (NAMES,NAMES|{"evidence.json"}),"V_output_census")
    for name in NAMES:u.safe_path(folder/name,name=="worker-raw")
    if (folder/"evidence.json").exists():u.safe_path(folder/"evidence.json")


def outer_command(attempt,ap):
    return ["wsl.exe","-d","Ubuntu","--","bash","/mnt/d/Codex/lojban-lexigen/tools/native_runtime_raw_inference.sh",str(attempt),ap]


def outer_receipts(folder,capture):
    raw.success_process(capture)
    result={}
    for stream in ("stdout","stderr"):
        name="outer-"+stream+".bin";info=capture["streams"][stream]
        data=u.raw_file(folder/name,t.STREAM_LIMIT,info["sha256"])
        require(len(data)==info["bytes"],"V_outer_capture_changed")
        result["raw_"+stream]=dict(filename=name,observed_bytes=len(data),retained_bytes=len(data),truncated=False,observed_sha256=info["sha256"],retained_sha256=info["sha256"],complete=True)
    return result


def validate(folder,h,p):
    """Read only after an independent resource admission; no WSL/model launch."""
    t.pins_ok(p);census(folder)
    u.receipt.exact(h,set(FLAGS)|set(RESULT_FLAGS)|{"scope","attempt","pins","complete","new_model_inference","raw_worker_result_verified","worker_response_chain_verified",
        "admission_sha256","child_sha256","child_exit_code","outer_process","raw_stdout","raw_stderr","post_host","post_disk_free_bytes"},"V_success_schema")
    s.strict_flags(h,dict(FLAGS,**RESULT_FLAGS))
    require(h["scope"]==SCOPE and equal(h["pins"],p) and all(h[k] is True for k in ("complete","new_model_inference","raw_worker_result_verified","worker_response_chain_verified")) and
            type(h["child_exit_code"]) is int and h["child_exit_code"]==0,"V_success_required")
    attempt=h["attempt"];require(type(attempt) is int and 1<=attempt<=999,"V_attempt")
    require(o.bootstrap.admitted(h["post_host"],h["post_disk_free_bytes"]) and h["post_host"]["available_ram_bytes"]>=o.m.MIN_RAM,"V_post_host_gate")
    a,_=u.json_file(folder,"admission.json",h["admission_sha256"],65536);admission(a,attempt,p)
    c,_=u.json_file(folder,"child.json",h["child_sha256"])
    u.receipt.exact(c,set(FLAGS)|set(RESULT_FLAGS)|{"scope","attempt","admission_sha256","complete","new_model_inference","raw_worker_result_verified","worker_response_chain_verified",
        "namespace","route_probe","wsl_stages","venv_before","venv_after","native_result","raw_evidence_sha256"},"V_child_schema")
    s.strict_flags(c,dict(FLAGS,**RESULT_FLAGS))
    require(c["scope"]==SCOPE and type(c["attempt"]) is int and c["attempt"]==attempt and c["admission_sha256"]==h["admission_sha256"] and
            all(c[k] is True for k in ("complete","new_model_inference","raw_worker_result_verified","worker_response_chain_verified")),"V_child_binding")
    o.validate_network(c);o.validate_stages(c,("install_prerequisites","model_launch","post_validation"),o.m.MIN_RAM)
    stdout=u.stream(folder,h["raw_stdout"],"outer-stdout.bin",h["raw_stdout"]["observed_sha256"])
    stderr=u.stream(folder,h["raw_stderr"],"outer-stderr.bin",h["raw_stderr"]["observed_sha256"])
    proc=h["outer_process"];raw.success_process(proc)
    require(type(proc["elapsed_seconds"]) in (int,float) and 0<proc["elapsed_seconds"]<=985 and
        equal(proc,dict(exit_code=0,elapsed_seconds=proc["elapsed_seconds"],timeout=False,overflow=False,complete=True,
            command_sha256=raw.sha(raw.wire(outer_command(attempt,h["admission_sha256"]))),streams={"stdout":raw.identity(stdout),"stderr":raw.identity(stderr)})),"V_outer_process_binding")
    expected=c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+(json.dumps(dict(child_sha256=h["child_sha256"],complete=True),sort_keys=True)+"\n").encode("ascii")
    require(stdout==expected and not stderr,"V_outer_raw_binding")
    exe,prior=install_binding(a)
    require(c["venv_before"]==c["venv_after"]==prior["venv_identity"],"V_venv_identity_binding")
    native=c["native_result"]
    require(equal(native["namespace"],c["namespace"]) and equal(native["route_probe"],c["route_probe"]),"V_worker_namespace_binding")
    raw.fixed_inputs()
    manifest=o.ls.verified_files("0.6b")
    verified=raw.verify_raw(folder,c["raw_evidence_sha256"],native,expected_manifest=manifest,
                            expected_versions=prior["package_versions"],expected_python=exe)
    require(verified["raw_worker_result_verified"] is True,"V_worker_raw_refused")
    # Linux mode bits/links are checked in the isolated child, not reconstructed
    # from Windows file attributes. Host verifies prior receipt/interpreter.
    require(install_binding(a)==(exe,prior) and sources()==a["source_sha256"],"V_install_or_source_changed")
    raw.fixed_inputs()
    require(equal(o.ls.verified_files("0.6b"),manifest),"V_post_model_changed")
    require(equal(raw.verify_raw(folder,c["raw_evidence_sha256"],native,expected_manifest=manifest,
                    expected_versions=prior["package_versions"],expected_python=exe),verified),"V_worker_post_changed")
    u.json_file(folder,"admission.json",h["admission_sha256"],65536);u.json_file(folder,"child.json",h["child_sha256"])
    u.stream(folder,h["raw_stdout"],"outer-stdout.bin",h["raw_stdout"]["observed_sha256"])
    u.stream(folder,h["raw_stderr"],"outer-stderr.bin",h["raw_stderr"]["observed_sha256"]);census(folder)
    return dict(verified,outer_raw_verified=True,install_chain_verified=True,formal_quality_gate=False,
                formal_performance_gate=False,formal_offline_gate=False,external_rights_authenticity_verified=False,
                worker_response_chain_verified=True,full_model_result_acceptance=False)


def verify_completed(attempt,expected_sha256,p):
    require(os.name=="nt" and s.hash_ok(expected_sha256),"external_V_pin_required");t.pins_ok(p)
    # Explicit verification call only after an independently identified recovery
    # opportunity. One admission sample; refusal never retries or reads payload.
    from openvino_reference import resource_gate
    gate=resource_gate()
    require(o.bootstrap.admitted(gate,shutil.disk_usage(ROOT).free) and gate["available_ram_bytes"]>=o.m.MIN_RAM,"V_verify_host_gate")
    folder=out(attempt);h,_=u.json_file(folder,"evidence.json",expected_sha256)
    require(h["attempt"]==attempt,"V_attempt_binding")
    result=validate(folder,h,p)
    u.json_file(folder,"evidence.json",expected_sha256)
    return dict(result,evidence_sha256=expected_sha256)


def host(attempt,p):
    require(os.name=="nt","V_windows_host_required");t.pins_ok(p)
    folder=out(attempt);folder.parent.mkdir(exist_ok=True);u.safe_path(folder.parent,True);folder.mkdir()
    h=dict(FLAGS,**RESULT_FLAGS,scope=SCOPE,attempt=attempt,pins=p,complete=False,new_model_inference=False,raw_worker_result_verified=False,worker_response_chain_verified=False)
    try:
        from openvino_reference import resource_gate
        gate=resource_gate();disk=shutil.disk_usage(folder).free
        require(o.bootstrap.admitted(gate,disk) and gate["available_ram_bytes"]>=o.m.MIN_RAM,"V_host_resource_refused")
        a=dict(scope=SCOPE,attempt=attempt,pins=p,host=gate,disk_free_bytes=disk,source_sha256=sources(),install_binding=current.verify_install(attempt,p))
        admission(a,attempt,p);ap=o.bootstrap.write_new(folder/"admission.json",a);h["admission_sha256"]=ap
        capture=raw._capture(folder,"outer",outer_command(attempt,ap),None,ROOT,980,limit=t.STREAM_LIMIT)
        h["outer_process"]=capture
        h.update(outer_receipts(folder,capture))
        h["child_exit_code"]=capture["exit_code"]
        require(h["raw_stderr"]["observed_bytes"]==0,"V_child_refused")
        h["child_sha256"]=hashlib.sha256(u.raw_file(folder/"child.json",u.MAX_JSON)).hexdigest()
        gate2=resource_gate();disk2=shutil.disk_usage(folder).free
        h.update(post_host=gate2,post_disk_free_bytes=disk2)
        require(o.bootstrap.admitted(gate2,disk2) and gate2["available_ram_bytes"]>=o.m.MIN_RAM,"V_post_host_gate")
        h.update(complete=True,new_model_inference=True,raw_worker_result_verified=True,worker_response_chain_verified=True)
        validate(folder,h,p)
    except Exception as exc:
        h.update(complete=False,new_model_inference=False,raw_worker_result_verified=False,worker_response_chain_verified=False,failure=type(exc).__name__)
        if "gate" in locals() and "admission_sha256" not in h:h.update(host=gate,disk_free_bytes=disk)
    pin=o.bootstrap.write_new(folder/"evidence.json",h)
    print(json.dumps(dict(complete=h["complete"],evidence_sha256=pin)))
    return 0 if h["complete"] else 2


class Tests(unittest.TestCase):
    def test_admission(self):
        p={k:chr(97+i)*64 for i,k in enumerate(sorted(t.PIN_FIELDS))};src={"fixture":"e"*64}
        gate=dict(admitted=True,cpu_percent=50,available_ram_bytes=o.m.MIN_RAM,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
        a=dict(scope=SCOPE,attempt=1,pins=p,host=gate,disk_free_bytes=o.GIB,source_sha256=src,install_binding={})
        with patch(__name__+".sources",return_value=src):
            admission(a,1,p)
            for bad in (dict(a,attempt=True),dict(a,host=dict(gate,available_ram_bytes=o.m.MIN_RAM-1)),dict(a,pins={}),dict(a,source_sha256={})):
                with self.assertRaises(ValueError):admission(bad,1,p)

    def test_legacy_census_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/"audit-evidence.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError,"V_output_census"):census(p)

    def test_child_census_live_outer_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve();(folder/"admission.json").write_bytes(b"{}")
            child_census(folder)
            for name in ("outer-stderr.bin","outer-stdout.bin"):
                (folder/name).write_bytes(b"partial");child_census(folder)
            (folder/"child.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError,"V_attempt_used"):child_census(folder)

    def test_child_gate_before_source_payload(self):
        from types import SimpleNamespace
        p={k:chr(97+i)*64 for i,k in enumerate(sorted(t.PIN_FIELDS))}
        gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
        net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root=Path(tmp).resolve();folder=root/".local-slice-v/runtime-infer-current-q-v1";folder.mkdir(parents=True)
            stack.enter_context(patch(__name__+".BASE",folder.parent));stack.enter_context(patch(__name__+".sys",SimpleNamespace(platform="linux")))
            stack.enter_context(patch.object(o.wh,"namespace",return_value=net));stack.enter_context(patch.object(o.m,"route_probe",return_value=dict(ipv4=101,ipv6=99)))
            sample=stack.enter_context(patch.object(o,"sample",side_effect=ValueError("resource_refused_install_prerequisites")))
            src=stack.enter_context(patch(__name__+".sources"));install=stack.enter_context(patch(__name__+".install_binding"));run=stack.enter_context(patch.object(raw,"run_native"))
            a=dict(scope=SCOPE,attempt=1,pins=p,host=gate,disk_free_bytes=10*o.GIB,source_sha256={},install_binding={})
            ap=o.bootstrap.write_new(folder/"admission.json",a)
            (folder/"outer-stdout.bin").write_bytes(b"net:[1]\n")
            with redirect_stdout(io.StringIO()):self.assertEqual(child(1,"net:[1]",ap),2)
            sample.assert_called_once();src.assert_not_called();install.assert_not_called();run.assert_not_called()
            report=o.ls.strict_json((folder/"child.json").read_bytes())
            self.assertFalse(report["worker_response_chain_verified"]);self.assertFalse(report["complete"])

    def test_host_gate_refusal_and_post_refusal(self):
        from types import SimpleNamespace
        p={k:chr(97+i)*64 for i,k in enumerate(sorted(t.PIN_FIELDS))};src={"fixture":"e"*64}
        gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
        denied=dict(gate,available_ram_bytes=o.m.MIN_RAM-1)
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root=Path(tmp).resolve();base=root/".local-slice-v"
            stack.enter_context(patch(__name__+".BASE",base));stack.enter_context(patch(__name__+".os",SimpleNamespace(name="nt")))
            stack.enter_context(patch.object(shutil,"disk_usage",return_value=SimpleNamespace(free=10*o.GIB)))
            src_mock=stack.enter_context(patch(__name__+".sources",return_value=src));install=stack.enter_context(patch.object(current,"verify_install",return_value={}))
            validate_mock=stack.enter_context(patch(__name__+".validate"))
            gm=stack.enter_context(patch("openvino_reference.resource_gate",return_value=denied))
            capture=stack.enter_context(patch.object(raw,"_capture"))
            with redirect_stdout(io.StringIO()):self.assertEqual(host(1,p),2)
            gm.assert_called_once();src_mock.assert_not_called();install.assert_not_called();capture.assert_not_called();validate_mock.assert_not_called()
            report=o.ls.strict_json((base/"runtime-infer-current-q-v1/evidence.json").read_bytes());self.assertFalse(report["complete"])
            # A child may finish before the post gate refuses. Retain its raw
            # streams and receipt but never validate expensive payload or retry.
            def synthetic_capture(folder,stage,cmd,env,cwd,seconds,limit):
                ch=o.bootstrap.write_new(folder/"child.json",{"fixture":True})
                stdout=b"net:[1]\n"+u.canonical(dict(child_sha256=ch,complete=True));stderr=b""
                raw.write_new(folder/"outer-stdout.bin",stdout);raw.write_new(folder/"outer-stderr.bin",stderr)
                return dict(exit_code=0,elapsed_seconds=1.,timeout=False,overflow=False,complete=True,command_sha256=raw.sha(raw.wire(cmd)),streams={"stdout":raw.identity(stdout),"stderr":raw.identity(stderr)})
            capture.side_effect=synthetic_capture;gm.reset_mock();gm.side_effect=[gate,denied]
            with redirect_stdout(io.StringIO()):self.assertEqual(host(2,p),2)
            self.assertEqual(gm.call_count,2);capture.assert_called_once();validate_mock.assert_not_called()
            folder=base/"runtime-infer-current-q-v2";report=o.ls.strict_json((folder/"evidence.json").read_bytes())
            self.assertFalse(report["complete"]);self.assertFalse(report["raw_worker_result_verified"])
            self.assertEqual(report["post_host"],denied);self.assertTrue((folder/"outer-stdout.bin").is_file());self.assertTrue((folder/"child.json").is_file())

    def test_outer_bounded_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve()
            cmd=[sys.executable,"-B","-c","import sys;sys.stdout.buffer.write(b'actual');sys.stderr.buffer.write(b'diagnostic')"]
            proc=raw._capture(folder,"outer",cmd,None,folder,5,limit=32)
            receipts=outer_receipts(folder,proc)
            self.assertEqual(u.stream(folder,receipts["raw_stdout"],"outer-stdout.bin",raw.sha(b"actual")),b"actual")
            self.assertEqual(u.stream(folder,receipts["raw_stderr"],"outer-stderr.bin",raw.sha(b"diagnostic")),b"diagnostic")
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve()
            proc=raw._capture(folder,"outer",[sys.executable,"-B","-c","import sys;sys.stdout.buffer.write(b'x'*4096)"],None,folder,5,limit=16)
            self.assertTrue(proc["overflow"]);self.assertFalse(proc["complete"])
            self.assertEqual((folder/"outer-stdout.bin").read_bytes(),b"x"*16)
            with self.assertRaises(ValueError):outer_receipts(folder,proc)

    def test_complete_parent_chain(self):
        # Only external resource/install/model/query identities are simulated.
        # All raw bytes, canonical receipts, census, strict schemas, digest,
        # process command binding, worker metrics and replay use real validators.
        from types import SimpleNamespace
        p={k:chr(97+i)*64 for i,k in enumerate(sorted(t.PIN_FIELDS))};src={"fixture":"e"*64}
        gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
        stages={k:dict(cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,disk_free_bytes=10*o.GIB) for k in ("install_prerequisites","model_launch","post_validation")}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root=Path(tmp).resolve();folder=root/".local-slice-v/runtime-infer-current-q-v1"
            folder.mkdir(parents=True);f={};exe=root/".local-slice-o/current-q-install-v1/venv/bin/python"
            prior=dict(venv_identity=dict(files=1,bytes=1,symlinks=0,tree_sha256="a"*64),package_versions=dict(torch="2.11.0+cpu",transformers="5.8.0"))
            install=dict(scope=current.SCOPE,install_child_sha256="b"*64,pins=p)
            stack.enter_context(patch(__name__+".ROOT",root));stack.enter_context(patch(__name__+".BASE",folder.parent))
            stack.enter_context(patch.object(current,"BASE",root/".local-slice-o"))
            stack.enter_context(patch(__name__+".sources",return_value=src))
            stack.enter_context(patch.object(current,"verify_install",return_value=install))
            stack.enter_context(patch.object(current,"read",return_value=prior))
            stack.enter_context(patch.object(o,"sha",side_effect=lambda path:o.receipt.PY_SHA if path==exe else raw.sha(path.read_bytes())))
            stack.enter_context(patch.object(raw,"ROOT",root));stack.enter_context(patch.object(raw,"pinned_query",side_effect=lambda:f["q"]))
            fixed=stack.enter_context(patch.object(raw,"fixed_inputs"))
            stack.enter_context(patch.object(o.ls,"verified_files",side_effect=lambda key:f["manifest"]))
            stack.enter_context(patch(__name__+".os",SimpleNamespace(name="nt")))
            stack.enter_context(patch.object(shutil,"disk_usage",return_value=SimpleNamespace(free=10*o.GIB)))
            gate_mock=stack.enter_context(patch("openvino_reference.resource_gate",return_value=gate))
            a=dict(scope=SCOPE,attempt=1,pins=p,host=gate,disk_free_bytes=10*o.GIB,source_sha256=src,install_binding=install)
            ap=o.bootstrap.write_new(folder/"admission.json",a)
            common=dict(FLAGS,**RESULT_FLAGS,scope=SCOPE,attempt=1,complete=True,new_model_inference=True,raw_worker_result_verified=True,worker_response_chain_verified=True,admission_sha256=ap)
            net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
            def fixture_run(folder_arg,exe_arg,parent):
                self.assertEqual((folder_arg,exe_arg,parent),(folder,exe,"net:[1]"))
                f.update(raw.Tests.public_fixture(folder,python_path=exe.relative_to(root).as_posix()));return dict(native_result=f["summary"],raw_evidence_sha256=f["pin"])
            def sample(folder_arg,report,stage,ram):
                self.assertEqual(folder_arg,folder);self.assertEqual(ram,o.m.MIN_RAM)
                report.setdefault("wsl_stages",{})[stage]=stages[stage]
            with ExitStack() as child_stack:
                child_stack.enter_context(patch(__name__+".sys",SimpleNamespace(platform="linux")))
                child_stack.enter_context(patch.object(o.wh,"namespace",return_value=net));child_stack.enter_context(patch.object(o.m,"route_probe",return_value=dict(ipv4=101,ipv6=99)))
                child_stack.enter_context(patch.object(o,"sample",side_effect=sample));child_stack.enter_context(patch.object(o,"target"));child_stack.enter_context(patch.object(o,"tree_identity",return_value=prior["venv_identity"]))
                child_stack.enter_context(patch.object(raw,"run_native",side_effect=fixture_run))
                emitted=io.StringIO();child_stack.enter_context(redirect_stdout(emitted))
                self.assertEqual(child(1,"net:[1]",ap),0)
            ch=raw.sha((folder/"child.json").read_bytes())
            stdout=b"net:[1]\n"+emitted.getvalue().encode("ascii")
            h=dict(common,pins=p,child_sha256=ch,child_exit_code=0,post_host=gate,post_disk_free_bytes=10*o.GIB)
            t.retain_streams(folder,h,stdout,b"")
            h["outer_process"]=dict(exit_code=0,elapsed_seconds=1.,timeout=False,overflow=False,complete=True,command_sha256=raw.sha(raw.wire(outer_command(1,ap))),streams={"stdout":raw.identity(stdout),"stderr":raw.identity(b"")})
            pin=o.bootstrap.write_new(folder/"evidence.json",h)
            v=verify_completed(1,pin,p)
            self.assertTrue(v["worker_response_chain_verified"]);self.assertTrue(v["raw_worker_result_verified"])
            self.assertFalse(v["full_model_result_acceptance"]);self.assertFalse(v["raw_generated_tokens_available"])
            self.assertEqual(fixed.call_count,2);self.assertEqual(gate_mock.call_count,1)
            with self.assertRaises(ValueError):verify_completed(1,"0"*64,p)
            for bad in (dict(h,full_model_result_acceptance=True),dict(h,raw_generated_tokens_available=True),dict(h,child_exit_code=True),dict(h,post_host=dict(gate,available_ram_bytes=o.m.MIN_RAM-1)),dict(h,outer_process=dict(h["outer_process"],command_sha256="0"*64))):
                with self.assertRaises(ValueError):validate(folder,bad,p)
            with self.assertRaises(ValueError):validate(folder,h,dict(p,rights_sha256="0"*64))
            for path in (folder/"outer-stdout.bin",folder/"child.json",folder/"worker-raw/response.json"):
                original=path.read_bytes();path.write_bytes(original+b"x")
                with self.assertRaises(ValueError):validate(folder,h,p)
                path.write_bytes(original)
            with patch.object(o.ls,"verified_files",side_effect=[f["manifest"],{"changed":True}]):
                with self.assertRaisesRegex(ValueError,"V_post_model_changed"):validate(folder,h,p)
            gate_mock.return_value=dict(gate,available_ram_bytes=o.m.MIN_RAM-1)
            fixed.reset_mock()
            with patch.object(u,"json_file") as read:
                with self.assertRaisesRegex(ValueError,"V_verify_host_gate"):verify_completed(1,pin,p)
                read.assert_not_called();fixed.assert_not_called()


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False,description=__doc__);g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true");g.add_argument("--child",nargs=3)
    p.add_argument("--attempt",type=int)
    for k in sorted(t.PIN_FIELDS):p.add_argument("--"+k.replace("_","-"))
    a=p.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:sys.exit(child(int(a.child[0]),*a.child[1:]))
    sys.exit(host(a.attempt,{k:getattr(a,k) for k in t.PIN_FIELDS}))
