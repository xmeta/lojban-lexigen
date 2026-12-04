"""Public synthetic 35-component receipt E2E; no real archives or private inputs.

Only the fixed-proposal loader is substituted. All receipt parsing, hash,
graph, component, inventory, admission and aggregate checks are production
validator code. Synthetic success is not evidence of an actual audit.
"""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import native_runtime_audit_receipt_v2 as v2

old = v2.old
c = v2.c
TOTAL = 241117600


def sha(label):
    return hashlib.sha256(("synthetic:" + label).encode()).hexdigest()


def fixture():
    names = sorted(c.ROOTS | {"setuptools"} |
                   {"fixture_%02d" % i for i in range(30)})
    assert len(names) == 35
    rows = []
    for name in names:
        version = "1.0"
        size = 1000
        filename = name + "-1.0-py3-none-any.whl"
        digest = sha(name)
        if name == "setuptools":
            # Reproduce the identity constants required by the vendor rule;
            # no corresponding archive is created or read.
            version = "80.10.2"
            size = 1064234
            filename = "setuptools-80.10.2-py3-none-any.whl"
            digest = c.SETUPTOOLS_SHA
        rows.append(dict(name=name, version=version, size=size,
                         filename=filename, sha256=digest,
                         metadata_sha256=sha(name + ":metadata"),
                         url="https://example.invalid/" + filename,
                         provides_extra=[], requires_dist=[], edges=[]))
    rows[0]["size"] += TOTAL - sum(r["size"] for r in rows)
    assert sum(r["size"] for r in rows) == TOTAL
    by_name = {r["name"]: r for r in rows}
    hub = by_name["torch"]

    def edge(source, dep, raw, active, proposed, matches):
        source["requires_dist"].append(raw)
        source["edges"].append(dict(requirement=raw, name=dep,
            context_extra="", requested_extras=[], active=active,
            proposed_version=proposed, version_matches=matches))

    # 31 non-root packages reached, then 12 additional active edges.
    for name in sorted(set(names) - set(c.ROOTS)):
        edge(hub, name, name + ">=1", True, by_name[name]["version"], True)
    for i, name in enumerate(sorted(set(names) - set(c.ROOTS))[:12]):
        edge(by_name["transformers"], name, name + ">=1", True,
             by_name[name]["version"], True)
    # 701 distinct inactive requirements; mix locked and absent targets.
    for i in range(701):
        row = rows[i % len(rows)]
        dep = "fixture_00" if i % 2 else "absent_%04d" % i
        raw = dep + ">=1; extra == 'unused_%04d'" % i
        edge(row, dep, raw, False, "1.0", True)
    assert sum(len(r["edges"]) for r in rows) == 744

    # Independently construct the expected receipt edges, not by invoking
    # expected_graph or compare_graph to generate their own test oracle.
    deps = []
    components = []
    for r in rows:
        name = r["name"]
        prefix = name + "-" + r["version"] + ".dist-info/"
        identity = {k: r[k] for k in ("name", "version", "filename", "sha256", "size")}
        requirements = []
        for e in r["edges"]:
            locked = e["name"] in by_name
            requirements.append(dict(requirement=e["requirement"], name=e["name"],
                context_extra="", requested_extras=[], active=e["active"],
                locked_version=by_name[e["name"]]["version"] if locked else None,
                satisfied=locked))
        deps.append(dict(identity, metadata_sha256={
            prefix + "METADATA": r["metadata_sha256"], prefix + "WHEEL": sha(name+":wheel")},
            provides_extra=[], requirements=requirements))
        declaration = dict(license="", license_expression="MIT",
            license_classifiers=[], license_files=["LICENSE"], missing_declaration=False)
        vendor = []
        nested = []
        if name == "setuptools":
            for path in sorted(c.VENDOR_PATHS):
                if path.endswith("/METADATA"):
                    vendor.append(dict(declaration, path=path, sha256=sha(path)))
                    nested.append(path.rsplit("/", 1)[0]+"/RECORD")
        inventory = dict(declaration, name=name, metadata_sha256=r["metadata_sha256"],
            vendor_metadata=vendor, permission_verified=False, license_notice_bytes=10,
            license_notice_entries=[dict(path=prefix+"licenses/LICENSE",size=10,sha256=sha(name+":license"))])
        components.append(dict(identity, source_url=r["url"],
            record=dict(files=100,unpacked_bytes=2000,record_sha256=sha(name+":record")),
            declared_unpacked_bytes=2000, nested_record_paths=nested,
            license_inventory=inventory, local_execution_permission_verified=False,
            redistribution_permission_verified=False))
    host = dict(admitted=True, available_ram_bytes=4*1024**3,
        total_ram_bytes=8*1024**3,cpu_percent=10.0,
        minimum_available_bytes=3*1024**3,maximum_cpu_percent=50,
        gpu_observation=[dict(total_mib=8192,used_mib=1,utilization_percent=0)],
        scope="CPU admission snapshot, not an enforced memory cap; GPU observation only")
    admission = dict(scope="read-only-audit-v4",host=host,disk_free_bytes=8*1024**3,
                     source_sha256=old.FIXED,lock_sha256=old.LOCK)
    closure = dict(dependency_closure_verified=True,wheel_identity_verified=True,
        lock_sha256=old.LOCK,target=c.TARGET,roots=sorted(c.ROOTS),
        problems=[],unreachable_packages=[],reachable_packages=names,
        installed=False,install_admitted=False,import_abi_verified=False,
        formal_offline_gate=False,formal_quality_gate=False,parser_sha256=c.PIP_SHA,
        vendor_exception=dict(wheel_sha256=c.SETUPTOOLS_SHA,exact_paths=sorted(c.VENDOR_PATHS),
                             scope="nested metadata excluded from root graph"),
        rows=deps,budget=dict(archive_bytes=TOTAL,declared_unpacked_bytes=70000))
    sbom = dict(old.FLAGS,schema=1,scope="private wheel archive inventory, not a rights receipt",
                target=c.TARGET,lock_sha256=old.LOCK,source_sha256=old.FIXED,
                components=components,dependency_rows=copy.deepcopy(deps))
    resources=dict(cpu_percent=10.0,available_ram_bytes=4*1024**3,disk_free_bytes=8*1024**3)
    aggregate = dict(old.FLAGS,source_sha256=old.FIXED,
        namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],
                       ipv4_routes=0,ipv6_nonloopback_usable_routes=0),
        route_probe=dict(ipv4=101,ipv6=99),
        wsl_stages={key:dict(resources) for key in ["closure","post"]+["record_"+n for n in names]},
        dependency_closure_verified=True,record_verified=True,license_inventory_complete=True,
        verified_wheels=35,elapsed_seconds=1.0,wheel_count=35,archive_bytes=TOTAL,
        declared_unpacked_bytes=70000,record_files=3500,record_unpacked_bytes=70000,
        nested_record_count=12,vendor_metadata_count=12,license_notice_bytes=350,
        license_notice_count=35,missing_root_license_declarations=0,
        missing_vendor_license_declarations=0)
    return rows,admission,closure,sbom,aggregate


def write(folder,name,doc):
    raw=json.dumps(doc,sort_keys=True,allow_nan=False).encode()
    (folder/name).write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def materialize(folder,data,mutation=None):
    rows,a,cl,s,g=copy.deepcopy(data)
    if mutation:
        mutation(rows,a,cl,s,g)
    ap=write(folder,"admission.json",a)
    write(folder,"started.json",dict(admission_sha256=ap))
    g["admission_sha256"]=ap
    cp=write(folder,"closure.json",cl)
    sp=write(folder,"private-sbom.json",s)
    g.setdefault("closure_sha256",cp)
    g.setdefault("private_sbom_sha256",sp)
    for component in s["components"]:
        write(folder,"wheel-"+component["name"]+".json",component)
    gp=write(folder,"aggregate.json",g)
    return rows,ap,gp


class Tests(unittest.TestCase):
    def run_case(self,mutation=None,after=None,error=None):
        with tempfile.TemporaryDirectory(prefix="synthetic-audit-ci-") as tmp:
            folder=Path(tmp)
            rows,ap,gp=materialize(folder,fixture(),mutation)
            if after:
                after(folder)
            with patch.object(v2,"pinned_proposal",return_value=rows) as seam:
                if error:
                    with self.assertRaisesRegex(ValueError,error):
                        v2.validate_success(folder,gp,ap,old.FIXED,rows)
                else:
                    result=v2.validate_success(folder,gp,ap,old.FIXED,rows)
                    self.assertIs(result["success_verified"],True)
                    self.assertEqual(result["dependency_edge_census"],
                        dict(edges=744,active_edges=43,reachable_packages=35))
                    self.assertEqual(result["wheel_count"],35)
                    self.assertEqual(result["vendor_metadata_count"],12)
                    self.assertEqual(result["nested_record_count"],12)
                    self.assertEqual(result["record_files"],3500)
                    self.assertIs(result["installed"],False)
                    self.assertIs(result["local_execution_permission_verified"],False)
                    self.assertIs(result["redistribution_permission_verified"],False)
                seam.assert_called_once_with()

    def test_complete_success(self):
        self.run_case()

    def test_p1_null_hashes(self):
        for key in ("closure_sha256","private_sbom_sha256"):
            with self.subTest(key=key):
                self.run_case(lambda r,a,c,s,g:g.update({key:None}),
                              error="required child receipt hash")

    def test_p1_empty_edges(self):
        def empty(r,a,cl,s,g):
            for row in cl["rows"]:
                row["requirements"]=[]
            s["dependency_rows"]=copy.deepcopy(cl["rows"])
        self.run_case(empty,error="complete dependency edge census")

    def test_semantic_tamper_rehashed(self):
        def graph(r,a,cl,s,g):
            target=next(x for x in cl["rows"] if x["requirements"])
            target["requirements"][0]["active"]=not target["requirements"][0]["active"]
            s["dependency_rows"]=copy.deepcopy(cl["rows"])
        def vendor(r,a,cl,s,g):
            x=next(x for x in s["components"] if x["name"]=="setuptools")
            x["license_inventory"]["vendor_metadata"].pop()
        def license(r,a,cl,s,g):
            s["components"][0]["license_inventory"]["license_notice_entries"][0]["size"]=11
        def record(r,a,cl,s,g):
            s["components"][0]["record"]["record_sha256"]=None
        def metadata(r,a,cl,s,g):
            s["components"][0]["license_inventory"]["metadata_sha256"]="0"*64
        def rights(r,a,cl,s,g):
            s["components"][0]["local_execution_permission_verified"]=True
        for change,error in ((graph,"complete dependency edge census"),(vendor,"vendor census"),
            (license,"license byte census"),(record,"RECORD fields"),(metadata,"inventory binding"),
            (rights,"component binding"),
            (lambda r,a,c,s,g:g.update(record_files=3499),"summary census"),
            (lambda r,a,c,s,g:g.update(route_probe={"ipv4":0,"ipv6":99}),"Linux route errno")):
            with self.subTest(error=error):
                self.run_case(change,error=error)

    def test_file_tamper(self):
        def mutate(folder):
            path=folder/"wheel-torch.json"
            d=json.loads(path.read_bytes())
            d["record"]["record_sha256"]="0"*64
            write(folder,path.name,d)
        self.run_case(after=mutate,error="individual receipt mismatch")
        self.run_case(after=lambda f:(f/"closure.json").write_bytes(b"{}"),
                      error="external receipt SHA mismatch")
        self.run_case(after=lambda f:(f/"private-sbom.json").write_bytes(b"{}"),
                      error="external receipt SHA mismatch")
        self.run_case(after=lambda f:(f/"wheel-torch.json").unlink(),
                      error="success receipt census")


if __name__=="__main__":
    unittest.main()
