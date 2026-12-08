"""ADR 0003 selected development profiles; historical validators stay pinned.

This is the active scope/rights preflight for the new operational entry.
It independently traverses selected roots (including the Bekko supplement).
Metadata closure and public-license assessment are NOT installed closure,
artifact verification, operator consent, release permission or quality.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import types
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "docs/evidence/g0-practical-selected-sources-v3-20261208.json"
NUMPY = "docs/evidence/g0-numpy-reference-wheel-v3-20261208.json"
CORE = "tools/g0_selected_rights_v3.py"
MODEL = "tools/g0_model_runtime_rights_receipt.py"
KNOWN = "tools/g0_bekko_known_root_projection_v1.py"
PINS = {
    SOURCE: "41a60b02359e64166d628e6c67b09e838679fa34c2de3467596b8781ee2bf5af",
    NUMPY: "f4c54a92d68737fc1f81e686cf2297731b99a52b2235a7f039df51a512391b19",
    CORE: "3156176a48abb52c48612f82e22ec17fe6970bd52781d5615e47467601bafae7",
    MODEL: "efdaaafb80a92b9706ed0222c32484983a16927237565987e0f103cec7f741f7",
    KNOWN: "1b110cfebbc70dd0ded293b608dc9ae44d598596204897c41f90edfa069c5005",
}
PROFILES = ("numpy-reference", "qwen/0.6b", "bekko/a8m")
STAGES = ("fetch-wheels", "inspect-wheels", "install", "fetch-model",
          "inspect-model", "infer", "redistribute")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(doc):
    return json.dumps(doc, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def capture(name):
    require(name in PINS, "fixed source name")
    path = ROOT / name
    for part in (*reversed(path.parents), path):
        st = part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & 0x400),
                "fixed source link")
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1 and 0 < before.st_size <= 2**21, "fixed source type")
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) |
                          getattr(os, "O_NOFOLLOW", 0)), "rb") as f:
        a = os.fstat(f.fileno())
        raw = f.read(2**21 + 1)
        b = os.fstat(f.fileno())
    final = path.lstat()
    ident = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_nlink, s.st_mode)
    require(ident(before) == ident(a) == ident(b) == ident(final)
            and a.st_ctime_ns == b.st_ctime_ns and before.st_ctime_ns == final.st_ctime_ns
            and len(raw) == before.st_size and sha(raw) == PINS[name], "fixed source pin")
    return raw


def module(name):
    raw = capture(name)
    m = types.ModuleType("_practical_" + Path(name).stem)
    m.__file__ = str(ROOT / name)
    exec(compile(raw, m.__file__, "exec", dont_inherit=True), m.__dict__)
    return m


def docs():
    core = module(CORE)
    return core, core.parse(capture(SOURCE), PINS[SOURCE]), core.parse(capture(NUMPY), PINS[NUMPY])


def norm(s):
    require(type(s) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", s), "package name")
    return re.sub(r"[-_.]+", "-", s).lower()


def index(rows):
    out = {}
    for row in rows:
        key = norm(row["name"])
        require(key not in out, "duplicate package")
        out[key] = row
    return out


def wheel_identity(row):
    url = urllib.parse.urlsplit(row["source_url"])
    require(url.scheme == "https" and url.netloc in ("files.pythonhosted.org",
            "download.pytorch.org", "download-r2.pytorch.org") and not url.query and not url.fragment
            and urllib.parse.unquote(url.path.rsplit("/", 1)[-1]) == row["filename"],
            "wheel source identity")
    return dict(id="wheel/" + row["name"], kind="wheel", version=row["version"],
                source_url=row["source_url"], filename=row["filename"], sha256=row["wheel_sha256"])


def catalog(core, source):
    known = module(KNOWN)
    _, sem = known.load()
    nodes, meta, roots = sem.base.load_fixed()
    model = module(MODEL)
    provenance = index(core.parse(model.fixed_read(model.PROVENANCE_PATH),
                                  model.PINS[model.PROVENANCE_PATH][1])["rows"])
    rights_path = "docs/evidence/g0-wheel-source-rights.json"
    licenses = index(core.parse(model.fixed_read(rights_path), model.PINS[rights_path][1])["rows"])
    out = {}
    for name, n in nodes.items():
        m = meta[name]
        p, r = provenance[name], licenses[name]
        require((n["filename"], n["version"], n["lock_sha256"], n["lock_size_bytes"]) ==
                (p["filename"], p["version"], p["lock_sha256"], p["lock_size_bytes"]) ==
                (r["filename"], r["version"], r["lock_sha256"], r["lock_size_bytes"])
                and m["metadata_sha256"] == p["previous_pep658_sidecar_sha256"],
                "retained artifact identity")
        primary = r["primary_source"]
        out[name] = dict(name=name, version=n["version"], filename=n["filename"],
                         wheel_sha256=n["lock_sha256"], wheel_size=n["lock_size_bytes"],
                         source_url=p["previous_pep658_source_url"], metadata_sha256=m["metadata_sha256"],
                         metadata_size=m["metadata_bytes"], requires_python=m["requires_python"],
                         requires_dist=m["requires_dist"], provides_extra=m["provides_extra"],
                         declared_license=primary["classification"] if primary else None,
                         license_source=({"url": primary["source_url"], "sha256": primary["sha256"]}
                                         if primary else None),
                         license_scope="historical source classification only")
    additions = index(source["new_bekko_dependency_metadata"])
    require(set(additions) == {"onnxruntime", "flatbuffers", "protobuf"} and not set(additions) & set(out),
            "supplement census")
    for name, r in additions.items():
        out[name] = dict(r, license_source=None, license_scope="exact public METADATA declaration only")
    return sem, out, roots, known.ENV


def closure(profile, environment=None):
    require(profile in PROFILES, "selected profile")
    core, source, _ = docs()
    sem, nodes, roots, default = catalog(core, source)
    env = dict(default if environment is None else environment)
    require(set(env) == set(default) and all(type(v) is str and 0 < len(v) <= 256 for v in env.values()),
            "target environment keys")
    for k in ("implementation_name", "os_name", "platform_machine",
              "platform_python_implementation", "platform_system", "python_version", "sys_platform"):
        require(env[k] == default[k], "target environment: " + k)
    require(re.fullmatch(r"3\.12\.\d+", env["python_full_version"])
            and env["implementation_version"] == env["python_full_version"], "target Python")
    selected_roots = (["numpy"] if profile == "numpy-reference" else
                      roots["qwen_generation" if profile == "qwen/0.6b" else "bekko_embedding"])
    seen, todo, edges = set(), list(selected_roots), []
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        require(name in nodes, "missing selected dependency: " + name)
        row = nodes[name]
        require(sem.matches_version(env["python_full_version"],
                [] if row["requires_python"] is None else sem.parse_specs(row["requires_python"])),
                "Requires-Python: " + name)
        seen.add(name)
        for i, requirement in enumerate(row["requires_dist"]):
            child, active, specs, _ = sem.declaration(requirement, env)
            if active:
                require(child in nodes, "missing active dependency: " + child)
                require(sem.matches_version(nodes[child]["version"], specs), "selected version: " + child)
                todo.append(child)
            edges.append(dict(parent=name, index=i, requirement=requirement, child=child, active=active))
    rows = [nodes[name] for name in sorted(seen)]
    for r in rows:
        wheel_identity(r)
    require(len({r["filename"] for r in rows}) == len(rows), "selected filename census")
    # The original 35-wheel lock is not a rights census. New selected
    # declarations are additive and used only when reachable from these roots.
    return dict(profile=profile, target="linux-x86_64-cp312", environment=env, roots=selected_roots,
                wheels=rows, edges=sorted(edges, key=lambda x: (x["parent"], x["index"])),
                selected_count=len(rows), metadata_closure_complete=True,
                actual_installed_closure_verified=False, general_solver_verified=False)


def model_selection(profile, core, source):
    if profile == "numpy-reference":
        return []
    m = module(MODEL)
    fixed = m.profiles()[profile]
    record = source["models"][profile]
    require((fixed["repository"], fixed["revision"]) ==
            (record["repository"], record["revision"]), "selected model identity")
    base = "https://huggingface.co/" + fixed["repository"] + "/resolve/" + fixed["revision"] + "/"
    rows = []
    for path, f in sorted(fixed["files"].items()):
        require(type(path) is str and all(re.fullmatch(r"[A-Za-z0-9_.-]+", p) and p not in (".", "..")
                                         for p in path.split("/")), "selected model path")
        digest = f["configured_sha256"] or f["lfs_sha256"]
        if f["lfs_sha256"] is not None:
            require(digest == f["lfs_sha256"], "model LFS payload identity")
        asset = dict(id="model/" + profile + "/" + path, kind="model", version=fixed["revision"],
                     source_url=base + path, filename=path.rsplit("/", 1)[-1], sha256=digest)
        if digest is None:
            require(f["lfs_sha256"] is None and f["configured_git_oid"] == f["git_oid"],
                    "model non-LFS identity")
            asset["git_blob_sha1"] = f["git_oid"]
        core.identity(asset)
        rows.append(dict(path=path, bytes=f["size"], identity=asset))
    if profile == "qwen/0.6b":
        require(len(rows) == 8 and next(r for r in rows if r["path"] == "LICENSE")["identity"]["sha256"]
                == record["license_sha256"], "selected Qwen license identity")
    return rows


def decision_row(core, asset, license_name, applicable, basis, allowed, conditions):
    return dict(identity=asset, license=license_name, applicability=applicable, basis=basis,
                decisions={op: dict(status="allow" if op in allowed else "unknown", conditions=conditions)
                           for op in core.OPERATIONS})


def assess_wheels(profile, selection, op, core, numpy):
    expected = [wheel_identity(r) for r in selection["wheels"]]
    rows = []
    for asset, r in zip(expected, selection["wheels"]):
        if profile == "numpy-reference" and asset["id"] == "wheel/numpy":
            n = numpy["selection"]
            require((asset["filename"], asset["sha256"], asset["source_url"]) ==
                    (n["filename"], n["sha256"], n["source_url"])
                    and n["actual_archive_metadata_matches_public_metadata"] is True
                    and n["archive_license_matches_public_license_after_whitespace_normalization"] is True,
                    "NumPy actual evidence binding")
            rows.append(decision_row(core, asset, "NumPy BSD-3-Clause and declared bundled licenses",
                "established", [dict(url=n["source_url"] + ".metadata", sha256=n["metadata_sha256"])],
                ("fetch", "inspect", "execute"),
                ["Unmodified local reference only; retain notices; no redistribution or endorsement."]))
        else:
            basis = [dict(url=r["source_url"] + ".metadata", sha256=r["metadata_sha256"])]
            if r["license_source"] is not None:
                basis.append(r["license_source"])
            rows.append(decision_row(core, asset, r["declared_license"], "unknown", basis, (),
                ["Selected artifact-specific applicability and required notices not yet reviewed."]))
    raw = canonical(dict(schema=3, evidence_kind="reviewed-public-license", assets=rows))
    return core.validate_operation(review_bytes=raw, review_sha256=sha(raw), operation=op,
                                   expected_assets=expected)


def assess_model(profile, models, op, core, source):
    require(bool(models), "no selected model")
    record = source["models"][profile]
    base = "https://huggingface.co/" + record["repository"] + "/resolve/" + record["revision"] + "/"
    if profile == "qwen/0.6b":
        basis = [dict(url=base + "LICENSE", sha256=record["license_sha256"]),
                 dict(url=base + "README.md", sha256=record["card_sha256"])]
        upstream = "https://huggingface.co/" + record["base_repository"] + "/resolve/" + record["base_observed_revision"] + "/"
        basis.extend([dict(url=upstream + "LICENSE", sha256=record["base_license_sha256"]),
                      dict(url=upstream + "README.md", sha256=record["base_card_sha256"])])
        applicable, license_name = "established", "Apache-2.0"
        allowed = ("fetch", "inspect", "execute")
        conditions = ["Exact publisher revision; unmodified local CPU use only; retain license and notices.",
                      "Verify actual selected file identities and any conflicting per-file notices before execution.",
                      "No remote code, no training-data distribution, no redistribution."]
    else:
        basis = [dict(url=base + "README.md", sha256=record["card_sha256"])]
        basis.extend(dict(url="https://huggingface.co/" + x["repository"] + "/resolve/" +
                          x["revision"] + "/README.md", sha256=x["sha256"]) for x in record["upstream_cards"])
        applicable, license_name, allowed = "unknown", record["declared_license"], ()
        conditions = ["Model cards alone do not establish ONNX conversion/tokenizer applicability and notices."]
    expected = [x["identity"] for x in models]
    rows = [decision_row(core, x, license_name, applicable, basis, allowed, conditions) for x in expected]
    raw = canonical(dict(schema=3, evidence_kind="reviewed-public-license", assets=rows))
    return core.validate_operation(review_bytes=raw, review_sha256=sha(raw), operation=op,
                                   expected_assets=expected)


def preflight(profile, stage, environment=None):
    require(profile in PROFILES and stage in STAGES, "profile/stage")
    core, source, numpy = docs()
    selection = closure(profile, environment)
    models = model_selection(profile, core, source)
    rights = {}
    if stage in ("fetch-wheels", "inspect-wheels", "install", "infer", "redistribute"):
        op = {"fetch-wheels": "fetch", "inspect-wheels": "inspect", "install": "execute",
              "infer": "execute", "redistribute": "redistribute"}[stage]
        rights["wheels"] = assess_wheels(profile, selection, op, core, numpy)
    if stage in ("fetch-model", "inspect-model", "infer", "redistribute") and profile != "numpy-reference":
        op = {"fetch-model": "fetch", "inspect-model": "inspect", "infer": "execute",
              "redistribute": "redistribute"}[stage]
        rights["model"] = assess_model(profile, models, op, core, source)
    require(bool(rights), "stage has no selected assets")
    allowed = all(v["rights_assessment_allows"] and v["evidence_kind"] == "reviewed-public-license"
                  for v in rights.values())
    result = dict(schema=3, profile=profile, stage=stage, selection=selection, model_files=models,
                  rights=rights, rights_assessment_allows=allowed,
                  operational_authorized=False, actual_artifact_verified=False,
                  actual_installed_closure_verified=False, runtime_verified=False,
                  redistribution_authorized=False, formal_g0_accepted=False, freeze_allowed=False)
    result["selection_sha256"] = sha(canonical(dict(selection=selection, model_files=models)))
    result["preflight_sha256"] = sha(canonical(result))
    return result
