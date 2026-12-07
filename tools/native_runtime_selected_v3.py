"""Selected-runtime operational entry for ADR 0003.

New active path; legacy all-35 receipt, historical inference and dispatch
validators are retained verbatim for historical reproducibility. A rights
assessment is never an execution capability. No caller-supplied policy,
synthetic receipt, arbitrary command, external service or SQLite mutation.
"""
import sys
if __name__ == "__main__" and not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python -I -B -S")

import argparse
import email
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import stat
import subprocess
import types
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SELECTION = "tools/g0_practical_selection_v3.py"
SOURCES = {
    SELECTION: "41cd9490f7628b1619c4b5587fa4017b1630192ea723963f213925f0d225ae82",
    "tools/g0_numpy_reference_wheel_v3.py": "b24178c39c6ce1f376cd99187e9661b7819975862579efde9504b77844d7d702",
    "tools/local_semantic.py": "3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1",
    "tools/bekko_reference.py": "8b75aec7c32e9a0ea66aa672708f6bcf6b0e773a1b7690efb7765379c492b081",
    "tools/openvino_reference.py": "386a4fbf174cee92cfb835244b7d113b3b6247819a8c615e24de72115c1a90fa",
}
GIB = 1024**3
LIMIT = 16 * GIB
FLAGS = dict(formal_g0_accepted=False, freeze_allowed=False, redistribution_authorized=False,
             formal_quality_verified=False, formal_performance_verified=False, production_authorized=False)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return json.dumps(doc, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def safe(path, directory=False):
    path = Path(os.path.abspath(path))
    for part in (*reversed(path.parents), path):
        s = part.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not (getattr(s, "st_file_attributes", 0) & 0x400),
                "linked path")
    s = path.lstat()
    require(path.resolve(strict=True) == path and (stat.S_ISDIR(s.st_mode) if directory else
            stat.S_ISREG(s.st_mode) and s.st_nlink == 1), "path type")
    return path


def file_digest(path, size=None, git_blob=False, limit=LIMIT):
    path = safe(path)
    before = path.lstat()
    require(0 <= before.st_size <= limit and (size is None or before.st_size == size), "file size")
    h = hashlib.sha256()
    git = hashlib.sha1()
    if git_blob:
        git.update(("blob " + str(before.st_size) + "\0").encode("ascii"))
    ident = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns)
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                          getattr(os, "O_BINARY", 0)), "rb") as f:
        opened = os.fstat(f.fileno())
        require(ident(opened) == ident(before), "file changed")
        remaining = before.st_size
        while remaining:
            b = f.read(min(1024**2, remaining))
            require(bool(b), "short read")
            remaining -= len(b)
            h.update(b)
            if git_blob:
                git.update(b)
        require(not f.read(1), "file grew")
        closed = os.fstat(f.fileno())
        require(ident(closed) == ident(opened) and closed.st_ctime_ns == opened.st_ctime_ns, "file changed")
    final = path.lstat()
    require(ident(final) == ident(before) and final.st_ctime_ns == before.st_ctime_ns, "file changed")
    return h.hexdigest(), git.hexdigest() if git_blob else None


def source_pin():
    for name, h in SOURCES.items():
        require(file_digest(ROOT / name, limit=2**20)[0] == h, "source pin: " + name)


def load_policy():
    source_pin()
    path = ROOT / SELECTION
    raw = path.read_bytes()
    require(sha(raw) == SOURCES[SELECTION], "selection source")
    m = types.ModuleType("_selected_runtime_policy")
    m.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), m.__dict__)
    return m


def current_environment():
    require(sys.platform == "linux" and sys.implementation.name == "cpython"
            and sys.version_info[:2] == (3, 12) and platform.machine() == "x86_64",
            "selected Linux CPython 3.12 x86_64 target required")
    libc = os.confstr("CS_GNU_LIBC_VERSION")
    require(libc is not None and libc.startswith("glibc ") and
            tuple(map(int, libc.split()[1].split("."))) >= (2, 28), "glibc target")
    v = platform.python_version()
    return dict(implementation_name="cpython", implementation_version=v, os_name="posix",
                platform_machine="x86_64", platform_python_implementation="CPython",
                platform_release=platform.release(), platform_system="Linux",
                platform_version=platform.version(), python_full_version=v,
                python_version="3.12", sys_platform="linux")


def local_attempt(name, exists):
    require(type(name) is str and re.fullmatch(r"\.local-practical-runtime-[A-Za-z0-9_-]{1,80}", name),
            "attempt directory")
    path = ROOT / name
    if exists:
        return safe(path, True)
    require(not path.exists() and not path.is_symlink(), "attempt already exists")
    return path


def admit(pf):
    # ADR 0004: owner-approved D0 development is asset/use scoped.
    # Preflight metadata is not evidence of actual installation or release.
    require(pf["rights_assessment_allows"] is True and pf["operational_authorized"] is False
            and pf["formal_g0_accepted"] is False and pf["freeze_allowed"] is False
            and pf["selection"]["metadata_closure_complete"] is True, "selected rights/closure refused")


def start_attempt(pf, attempt, inputs):
    # Fresh workspace and ordinary operation log, not an approval token.
    folder = local_attempt(attempt, False)
    safe(ROOT, True)
    folder.mkdir(mode=0o700, exist_ok=False)
    write_new(folder / "operation.json", dict(profile=pf["profile"], stage=pf["stage"],
              selection_sha256=pf["selection_sha256"], preflight_sha256=pf["preflight_sha256"],
              attempt=attempt, inputs=inputs, output_directory=str(folder),
              development_scope="ADR 0004 D0", **FLAGS))
    return folder


def offline(parent_namespace):
    # Caller must already enter a network-isolated Linux namespace. Never
    # treat environment variables or lack of a default route alone as isolation.
    require(sys.platform == "linux" and os.geteuid() != 0, "unprivileged Linux child")
    require({name for _, name in socket.if_nameindex()} == {"lo"}, "non-loopback interface")
    routes = Path("/proc/net/route").read_text("ascii").splitlines()[1:]
    require(all(line.split()[0] == "lo" for line in routes if line.strip()), "IPv4 route")
    for line in Path("/proc/net/ipv6_route").read_text("ascii").splitlines():
        fields = line.split()
        require(not fields or fields[-1] == "lo", "IPv6 route")
    actual = os.readlink("/proc/self/ns/net")
    require(type(parent_namespace) is str and re.fullmatch(r"net:\[\d+\]", parent_namespace)
            and actual != parent_namespace, "distinct network namespace")
    return actual


def resources(path, minimum_ram=3 * GIB, minimum_disk=GIB):
    available = next(int(s.split()[1]) * 1024 for s in Path("/proc/meminfo").read_text("ascii").splitlines()
                     if s.startswith("MemAvailable:"))
    disk = shutil.disk_usage(path).free
    require(available >= minimum_ram and disk >= minimum_disk, "resource admission refused")
    return dict(available_ram_bytes=available, disk_free_bytes=disk,
                required_ram_bytes=minimum_ram, required_disk_bytes=minimum_disk)


def write_new(path, doc):
    raw = canonical(doc)
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return sha(raw)


def verified_wheel(p, row, policy):
    p = safe(p)
    require(p.name == row["filename"] and file_digest(p, row["wheel_size"])[0] == row["wheel_sha256"],
            "wheel identity")
    total = 0
    names, folded = set(), {}
    with zipfile.ZipFile(p) as z:
        infos = z.infolist()
        require(0 < len(infos) <= 100000, "wheel member budget")
        for item in infos:
            name = item.filename
            parts = name.rstrip("/").split("/")
            require(name == item.orig_filename and 0 < len(name) <= 1024 and name.isascii()
                    and all(32 <= ord(c) < 127 for c in name) and "\\" not in name and ":" not in name
                    and all(x not in ("", ".", "..") for x in parts) and name not in names
                    and (item.external_attr >> 16) & 0o170000 in (0, stat.S_IFREG, stat.S_IFDIR)
                    and not item.flag_bits & 1, "wheel member path/type")
            for i in range(1, len(parts) + 1):
                part = "/".join(parts[:i])
                require(folded.setdefault(part.casefold(), part) == part, "wheel case collision")
            names.add(name)
            total += item.file_size
            require(total <= 8 * GIB, "wheel expansion budget")
        dist = row["name"].replace("-", "_") + "-" + row["version"] + ".dist-info/"
        info = z.getinfo(dist + "METADATA")
        require(info.file_size == row["metadata_size"] and 0 < info.file_size <= 2**20, "wheel METADATA size")
        raw = z.read(info)
        require(sha(raw) == row["metadata_sha256"], "wheel/public METADATA mismatch")
        msg = email.message_from_bytes(raw)
        require(msg.get_all("Name") is not None and len(msg.get_all("Name")) == 1
                and policy.norm(msg["Name"]) == row["name"] and msg.get_all("Version") == [row["version"]]
                and msg.get_all("Requires-Dist", []) == row["requires_dist"]
                and msg.get_all("Provides-Extra", []) == row["provides_extra"]
                and msg.get("Requires-Python") == row["requires_python"], "wheel declaration mismatch")
        notices = {}
        for name in sorted(names):
            if name.startswith(dist) and not name.endswith("/") and ("license" in name.lower() or "notice" in name.lower()):
                info = z.getinfo(name)
                require(0 < info.file_size <= 2**20, "notice budget")
                notices[name] = sha(z.read(info))
        # Current reviewed real archive notice is limited to NumPy. A future
        # selected wheel requires a reviewed applicability/notice entry here,
        # not a caller assertion or the old all-35 receipt.
        _, _, numpy = policy.docs()
        n = numpy["selection"]
        require(row["name"] == "numpy" and row["wheel_sha256"] == n["sha256"]
                and notices == {n["archive_license_path"]: n["archive_license_sha256"]},
                "selected archive notice review missing or different")
        libs = sorted(name for name in names if name.startswith("numpy.libs/") and not name.endswith("/"))
        require(libs == n["bundled_shared_libraries"], "selected native library census")
        require(" ".join(z.read(n["archive_license_path"]).decode("utf8").split()) ==
                " ".join(msg["License"].split()), "archive license text mismatch")
    require(file_digest(p, row["wheel_size"])[0] == row["wheel_sha256"], "wheel changed")
    return dict(name=row["name"], filename=p.name, sha256=row["wheel_sha256"],
                metadata_sha256=row["metadata_sha256"], notice_sha256=notices, unpacked_bytes=total)


def verify_wheels(folder, selection, policy):
    folder = safe(folder, True)
    expected = {r["filename"] for r in selection["wheels"]}
    # PEP658 sidecars may accompany exactly these selected files.
    actual = {x.name for x in folder.iterdir()}
    require(expected <= actual <= expected | {x + ".metadata" for x in expected}, "selected wheelhouse census")
    return [verified_wheel(folder / r["filename"], r, policy) for r in selection["wheels"]]


def environment(folder):
    home, tmp = folder / "home", folder / "tmp"
    for d in (home, tmp):
        if not d.exists():
            d.mkdir(mode=0o700)
        safe(d, True)
    return dict(PATH="/usr/bin:/bin", LANG="C.UTF-8", HOME=str(home), TMPDIR=str(tmp),
                PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1", PIP_CONFIG_FILE="/dev/null",
                HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", HF_HUB_DISABLE_TELEMETRY="1")


def run(argv, env, timeout, cwd=ROOT):
    p = subprocess.run(list(map(str, argv)), cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=timeout)
    require(p.returncode == 0 and len(p.stdout) <= 2**20 and len(p.stderr) <= 2**20,
            "selected subprocess failed: " + str(argv[1:3]) + " " + p.stderr[-500:].decode("utf8", "replace"))
    return p.stdout


def tree_identity(folder):
    folder = safe(folder, True)
    h, count, total = hashlib.sha256(), 0, 0
    for parent, dirs, files in os.walk(folder, followlinks=False):
        dirs.sort()
        files.sort()
        parent = Path(parent)
        for name in list(dirs):
            p = parent / name
            rel = p.relative_to(folder).as_posix()
            if p.is_symlink():
                require(rel == "lib64" and os.readlink(p) == "lib", "unexpected venv link")
                dirs.remove(name)
                h.update(canonical([rel, "link", "lib"]) + b"\n")
            else:
                safe(p, True)
                h.update(canonical([rel, "dir"]) + b"\n")
        for name in files:
            p = safe(parent / name)
            size = p.stat().st_size
            count += 1
            total += size
            require(count <= 150000 and total <= LIMIT, "venv inventory budget")
            h.update(canonical([p.relative_to(folder).as_posix(), size, stat.S_IMODE(p.stat().st_mode),
                                file_digest(p, size)[0]]) + b"\n")
    require(count > 0, "empty venv")
    return dict(files=count, bytes=total, tree_sha256=h.hexdigest())


def package_census(exe, env, selection, policy):
    cmd = ("import importlib.metadata as m,json;print(json.dumps(sorted("
           "(d.metadata['Name'],d.version) for d in m.distributions())))")
    raw = run([exe, "-I", "-B", "-c", cmd], env, 60)
    rows = json.loads(raw)
    got = {policy.norm(name): version for name, version in rows}
    expected = {r["name"]: r["version"] for r in selection["wheels"]}
    require(len(got) == len(rows) and "pip" in got and
            {k: v for k, v in got.items() if k != "pip"} == expected, "installed closure census")
    return got


def install(profile, attempt, wheel_dir, parent_namespace):
    policy = load_policy()
    pf = policy.preflight(profile, "install", current_environment())
    admit(pf)
    namespace = offline(parent_namespace)
    folder = start_attempt(pf, attempt, dict(wheel_dir=str(Path(os.path.abspath(wheel_dir)))))
    return _install_admitted(profile, attempt, wheel_dir, parent_namespace, policy, pf, namespace, folder)


def _install_admitted(profile, attempt, wheel_dir, parent_namespace, policy, pf, namespace, folder):
    parent = safe(ROOT, True)
    stages = {"before": resources(parent, minimum_disk=GIB + 8 * sum(
        r["wheel_size"] for r in pf["selection"]["wheels"]))}
    records = verify_wheels(wheel_dir, pf["selection"], policy)
    env = environment(folder)
    stages["install"] = resources(folder, minimum_disk=GIB + 2 * sum(r["unpacked_bytes"] for r in records))
    source_pin()
    interpreter = safe(Path(sys.executable).resolve(strict=True))
    interpreter_sha = file_digest(interpreter)[0]
    venv = folder / "venv"
    run([interpreter, "-I", "-B", "-m", "venv", "--copies", venv], env, 120)
    exe = safe(venv / "bin/python")
    require(file_digest(exe)[0] == interpreter_sha, "venv interpreter identity")
    # The requirements file binds each exact local archive; pip cannot resolve,
    # download, build from source or select an extra dependency.
    req = folder / "requirements.txt"
    wheel_dir = safe(wheel_dir, True)
    lines = [str(wheel_dir / r["filename"]) + " --hash=sha256:" + r["wheel_sha256"]
             for r in pf["selection"]["wheels"]]
    require(all(not any(c.isspace() for c in line.split(" --hash=")[0]) for line in lines),
            "wheelhouse whitespace path")
    with req.open("xb") as f:
        f.write(("\n".join(lines) + "\n").encode("utf8"))
    pip = [exe, "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check"]
    run(pip + ["install", "--no-index", "--no-deps", "--no-cache-dir", "--no-compile",
               "--only-binary=:all:", "--require-hashes", "-r", req], env, 600)
    run(pip + ["check"], env, 120)
    got = package_census(exe, env, pf["selection"], policy)
    stages["after"] = resources(folder)
    require(records == verify_wheels(wheel_dir, pf["selection"], policy) and offline(parent_namespace) == namespace,
            "post-install artifact/network binding")
    source_pin()
    result = dict(schema=3, profile=profile, selection_sha256=pf["selection_sha256"],
                  preflight_sha256=pf["preflight_sha256"], wheel_dir=str(wheel_dir),
                  attempt=attempt, stage="installed", interpreter_sha256=interpreter_sha,
                  environment=pf["selection"]["environment"], packages=got, records=records,
                  venv_identity=tree_identity(venv), stages=stages, namespace=namespace,
                  actual_installed_closure_verified=True, development_scope="ADR 0004 D0",
                  model_inference_observed=False, **FLAGS)
    pin = write_new(folder / "install-evidence.json", result)
    return dict(result, install_evidence_sha256=pin)


def verify_install(profile, attempt, installed, pf, policy):
    # Only the result produced by install() in this same invocation may be
    # used to execute. An externally supplied receipt/digest alone cannot
    # authenticate the origin of an arbitrary virtual environment.
    expected_pin = installed["install_evidence_sha256"]
    folder = local_attempt(attempt, True)
    receipt = safe(folder / "install-evidence.json")
    require(receipt.stat().st_size <= 2**20, "install evidence size")
    raw = receipt.read_bytes()
    require(sha(raw) == expected_pin, "install evidence pin")
    core = policy.module(policy.CORE)
    evidence = core.parse(raw, expected_pin)
    require(canonical(evidence) == raw and evidence == {
        k: v for k, v in installed.items() if k != "install_evidence_sha256"},
        "same-attempt installation evidence")
    require(evidence["profile"] == profile and evidence["attempt"] == attempt
            and evidence["stage"] == "installed" and evidence["selection_sha256"] == pf["selection_sha256"]
            and evidence["environment"] == pf["selection"]["environment"]
            and evidence["actual_installed_closure_verified"] is True
            and all(evidence[k] is v for k, v in FLAGS.items()), "install evidence binding")
    prior = policy.preflight(profile, "install", pf["selection"]["environment"])
    require(prior["preflight_sha256"] == evidence["preflight_sha256"] and prior["rights_assessment_allows"],
            "install policy changed")
    env = environment(folder)
    exe = safe(folder / "venv/bin/python")
    require(file_digest(exe)[0] == evidence["interpreter_sha256"] == file_digest(
            Path(sys.executable).resolve(strict=True))[0]
            and tree_identity(folder / "venv") == evidence["venv_identity"]
            and package_census(exe, env, pf["selection"], policy) == evidence["packages"]
            and verify_wheels(evidence["wheel_dir"], pf["selection"], policy) == evidence["records"],
            "installed closure changed")
    return folder, exe, env, evidence


def model_folder(profile, pf):
    if profile == "qwen/0.6b":
        return ROOT / ".local-models/qwen3-0.6b" / pf["model_files"][0]["identity"]["version"]
    require(profile == "bekko/a8m", "no selected model")
    return ROOT / ".local-models/bekko-a8m" / pf["model_files"][0]["identity"]["version"]


def verify_model(profile, pf):
    folder = safe(model_folder(profile, pf), True)
    paths = {x["path"].rsplit("/", 1)[-1]: x for x in pf["model_files"]}
    require(len(paths) == len(pf["model_files"]) and {p.name for p in folder.iterdir()} == set(paths),
            "selected model file census")
    result = {}
    for name, row in sorted(paths.items()):
        item = row["identity"]
        h, git = file_digest(folder / name, row["bytes"], git_blob="git_blob_sha1" in item)
        require(h == item["sha256"] if item["sha256"] is not None else git == item["git_blob_sha1"],
                "selected model content identity")
        result[name] = dict(bytes=row["bytes"], sha256=h, revision=item["version"])
    return result


def request_path(request):
    require(type(request) is str, "local request path")
    p = Path(os.path.abspath(request))
    require(p.parent.parent == ROOT
            and re.fullmatch(r"\.local-practical-input-[A-Za-z0-9_-]{1,80}", p.parent.name)
            and p.name == "request.json", "local request path")
    return safe(p)


# No repository directory, PYTHONPATH, user site, .pth, or sitecustomize
# participates in child imports. Local dependencies are read once, checked,
# and executed from those exact bytes under their required module names.
ISOLATED_BOOTSTRAP = r"""
import hashlib, json, sys, types
from pathlib import Path
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError("isolated interpreter required")
root, site, entry, pins, dependencies = sys.argv[1:6]
root = Path(root)
site = Path(site)
if not site.is_dir() or site.resolve() != site:
    raise RuntimeError("site directory")
sys.path.append(str(site))
sys.prefix = sys.exec_prefix = str(site.parent.parent.parent)
pins = json.loads(pins)
def load(name, module):
    path = root / name
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pins[name]:
        raise RuntimeError("source pin: " + name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
for name in json.loads(dependencies):
    module_name = Path(name).stem
    if module_name in sys.modules:
        raise RuntimeError("local module already imported")
    module = types.ModuleType(module_name)
    sys.modules[module_name] = module
    load(name, module)
sys.argv = [str(root / entry), *sys.argv[6:]]
load(entry, sys.modules["__main__"])
"""


def isolated_argv(exe, entry, args):
    dependencies = {
        "tools/bekko_reference.py": [],
        "tools/openvino_reference.py": ["tools/bekko_reference.py"],
        "tools/local_semantic.py": ["tools/bekko_reference.py"],
    }
    require(entry in dependencies, "fixed child entry")
    site = safe(Path(exe).parent.parent / "lib/python3.12/site-packages", True)
    names = [entry, *dependencies[entry]]
    return [exe, "-I", "-B", "-S", "-c", ISOLATED_BOOTSTRAP, ROOT, site, entry,
            json.dumps({name: SOURCES[name] for name in names}), json.dumps(dependencies[entry]), *args]


def reference_self_tests(exe, env):
    site = safe(Path(exe).parent.parent / "lib/python3.12/site-packages", True)
    run([exe, "-I", "-B", "-S", "-c",
         "import sys; sys.path.append(sys.argv[1]); import numpy; assert numpy.__version__ == '2.3.5'",
         site], env, 60)
    outputs = {}
    for name, count in (("tools/bekko_reference.py", 4), ("tools/openvino_reference.py", 5)):
        p = subprocess.run(list(map(str, isolated_argv(exe, name, ["self-test"]))), cwd=ROOT, env=env,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        log = p.stderr.decode("utf8", "replace")
        require(p.returncode == 0 and len(p.stdout) <= 2**20 and len(p.stderr) <= 2**20
                and re.search(r"Ran " + str(count) + r" tests? in ", log)
                and re.search(r"(?m)^OK\s*$", log) and "skipped=" not in log,
                "numerical reference self-test failure/skip")
        print(name + "\n" + log, file=sys.stderr, flush=True)
        outputs[name] = dict(tests=count, stdout_sha256=sha(p.stdout), stderr_sha256=sha(p.stderr))
    return outputs


def infer(profile, attempt, wheel_dir, request, request_pin, parent_namespace):
    policy = load_policy()
    pf = policy.preflight(profile, "infer", current_environment())
    admit(pf)
    prior = policy.preflight(profile, "install", pf["selection"]["environment"])
    admit(prior)
    namespace = offline(parent_namespace)
    inputs = dict(wheel_dir=str(Path(os.path.abspath(wheel_dir))),
                  request=str(Path(os.path.abspath(request))) if request is not None else None,
                  request_sha256=request_pin, install_preflight_sha256=prior["preflight_sha256"])
    folder = start_attempt(pf, attempt, inputs)
    before = resources(ROOT, minimum_ram=6120513720 if profile == "qwen/0.6b" else 3 * GIB)
    if profile == "numpy-reference":
        require(request is None and request_pin is None, "reference takes no request")
        req, model_files = None, {}
    else:
        req = request_path(request)
        require(file_digest(req, limit=8*2**20)[0] == request_pin, "request identity")
        model_files = verify_model(profile, pf)
    # No preexisting venv or user-constructed receipt is executed. Both
    # selected install and inference rights were assessed before payload access.
    installed = _install_admitted(profile, attempt, wheel_dir, parent_namespace, policy, prior, namespace, folder)
    install_pin = installed["install_evidence_sha256"]
    folder, exe, env, evidence = verify_install(profile, attempt, installed, pf, policy)
    resources(folder, minimum_ram=6120513720 if profile == "qwen/0.6b" else 3 * GIB)
    result_path = folder / "inference-evidence.json"
    require(not result_path.exists() and not result_path.is_symlink(), "inference attempt already used")
    source_pin()
    if profile == "numpy-reference":
        outputs = reference_self_tests(exe, env)
        actual_inference = False
    else:
        # Before any model path is opened, a selected rights assessment and
        # an independently bound local operation acknowledgement have passed.
        require(verify_model(profile, pf) == model_files
                and file_digest(req, limit=8*2**20)[0] == request_pin, "model/request changed before execution")
        out = folder / "model-output.json"
        require(not out.exists() and not out.is_symlink(), "model output exists")
        if profile == "qwen/0.6b":
            argv = isolated_argv(exe, "tools/local_semantic.py", ["infer-worker", "--model", "0.6b",
                    "--request", req, "--output", out, "--format", "choice-detail"])
        else:
            argv = isolated_argv(exe, "tools/bekko_reference.py", ["embed", "--model", "a8m",
                    "--input", req, "--output", out])
        outputs = dict(stdout_sha256=sha(run(argv, env, 600)), output_sha256=file_digest(out, limit=64*2**20)[0])
        require(verify_model(profile, pf) == model_files and file_digest(req, limit=8*2**20)[0] == request_pin,
                "model/request changed")
        actual_inference = True
    require(offline(parent_namespace) == namespace and tree_identity(folder / "venv") == evidence["venv_identity"],
            "post-inference network/venv binding")
    source_pin()
    result = dict(schema=3, profile=profile, stage="reference-self-tests" if profile == "numpy-reference" else "inference",
                  selection_sha256=pf["selection_sha256"], install_evidence_sha256=install_pin,
                  actual_model_inference_observed=actual_inference, actual_model_files=model_files,
                  subprocess_outputs=outputs, resources_before=before, resources_after=resources(folder),
                  development_scope="ADR 0004 D0", actual_installed_closure_verified=True, **FLAGS)
    pin = write_new(result_path, result)
    return dict(result, inference_evidence_sha256=pin)


def inspect_model(profile, attempt):
    policy = load_policy()
    pf = policy.preflight(profile, "inspect-model", current_environment())
    admit(pf)
    folder = start_attempt(pf, attempt, dict(model_directory=str(model_folder(profile, pf))))
    result = dict(profile=profile, stage="inspect-model", attempt=attempt,
                  preflight_sha256=pf["preflight_sha256"], selection_sha256=pf["selection_sha256"],
                  actual_model_files=verify_model(profile, pf), actual_model_bytes_verified=True,
                  development_scope="ADR 0004 D0", **FLAGS)
    pin = write_new(folder / "inspect-evidence.json", result)
    return dict(result, inspect_evidence_sha256=pin)


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python -I -B -S")
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("action", choices=("preflight", "install", "infer", "inspect-model"))
    p.add_argument("profile", choices=("numpy-reference", "qwen/0.6b", "bekko/a8m"))
    p.add_argument("--stage", choices=("fetch-wheels", "inspect-wheels", "install", "fetch-model",
                                      "inspect-model", "infer", "redistribute"))
    p.add_argument("--attempt")
    p.add_argument("--wheel-dir")
    p.add_argument("--parent-netns")
    p.add_argument("--request")
    p.add_argument("--request-pin")
    a = p.parse_args()
    if a.action == "preflight":
        require(a.stage is not None and not any((a.attempt, a.wheel_dir, a.parent_netns, a.request, a.request_pin)),
                "metadata-only preflight arguments")
        result = load_policy().preflight(a.profile, a.stage)
    elif a.action == "install":
        require(a.attempt and a.wheel_dir and a.parent_netns
                and not any((a.stage, a.request, a.request_pin)), "install arguments")
        result = install(a.profile, a.attempt, a.wheel_dir, a.parent_netns)
    elif a.action == "infer":
        require(a.attempt and a.wheel_dir and a.parent_netns and a.stage is None
                and ((a.request is None and a.request_pin is None) if a.profile == "numpy-reference"
                     else bool(a.request and a.request_pin)), "infer arguments")
        result = infer(a.profile, a.attempt, a.wheel_dir, a.request, a.request_pin, a.parent_netns)
    else:
        require(a.attempt and a.profile != "numpy-reference"
                and not any((a.stage, a.wheel_dir, a.parent_netns, a.request, a.request_pin)), "inspect arguments")
        result = inspect_model(a.profile, a.attempt)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
