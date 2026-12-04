"""Read-only admission for a fixed CPython 3.12 Linux x86_64 wheelhouse."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import socket
import stat
import sys
import unittest
import tempfile

ROOT = Path(__file__).resolve().parent.parent / ".local-runtime"
HEX = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9]+(?:_[a-z0-9]+)*")
VERSION = re.compile(r"[0-9][a-zA-Z0-9.!+_]*")
# No arbitrary wheel names, paths, URLs or pip options.
REQUIRED = frozenset({"torch", "transformers", "psutil", "safetensors",
    "numpy", "filelock", "typing_extensions", "sympy", "mpmath", "networkx",
    "jinja2", "markupsafe", "fsspec", "huggingface_hub", "packaging", "pyyaml",
    "regex", "requests", "tokenizers", "tqdm", "certifi", "charset_normalizer",
    "idna", "urllib3"})
ALLOWED = REQUIRED | {"pip", "setuptools", "wheel", "hf_xet"}
OUT = ROOT.parent / ".local-slice-n" / "wheelhouse-readiness-v1"

def regular(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("non-private regular file: " + path.name)
    return st

def identity(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def digest(path, size, capture=False):
    before = regular(path)
    if type(size) is not int or not 0 < size <= 2**30 or before.st_size != size:
        raise ValueError("size mismatch: " + path.name)
    h = hashlib.sha256()
    raw = bytearray()
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as f:
        if identity(os.fstat(f.fileno())) != identity(before):
            raise ValueError("file changed")
        remaining = size
        while remaining:
            chunk = f.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError("short read")
            h.update(chunk)
            if capture:
                raw.extend(chunk)
            remaining -= len(chunk)
        if f.read(1):
            raise ValueError("file grew")
        after = os.fstat(f.fileno())
    if identity(before) != identity(after) or identity(before) != identity(regular(path)):
        raise ValueError("file changed")
    return (h.hexdigest(), bytes(raw)) if capture else h.hexdigest()

def directory(path):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError("not a real directory: " + path.name)

def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k] = v
    return result

def no_constant(_):
    raise ValueError("nonfinite JSON constant")

def validate(root, expected):
    if not isinstance(expected, str) or not HEX.fullmatch(expected):
        raise ValueError("external lock SHA-256 required")
    directory(root)
    lock = root / "wheelhouse.lock.json"
    st = regular(lock)
    if st.st_size > 65536:
        raise ValueError("lock too large")
    actual, raw = digest(lock, st.st_size, capture=True)
    if actual != expected:
        raise ValueError("lock digest mismatch")
    doc = json.loads(raw, object_pairs_hook=unique, parse_constant=no_constant)
    if not isinstance(doc, dict) or set(doc) != {"schema", "target", "wheels"}:
        raise ValueError("invalid lock schema")
    if type(doc["schema"]) is not int or doc["schema"] != 1 or doc["target"] != "linux-x86_64-cp312":
        raise ValueError("wrong target")
    rows = doc["wheels"]
    if not isinstance(rows, list) or not rows or len(rows) > len(ALLOWED):
        raise ValueError("invalid wheel list")
    names, files = set(), set()
    total = 0
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"name","version","filename","sha256","size"}:
            raise ValueError("invalid wheel row")
        n, v, f, h, z = (row[k] for k in ("name","version","filename","sha256","size"))
        if not all(isinstance(x, str) for x in (n,v,f,h)):
            raise ValueError("invalid wheel strings")
        if n not in ALLOWED or n in names or not NAME.fullmatch(n) or not VERSION.fullmatch(v):
            raise ValueError("invalid or duplicate package")
        # Deliberately narrow supported tags; incompatible builds are rejected.
        native = r"(?:linux_x86_64|manylinux_2_(?:1[7-9]|2[0-9]|3[0-9])_x86_64|manylinux2014_x86_64)(?:\.manylinux2014_x86_64)?"
        tags = r"(?:py[23](?:\.py3)?-none-any|cp312-cp312-" + native + r"|cp3(?:8|9|10|11|12)-abi3-" + native + ")"
        if n == "torch" and (not v.endswith("+cpu") or not f.startswith(n + "-" + v + "-cp312-cp312-")):
            raise ValueError("CPU torch wheel required")
        if not re.fullmatch(re.escape(n + "-" + v + "-") + tags + r"\.whl", f):
            raise ValueError("wheel filename or tag refused")
        if f in files or not HEX.fullmatch(h) or type(z) is not int or not 0 < z <= 2**30:
            raise ValueError("invalid wheel identity")
        names.add(n)
        files.add(f)
        total += z
    if not REQUIRED <= names:
        raise ValueError("required package lock incomplete")
    wheels = root / "wheelhouse"
    directory(wheels)
    census = set()
    for p in wheels.iterdir():
        if len(census) >= len(files) or p.name not in files:
            raise ValueError("wheelhouse census mismatch")
        census.add(p.name)
    if census != files:
        raise ValueError("wheelhouse census mismatch")
    for row in rows:
        if digest(wheels / row["filename"], row["size"]) != row["sha256"]:
            raise ValueError("wheel digest mismatch: " + row["filename"])
    return {"lock_sha256": expected, "wheel_count": len(rows), "wheel_bytes": total,
            "wheel_identity_verified": True}

def readiness(expected):
    report = {"scope": "read_only_wheelhouse_admission", "root_exists": ROOT.exists(),
              "lock_exists": (ROOT / "wheelhouse.lock.json").is_file(),
              "wheelhouse_exists": (ROOT / "wheelhouse").is_dir(),
              "python": platform.python_version(), "platform": platform.system(),
              "architecture": platform.machine(), "wsl": "microsoft" in platform.release().lower(),
              "installed": False, "import_abi_verified": False, "dependency_closure_verified": False,
              "install_admitted": False}
    if not report["root_exists"] or not report["lock_exists"] or not report["wheelhouse_exists"]:
        report["blocker"] = "fixed wheelhouse or lock missing"
        return report
    try:
        report.update(validate(ROOT, expected))
    except (OSError, ValueError, TypeError, RecursionError):
        report["blocker"] = "wheelhouse validation refused"
        return report
    report["blocker"] = "dependency metadata closure, resource gates and isolated install/ABI verification not implemented"
    return report

def namespace(parent):
    child = os.readlink("/proc/self/ns/net")
    interfaces = sorted(n for _, n in socket.if_nameindex())
    v4 = Path("/proc/net/route").read_text().splitlines()[1:]
    v6 = [x.split() for x in Path("/proc/net/ipv6_route").read_text().splitlines() if x.strip()]
    usable = [x for x in v6 if not int(x[8], 16) & 0x200 and x[-1] != "lo"]
    if not re.fullmatch(r"net:\[\d+\]", parent) or parent == child or interfaces != ["lo"] or v4 or usable:
        raise ValueError("namespace not isolated")
    return {"parent_namespace": parent, "child_namespace": child, "interfaces": interfaces,
            "ipv4_routes": len(v4), "ipv6_nonloopback_usable_routes": len(usable)}

def evidence(parent, expected):
    net = namespace(parent)
    sources = [Path(__file__), Path(__file__).with_suffix(".sh")]
    pins = {p.name: digest(p, regular(p).st_size) for p in sources}
    report = readiness(expected)
    report.update(net, source_sha256=pins, runtime="Qwen3-0.6B CPU FP32",
                  formal_offline_gate=False, formal_quality_gate=False, rights_verified=False)
    if pins != {p.name: digest(p, regular(p).st_size) for p in sources}:
        raise ValueError("source changed")
    directory(OUT.parent)
    OUT.mkdir(mode=0o700)
    with (OUT / "evidence.json").open("xb") as f:
        f.write((json.dumps(report, sort_keys=True, allow_nan=False) + "\n").encode())
        f.flush()
        os.fsync(f.fileno())
    return report

class Tests(unittest.TestCase):
    def test_missing_pin(self):
        with self.assertRaisesRegex(ValueError, "external lock"):
            validate(Path("."), None)
    def test_duplicate_json(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"x":1,"x":2}', object_pairs_hook=unique)
    def test_identity(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "wheel"
            p.write_bytes(b"abc")
            self.assertEqual(digest(p, 3), hashlib.sha256(b"abc").hexdigest())
            with self.assertRaisesRegex(ValueError, "size"):
                digest(p, 4)
    def test_missing_required(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            raw = json.dumps({"schema":1,"target":"linux-x86_64-cp312","wheels":[
                {"name":"numpy","version":"1.0","filename":"numpy-1.0-py3-none-any.whl",
                 "sha256":"a"*64,"size":1}]}).encode()
            (p/"wheelhouse.lock.json").write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "incomplete"):
                validate(p, hashlib.sha256(raw).hexdigest())

    def test_full_fake_identity(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            w = p / "wheelhouse"
            w.mkdir()
            rows = []
            for n in sorted(REQUIRED):
                v = "2.7.0+cpu" if n == "torch" else "1.0"
                tag = "cp312-cp312-linux_x86_64" if n == "torch" else "py3-none-any"
                f = n + "-" + v + "-" + tag + ".whl"
                payload = n.encode()
                (w/f).write_bytes(payload)
                rows.append(dict(name=n, version=v, filename=f, size=len(payload),
                                 sha256=hashlib.sha256(payload).hexdigest()))
            doc = dict(schema=1, target="linux-x86_64-cp312", wheels=rows)
            def pin():
                raw = json.dumps(doc).encode()
                (p/"wheelhouse.lock.json").write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()
            self.assertEqual(validate(p, pin())["wheel_count"], len(REQUIRED))
            with self.assertRaisesRegex(ValueError, "digest"):
                validate(p, "0"*64)
            for bad in (True, 1.0, float("nan")):
                doc["schema"] = bad
                with self.assertRaises(ValueError):
                    validate(p, pin())
            doc["schema"] = 1
            torch = next(r for r in rows if r["name"] == "torch")
            old = torch["version"]
            torch["version"] = "2.7.0+cu128"
            with self.assertRaisesRegex(ValueError, "CPU torch"):
                validate(p, pin())
            torch["version"] = old
            (w/"extra").write_bytes(b"x")
            with self.assertRaisesRegex(ValueError, "census"):
                validate(p, pin())
            (w/"extra").unlink()
            (w/rows[0]["filename"]).write_bytes(b"x"*rows[0]["size"])
            with self.assertRaisesRegex(ValueError, "digest"):
                validate(p, pin())

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lock-sha256")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--native-child")
    a = p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.native_child:
        p.error("dedicated namespace wrapper required")
    print(json.dumps(evidence(a.native_child, a.lock_sha256), sort_keys=True))
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
