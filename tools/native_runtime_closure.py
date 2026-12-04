"""Bounded static dependency closure for the N wheelhouse; no candidate imports."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
import unittest
import zipfile
from email.parser import BytesParser
from email.policy import strict
from email.errors import MessageError

import native_runtime_wheelhouse as n

MAX_ARCHIVE_BYTES = 2**31
MAX_CENTRAL = 8 * 1024**2
MAX_ENTRIES = 50000
MAX_METADATA = 256 * 1024
MAX_EXPANSION = 8 * 1024**2
MAX_REQUIREMENTS = 4096
ENV = {
    "python_version": "3.12", "python_full_version": "3.12.3",
    "implementation_version": "3.12.3", "implementation_name": "cpython",
    "platform_python_implementation": "CPython", "os_name": "posix",
    "sys_platform": "linux", "platform_system": "Linux",
    "platform_machine": "x86_64", "extra": "",
}
# Unknown platform_release/version are intentionally not guessed.
IDENT = r"[A-Za-z0-9]+(?:[-_.]+[A-Za-z0-9]+)*"
V = r"[0-9]+(?:\.[0-9]+)*(?:\+cpu)?"
SPEC = re.compile(r"(===|==|!=|~=|<=|>=|<|>)\s*(" + V + r"(?:\.\*)?)")
TOKEN = re.compile(r"""\s*(?:(and|or|not in|in)(?![\w])|([A-Za-z_][A-Za-z_0-9]*)|('[^'\\]*'|"[^"\\]*")|(===|==|!=|~=|<=|>=|<|>)|([()]))""")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def canonical(name):
    require(re.fullmatch(IDENT, name) is not None, "invalid distribution name")
    return re.sub(r"[-_.]+", "_", name).lower()


def version(s):
    require(re.fullmatch(V, s) is not None and len(s) <= 100, "unsupported version")
    parts = tuple(int(x) for x in s.split("+")[0].split("."))
    require(len(parts) <= 16 and all(x < 10**9 for x in parts), "version bound")
    return parts, "+" in s


def compare(a, b, local=True):
    x, xl = version(a)
    y, yl = version(b)
    m = max(len(x), len(y))
    x, y = x + (0,) * (m-len(x)), y + (0,) * (m-len(y))
    return ((x, xl if local else False) > (y, yl if local else False)) - ((x, xl if local else False) < (y, yl if local else False))


def satisfies(value, specs):
    version(value)
    if not specs.strip():
        return True
    results = []
    for s in specs.split(","):
        match = SPEC.fullmatch(s.strip())
        require(match is not None, "unsupported version specifier")
        op, target = match.groups()
        require(op != "===", "arbitrary equality unsupported")
        if target.endswith(".*"):
            require(op in ("==", "!=") and "+" not in target, "invalid wildcard")
            prefix = version(target[:-2])[0]
            parts = version(value)[0]
            eq = (parts + (0,) * len(prefix))[:len(prefix)] == prefix
            results.append(eq if op == "==" else not eq)
            continue
        c = compare(value, target, "+" in target)
        if op in ("<", ">", "<=", ">=", "~="):
            require("+" not in target, "local version ordering specifier refused")
        # PEP 440 excludes local versions of the same public release for >.
        if op == "~=":
            prefix = version(target)[0]
            require(len(prefix) >= 2, "invalid compatible release")
            actual = version(value)[0]
            results.append(c >= 0 and (actual + (0,) * len(prefix))[:len(prefix)-1] == prefix[:-1])
        else:
            results.append({"==": c == 0, "!=": c != 0, "<": c < 0,
                            ">": c > 0, "<=": c <= 0, ">=": c >= 0}[op])
    return all(results)


def marker(expression):
    """Parse all branches, including inactive ones; never eval source text."""
    require(len(expression) <= 4096, "marker too long")
    tokens = []
    pos = 0
    expression = expression.strip()
    while pos < len(expression):
        m = TOKEN.match(expression, pos)
        require(m is not None, "unsupported marker token")
        tokens.append(next(x for x in m.groups() if x is not None))
        pos = m.end()
    require(0 < len(tokens) <= 128, "marker token budget")
    i = 0

    def pop():
        nonlocal i
        require(i < len(tokens), "incomplete marker")
        result = tokens[i]
        i += 1
        return result

    def atom(depth):
        require(depth <= 16, "marker nesting budget")
        left = pop()
        if left == "(":
            result = disjunction(depth + 1)
            require(pop() == ")", "unclosed marker")
            return result
        op, right = pop(), pop()
        require(left in ENV and right[:1] in ("'", '"'), "unsupported marker operands")
        a, b = ENV[left], right[1:-1]
        require(op in ("==", "!=", "<", ">", "<=", ">=", "~=", "in", "not in"), "unsupported marker operator")
        if op in ("in", "not in"):
            return (a in b) == (op == "in")
        if left in ("python_version", "python_full_version", "implementation_version"):
            return satisfies(a, op + b)
        require(op in ("==", "!="), "unsupported string marker comparison")
        return (a == b) == (op == "==")

    def conjunction(depth):
        result = atom(depth)
        while i < len(tokens) and tokens[i] == "and":
            pop()
            other = atom(depth)
            result = result and other
        return result

    def disjunction(depth):
        result = conjunction(depth)
        while i < len(tokens) and tokens[i] == "or":
            pop()
            other = conjunction(depth)
            result = result or other
        return result

    result = disjunction(0)
    require(i == len(tokens), "trailing marker tokens")
    return result


def requirement(raw):
    require(len(raw) <= 4096 and raw.isascii(), "requirement budget")
    main, sep, condition = raw.partition(";")
    m = re.fullmatch(r"\s*(" + IDENT + r")\s*(.*?)\s*", main)
    require(m is not None, "invalid requirement")
    name, specs = canonical(m[1]), m[2]
    if specs.startswith("(") and specs.endswith(")"):
        specs = specs[1:-1]
    # Validate even inactive requirements; extras, URLs and unsupported
    # prereleases/postreleases fail closed rather than silently disappearing.
    satisfies("0", specs)
    active = marker(condition) if sep else True
    return name, specs, active


def read_headers(data):
    require(b"\0" not in data, "NUL in metadata")
    msg = BytesParser(policy=strict).parsebytes(data)
    require(not msg.defects and not msg.is_multipart(), "malformed metadata")
    return msg


def one(msg, key):
    vals = msg.get_all(key, [])
    require(len(vals) == 1, "missing or duplicate " + key)
    return str(vals[0])


def central_budget(f, size):
    # Inspect EOCD before constructing ZipFile (which allocates central directory).
    f.seek(max(0, size-65557))
    tail = f.read(65557)
    off = tail.rfind(b"PK\x05\x06")
    require(off >= 0 and len(tail)-off >= 22, "missing ZIP EOCD")
    require(off < 20 or tail[off-20:off-16] != b"PK\x06\x07", "ZIP64 unsupported")
    disk, cd_disk, disk_count, count, length, start, comment = struct.unpack_from("<4H2LH", tail, off+4)
    require(disk == cd_disk == 0 and disk_count == count and
            0 < count <= MAX_ENTRIES and 0 < length <= MAX_CENTRAL and
            off+22+comment == len(tail) and start+length == size-len(tail)+off,
            "ZIP central directory budget/layout")
    return count, length


def wheel_metadata(path, row, budget):
    before = n.regular(path)
    require(before.st_size == row["size"], "wheel size mismatch")
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as f:
        require(n.identity(before) == n.identity(os.fstat(f.fileno())), "wheel changed")
        h = hashlib.sha256()
        remaining = row["size"]
        while remaining:
            chunk = f.read(min(remaining, 1024**2))
            require(bool(chunk), "short wheel")
            h.update(chunk)
            remaining -= len(chunk)
        require(not f.read(1) and h.hexdigest() == row["sha256"], "wheel digest mismatch")
        count, length = central_budget(f, row["size"])
        budget["central_bytes"] += length
        require(budget["central_bytes"] <= 32*1024**2, "aggregate central directory budget")
        with zipfile.ZipFile(f) as z:
            infos = z.infolist()
            require(len(infos) == count, "ZIP entry count mismatch")
            seen = set()
            dist = row["name"] + "-" + row["version"] + ".dist-info/"
            keys = {dist+"METADATA", dist+"WHEEL"}
            found = {}
            for entry in infos:
                name = entry.orig_filename
                require(name == entry.filename and name.isascii() and
                        len(name) <= 1024 and all(32 <= ord(c) < 127 for c in name) and
                        "\\" not in name and ":" not in name and
                        all(p not in ("", ".", "..") for p in name.rstrip("/").split("/")) and
                        name not in seen, "unsafe/duplicate ZIP member")
                seen.add(name)
                mode = (entry.external_attr >> 16) & 0o170000
                require(mode in (0, stat.S_IFREG, stat.S_IFDIR) and
                        not entry.flag_bits & 1, "unsafe ZIP member type/encryption")
                require(not (name.endswith("/METADATA") or name.endswith("/WHEEL")) or
                        name in keys, "unexpected distribution metadata")
                if name in keys:
                    require(0 < entry.file_size <= MAX_METADATA and
                            entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                            entry.compress_size <= MAX_METADATA and
                            entry.file_size <= max(4096, 200*entry.compress_size),
                            "metadata expansion budget")
                    budget["metadata_bytes"] += entry.file_size
                    require(budget["metadata_bytes"] <= MAX_EXPANSION, "aggregate metadata expansion budget")
                    with z.open(entry) as reader:
                        data = reader.read(entry.file_size+1)
                    require(len(data) == entry.file_size, "metadata size mismatch")
                    found[name] = data
            require(set(found) == keys, "missing wheel metadata")
        require(n.identity(before) == n.identity(os.fstat(f.fileno())) ==
                n.identity(n.regular(path)), "wheel changed")
    meta, wheel = (read_headers(found[dist+x]) for x in ("METADATA", "WHEEL"))
    require(canonical(one(meta, "Name")) == row["name"] and
            one(meta, "Version") == row["version"], "metadata identity mismatch")
    require(one(meta, "Metadata-Version") in ("1.2", "2.1", "2.2", "2.3", "2.4"),
            "unsupported metadata version")
    require(one(wheel, "Wheel-Version") == "1.0", "unsupported wheel version")
    tagtext = row["filename"][:-4].rsplit("-", 3)[-3:]
    expected_tags = {p+"-"+a+"-"+t for p in tagtext[0].split(".")
                     for a in tagtext[1].split(".") for t in tagtext[2].split(".")}
    declared = [str(x) for x in wheel.get_all("Tag", [])]
    require(len(declared) == len(set(declared)) and set(declared) == expected_tags,
            "wheel tag mismatch")
    pure = one(wheel, "Root-Is-Purelib")
    require(pure in ("true", "false") and
            (pure == "true") == (tagtext[1] == "none" and tagtext[2] == "any"),
            "wheel purity mismatch")
    python = meta.get_all("Requires-Python", [])
    require(len(python) <= 1 and (not python or satisfies(ENV["python_full_version"], str(python[0]))),
            "Requires-Python incompatible")
    requires = [str(x) for x in meta.get_all("Requires-Dist", [])]
    budget["requirements"] += len(requires)
    require(budget["requirements"] <= MAX_REQUIREMENTS, "requirement count budget")
    return requires, {x: hashlib.sha256(data).hexdigest() for x, data in found.items()}


def closure(root: Path, expected_lock_sha256: str) -> dict:
    report = dict(target="linux-x86_64-cp312-glibc2.39", environment=dict(ENV),
                  dependency_closure_verified=False, wheel_identity_verified=False,
                  installed=False, import_abi_verified=False, install_admitted=False,
                  formal_offline_gate=False, formal_quality_gate=False,
                  parser="conservative-stdlib-subset-v1", rows=[],
                  budget=dict(archive_bytes=0, central_bytes=0, metadata_bytes=0, requirements=0),
                  limits=dict(archive_bytes=MAX_ARCHIVE_BYTES, central_bytes=32*1024**2,
                              metadata_bytes=MAX_EXPANSION, requirements=MAX_REQUIREMENTS))
    try:
        root = Path(root)
        n.directory(root)
        require(isinstance(expected_lock_sha256, str) and n.HEX.fullmatch(expected_lock_sha256),
                "external lock SHA-256 required")
        lock = root/"wheelhouse.lock.json"
        st = n.regular(lock)
        require(0 < st.st_size <= 65536, "lock budget")
        actual, raw = n.digest(lock, st.st_size, capture=True)
        require(actual == expected_lock_sha256, "lock SHA mismatch")
        doc = json.loads(raw, object_pairs_hook=n.unique, parse_constant=n.no_constant)
        require(isinstance(doc, dict) and set(doc) == {"schema", "target", "wheels"} and
                type(doc["schema"]) is int and doc["schema"] == 1 and
                doc["target"] == "linux-x86_64-cp312", "invalid lock")
        rows = doc["wheels"]
        require(isinstance(rows, list) and 0 < len(rows) <= len(n.ALLOWED), "wheel count")
        names = {}
        filenames = set()
        for row in rows:
            require(isinstance(row, dict) and set(row) == {"name","version","filename","sha256","size"},
                    "invalid wheel row")
            name, v, f, h, size = (row[k] for k in ("name","version","filename","sha256","size"))
            require(all(isinstance(x,str) for x in (name,v,f,h)) and name in n.ALLOWED and
                    name not in names and f not in filenames and n.HEX.fullmatch(h) and
                    type(size) is int and 0 < size <= 2**30, "invalid lock identity")
            version(v)
            native = r"(?:linux_x86_64|manylinux_2_(?:1[7-9]|2[0-9]|3[0-9])_x86_64|manylinux2014_x86_64)(?:\.manylinux2014_x86_64)?"
            tags = r"(?:py(?:3|2\.py3|3\.py3)-none-any|cp312-cp312-"+native+r"|cp3(?:8|9|10|11|12)-abi3-"+native+")"
            require(re.fullmatch(re.escape(name+"-"+v+"-")+tags+r"\.whl", f), "N wheel filename refused")
            require(name != "torch" or (v.endswith("+cpu") and f.startswith(name+"-"+v+"-cp312-cp312-")), "CPU torch required")
            names[name] = row
            filenames.add(f)
            report["budget"]["archive_bytes"] += size
        require(n.REQUIRED <= set(names), "required lock incomplete")
        require(report["budget"]["archive_bytes"] <= MAX_ARCHIVE_BYTES, "aggregate archive budget")
        wheels = root/"wheelhouse"
        n.directory(wheels)
        census = set()
        for p in wheels.iterdir():
            require(p.name in filenames and len(census) < len(filenames), "wheelhouse census mismatch")
            census.add(p.name)
        require(census == filenames, "wheelhouse census mismatch")
        report["lock_sha256"] = actual
        for name, row in sorted(names.items()):
            requires, hashes = wheel_metadata(wheels/row["filename"], row, report["budget"])
            edges = []
            for raw in requires:
                dep, spec, active = requirement(raw)
                locked = names.get(dep)
                matched = bool(locked and satisfies(locked["version"], spec))
                edges.append(dict(requirement=raw, name=dep, specifier=spec, active=active,
                                  locked_version=locked["version"] if locked else None, satisfied=matched))
            report["rows"].append(dict(row, metadata_sha256=hashes, requirements=edges))
        require(n.digest(lock, st.st_size) == expected_lock_sha256, "lock changed")
        report["wheel_identity_verified"] = True
        require(all(e["satisfied"] for r in report["rows"] for e in r["requirements"] if e["active"]),
                "active dependency missing or version incompatible")
        report["dependency_closure_verified"] = True
    except (OSError, ValueError, TypeError, OverflowError, RecursionError,
            zipfile.BadZipFile, RuntimeError, struct.error, UnicodeError, MessageError) as exc:
        report["blocker"] = str(exc)[:240]
    return report


class Tests(unittest.TestCase):
    def test_versions_and_markers(self):
        self.assertTrue(satisfies("2.7.0+cpu", "==2.7.0,>=2.0"))
        self.assertFalse(satisfies("2.7.0+cpu", ">2.7.0"))
        self.assertTrue(satisfies("1.4.9", "~=1.4.0,!=1.4.8"))
        self.assertFalse(satisfies("1.5", "~=1.4.0"))
        self.assertTrue(marker("python_version >= '3.12' and (sys_platform == 'linux' or extra == 'x')"))
        self.assertFalse(marker("extra == 'test'"))
        for expr in ("x == 'y'", "extra == '' or unknown == 'x'"):
            with self.assertRaises(ValueError):
                marker(expr)
        for req in ("foo[bar]", "foo @ https://example.test/x", "foo>=1.0rc1"):
            with self.assertRaises(ValueError):
                requirement(req)

    def test_wheelhouse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"wheelhouse").mkdir()
            def fixture(req="", wrong_tag=False):
                rows = []
                for name in sorted(n.REQUIRED):
                    v = "2.7.0+cpu" if name == "torch" else "1.0"
                    tag = "cp312-cp312-linux_x86_64" if name == "torch" else "py3-none-any"
                    f = name+"-"+v+"-"+tag+".whl"
                    path = root/"wheelhouse"/f
                    prefix = name+"-"+v+".dist-info/"
                    with zipfile.ZipFile(path, "w") as z:
                        z.writestr(prefix+"METADATA", "Metadata-Version: 2.1\nName: "+name+"\nVersion: "+v+
                                   "\nRequires-Python: >=3.12\n"+(req if name == "torch" else "")+"\n")
                        z.writestr(prefix+"WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: "+
                                   ("false" if name == "torch" else "true")+"\nTag: "+
                                   ("py2-none-any" if wrong_tag and name == "torch" else tag)+"\n\n")
                    data = path.read_bytes()
                    rows.append(dict(name=name, version=v, filename=f, sha256=hashlib.sha256(data).hexdigest(), size=len(data)))
                raw = json.dumps(dict(schema=1,target="linux-x86_64-cp312",wheels=rows)).encode()
                (root/"wheelhouse.lock.json").write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()
            pin = fixture("Requires-Dist: numpy>=1; python_version >= '3.12'\nRequires-Dist: missing; extra == 'test'\n")
            good = closure(root,pin)
            self.assertTrue(good["dependency_closure_verified"], good)
            self.assertFalse(good["install_admitted"])
            self.assertEqual(len(good["rows"]),len(n.REQUIRED))
            self.assertFalse(closure(root,"0"*64)["dependency_closure_verified"])
            for req in ("Requires-Dist: missing\n", "Requires-Dist: numpy>=2\n",
                        "Requires-Dist: numpy[foo]\n"):
                self.assertFalse(closure(root,fixture(req))["dependency_closure_verified"])
            self.assertFalse(closure(root,fixture(wrong_tag=True))["dependency_closure_verified"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=n.ROOT)
    p.add_argument("--lock-sha256")
    args = p.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    report = closure(args.root, args.lock_sha256)
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["dependency_closure_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
