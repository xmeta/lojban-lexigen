"""ADR 0003: one fixed public NumPy wheel for local reference self-tests.

The PEP 658 metadata is a public, artifact-specific license statement.
Its full bytes are pinned; the actual archive METADATA must match before
installation. No model, dictionary, other wheel or redistribution is allowed.
"""
import sys
if __name__ == "__main__" and not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python -I -B -S")

import argparse
import email
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import types
import urllib.request
import zipfile

# The operation runs with -I -B -S. Load the one local dependency from
# verified bytes, without inserting the script directory into sys.path.
_rights_path = Path(__file__).resolve().with_name("g0_selected_rights_v3.py")
_rights_raw = _rights_path.read_bytes()
if hashlib.sha256(_rights_raw).hexdigest() != "3156176a48abb52c48612f82e22ec17fe6970bd52781d5615e47467601bafae7":
    raise ValueError("selected rights source pin")
rights = types.ModuleType("_numpy_selected_rights")
rights.__file__ = str(_rights_path)
exec(compile(_rights_raw, str(_rights_path), "exec", dont_inherit=True), rights.__dict__)

FILENAME = "numpy-2.3.5-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl"
URL = "https://files.pythonhosted.org/packages/b6/23/2a1b231b8ff672b4c450dac27164a8b2ca7d9b7144f9c02d2396518352eb/" + FILENAME
SHA = "0d8163f43acde9a73c2a33605353a4f1bc4798745a8b1d73183b28e5b435ae28"
SIZE = 16606086
META_SHA = "6002f29765e5bc1a3be4a1b92ed56b64968a0fecba73e7f81cd536d0c40f4fa3"
META_SIZE = 62117
DIST = "numpy-2.3.5.dist-info/"
NOTICE_SHA = "2046a3130e50b11c01659b3a0d963e6ae0b7436ff8e89cbcfd9e87bc6112d595"
LIBRARIES = [
    "numpy.libs/libgfortran-040039e1-0352e75f.so.5.0.0",
    "numpy.libs/libquadmath-96973f99-934c22de.so.0.0.0",
    "numpy.libs/libscipy_openblas64_-fdde5778.so",
]
ASSET = dict(id="numpy", kind="wheel", version="2.3.5", source_url=URL,
             filename=FILENAME, sha256=SHA)
LICENSES = {
    "lapack-lite": "BSD-3-Clause", "dragon4": "MIT", "libdivide": "Zlib",
    "Meson": "Apache 2.0", "spin": "BSD-3", "tempita": "MIT",
    "OpenBLAS": "BSD-3-Clause", "LAPACK": "BSD-3-Clause-Open-MPI",
    "GCC runtime library": "GPL-3.0-or-later WITH GCC-exception-3.1",
    "libquadmath": "LGPL-2.1-or-later",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check_metadata(raw):
    require(len(raw) == META_SIZE and rights.digest(raw) == META_SHA, "NumPy metadata identity")
    msg = email.message_from_bytes(raw)
    for key, value in (("Name", "numpy"), ("Version", "2.3.5"), ("Requires-Python", ">=3.11")):
        require(msg.get_all(key) == [value], "NumPy metadata field: " + key)
    require(not msg.get_all("Requires-Dist") and not msg.get_all("Provides-Extra"), "unexpected Python dependency")
    licenses = msg.get_all("License")
    require(licenses is not None and len(licenses) == 1, "license text")
    license_text = licenses[0]
    require("Redistribution and use in source and binary forms" in license_text
            and "This binary distribution of NumPy also bundles" in license_text
            and "permission to run the unmodified Program" in license_text, "local-use license text")
    declarations = {}
    component = None
    for line in license_text.splitlines():
        line = line.strip()
        if line.startswith("Name: "):
            component = line[6:]
        elif line.startswith("License: "):
            require(component is not None and component not in declarations, "duplicate component license")
            declarations[component] = line[9:]
    require(declarations == LICENSES, "bundled license declarations")
    return declarations


def assessment(raw, operation):
    check_metadata(raw)
    # Project-local determination: BSD/MIT/Zlib and the identified bundled
    # GPL/LGPL terms permit unmodified private execution; no distribution,
    # endorsement or modification is proposed. Keep all notices intact.
    conditions = ["Unmodified private reference tests only; retain all notices; no redistribution or endorsement."]
    row = dict(identity=ASSET, license="NumPy BSD-3-Clause and declared bundled licenses",
               applicability="established", basis=[dict(url=URL + ".metadata", sha256=META_SHA)],
               decisions={op: dict(status="allow" if op in ("fetch", "inspect", "execute") else "unknown",
                                   conditions=conditions) for op in rights.OPERATIONS})
    raw_review = json.dumps(dict(schema=3, evidence_kind="reviewed-public-license", assets=[row]),
                            sort_keys=True).encode("utf8")
    result = rights.validate_operation(review_bytes=raw_review, review_sha256=rights.digest(raw_review),
                                       operation=operation, expected_assets=[ASSET])
    require(result["rights_assessment_allows"], "operation outside local-use assessment")
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected redirect")


def fetch(url, size):
    require((url, size) in ((URL, SIZE), (URL + ".metadata", META_SIZE)), "unselected fetch")
    with urllib.request.build_opener(NoRedirect()).open(url, timeout=30) as response:
        require(response.geturl() == url, "source identity")
        data = response.read(size + 1)
    require(len(data) == size, "source size")
    return data


def check_archive(path, raw_metadata):
    path = Path(path)
    require(path.name == FILENAME and path.is_file() and not path.is_symlink()
            and path.stat().st_size == SIZE, "wheel identity")
    with path.open("rb") as stream:
        raw = stream.read(SIZE + 1)
    require(len(raw) == SIZE and rights.digest(raw) == SHA, "wheel digest")
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = set()
        for item in archive.infolist():
            name = item.filename
            parts = PurePosixPath(name).parts
            require(bool(parts) and not name.startswith("/") and "\\" not in name
                    and ".." not in parts and name not in names
                    and not stat.S_ISLNK(item.external_attr >> 16), "unsafe wheel entry")
            names.add(name)
        info = archive.getinfo(DIST + "METADATA")
        require(info.file_size == META_SIZE and archive.read(info) == raw_metadata, "actual archive metadata")
        check_metadata(raw_metadata)
        libraries = sorted(n for n in names if n.startswith("numpy.libs/") and not n.endswith("/"))
        require(libraries == LIBRARIES, "unexpected bundled shared libraries")
        notices = {}
        for name in sorted(names):
            if name.startswith(DIST) and not name.endswith("/") and (
                    "license" in name.lower() or "notice" in name.lower()):
                info = archive.getinfo(name)
                require(0 < info.file_size <= 1024 * 1024, "notice size")
                notices[name] = rights.digest(archive.read(info))
        require(notices == {DIST + "LICENSE.txt": NOTICE_SHA}, "archive license notice identity")
        notice = archive.read(DIST + "LICENSE.txt").decode("utf8")
        require(" ".join(notice.split()) ==
                " ".join(email.message_from_bytes(raw_metadata)["License"].split()),
                "archive notice and public license text differ")
    return dict(filename=FILENAME, sha256=SHA, bytes=SIZE, metadata_sha256=META_SHA,
                actual_artifact_verified=True, actual_archive_metadata_verified=True,
                notice_sha256=notices, bundled_libraries=libraries, python_dependency_count=0,
                local_reference_only=True, redistribution_authorized=False,
                independent_crypto_verified=False, formal_g0_accepted=False, freeze_allowed=False)


def execute(action, directory):
    # ADR 0004 D0 applies to this fixed wheel only; the action is an
    # explicit local development operation, not a distribution grant.
    require(action in ("prepare", "verify"), "selected NumPy operation")
    folder = Path(directory).absolute()
    path = folder / FILENAME
    metadata_path = folder / (FILENAME + ".metadata")
    if action == "prepare":
        # Exclusive per-attempt directory; never overwrite or use cache.
        require(not folder.exists() and not folder.is_symlink(), "wheel directory exists")
        raw = fetch(URL + ".metadata", META_SIZE)
        assessment(raw, "fetch")
        folder.mkdir(mode=0o700, exist_ok=False)
        try:
            payload = fetch(URL, SIZE)
            require(rights.digest(payload) == SHA, "wheel digest")
            with path.open("xb") as stream:
                stream.write(payload)
            with metadata_path.open("xb") as stream:
                stream.write(raw)
            result = check_archive(path, raw)
        except BaseException:
            path.unlink(missing_ok=True)
            metadata_path.unlink(missing_ok=True)
            folder.rmdir()
            raise
    else:
        require(folder.is_dir() and not folder.is_symlink() and metadata_path.is_file()
                and not metadata_path.is_symlink() and metadata_path.stat().st_size == META_SIZE,
                "local metadata identity")
        raw = metadata_path.read_bytes()
        assessment(raw, "execute")
        result = check_archive(path, raw)
    return dict(result, operation=action, directory=str(folder),
                development_scope="ADR 0004 D0")


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python -I -B -S")
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("action", choices=("prepare", "verify"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    result = execute(args.action, args.directory)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
