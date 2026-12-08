"""Versioned D1 dispatch; adds a disposable native Japanese fixture session.

The ordinary entry cannot accept real dictionary/model/DB paths or a test
morphology harness. Existing selected runtime and dictionary routes retain
their v12 rights checks. No production or user SQLite authorization.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
V12_SHA = "5ce92d73271b141c1eb68eecbb86224a8aa460fc9b59fd45ca4ecf42492700f4"
LIMIT = 65536


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("use python -I -B -S")
    args = sys.argv[1:]
    if args and args[0] in ("runtime", "dictionary"):
        path = ROOT / "tools/run_product_managed_entry_v12.py"
        if hashlib.sha256(path.read_bytes()).hexdigest() != V12_SHA:
            raise SystemExit("REJECTED: prior entry pin")
        return subprocess.run([sys.executable, "-I", "-B", "-S", str(path), *args],
                              cwd=ROOT).returncode
    if len(args) != 3 or args[:2] != ["native-ja-fixture", "--binary"]:
        print(json.dumps(dict(status="REJECTED", production_authorized=False,
                              sqlite_mutation_authorized=False,
                              formal_g0_accepted=False, freeze_allowed=False)))
        return 2
    path = ROOT / "tools/product_ja_native_session_v1.py"
    ns = {"__name__": "_managed_native_ja", "__file__": str(path)}
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), ns)
    try:
        with ns["Session"](args[2]) as session:
            def emit(doc):
                sys.stdout.buffer.write(session._canonical(doc) + b"\n")
                sys.stdout.buffer.flush()
            emit(dict(status="ready", **ns["FLAGS"]))
            while True:
                raw = sys.stdin.buffer.readline(LIMIT + 1)
                if not raw:
                    break
                if len(raw) > LIMIT:
                    raise ValueError("command too large")
                try:
                    result = session.dispatch(session._json(raw))
                    emit(result)
                except (ValueError, KeyError, TypeError, UnicodeError, OSError, subprocess.SubprocessError):
                    session._reset()
                    emit(dict(status="REJECTED", **ns["FLAGS"]))
                    if session.closed:
                        return 2
        return 0
    except (ValueError, KeyError, TypeError, UnicodeError, OSError, subprocess.SubprocessError):
        print(json.dumps(dict(status="REJECTED", **ns["FLAGS"])))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
