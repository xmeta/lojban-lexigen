"""ADR 0003 managed local-development dispatch; no production or SQLite grant."""
import sys
if __name__ == "__main__" and not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python -I -B -S")

import hashlib
import json
from pathlib import Path
import types

ROOT = Path(__file__).resolve().parents[1]
ROUTES = {
    "runtime": ("native_runtime_selected_v3.py", "8e01e334f999e30695bfc0e9e7ceac062e6487b3a208bde8c871d222ee6376dd"),
    "dictionary": ("g0_selected_dictionary_v3.py", "d59ad4cef7ef5fad8548761e8d7cc852d5d9191aeaf3976b3c3b2a54ca78a456"),
}


def dispatch(args):
    if not args or args[0] not in ROUTES:
        raise ValueError("closed local-development routes; no external dispatch or SQLite mutation")
    name, expected = ROUTES[args[0]]
    path = ROOT / "tools" / name
    if path.is_symlink() or path.resolve(strict=True) != path:
        raise ValueError("linked entry")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("entry source pin")
    m = types.ModuleType("_managed_selected")
    m.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), m.__dict__)
    prior = sys.argv
    try:
        sys.argv = [str(path), *args[1:]]
        m.main()
    finally:
        sys.argv = prior
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("entry changed")


def main():
    try:
        if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
            raise ValueError("use python -I -B -S")
        dispatch(sys.argv[1:])
        return 0
    except (ValueError, OSError, KeyError, TypeError):
        print(json.dumps(dict(status="REJECTED", production_authorized=False,
                             sqlite_mutation_authorized=False, formal_g0_accepted=False,
                             freeze_allowed=False), sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
