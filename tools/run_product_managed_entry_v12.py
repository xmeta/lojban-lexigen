"""ADR 0003 managed local-development dispatch; no production or SQLite grant."""
import hashlib
import json
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
ROUTES = {
    "runtime": ("native_runtime_selected_v3.py", "f55074506391de79e914c37e3b1801d41dca8510546aa4bc7806e9c866b38f81"),
    "dictionary": ("g0_selected_dictionary_v3.py", "59d1a4927b2f2aa9f27207f675a540a5652049784d093c6aa2cca0c0e1287496"),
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
