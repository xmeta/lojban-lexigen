"""Selected scope preflight for development; not a production authorization."""
import hashlib
import json
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
SELECTED = ROOT / "tools/g0_practical_selection_v3.py"
SELECTED_SHA = "41cd9490f7628b1619c4b5587fa4017b1630192ea723963f213925f0d225ae82"


def load():
    raw = SELECTED.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SELECTED_SHA:
        raise ValueError("selected policy source pin")
    m = types.ModuleType("_product_selected")
    m.__file__ = str(SELECTED)
    exec(compile(raw, str(SELECTED), "exec", dont_inherit=True), m.__dict__)
    return m


def preflight(profile, stage):
    m = load()
    f = m.preflight(profile, stage)
    return dict(schema=4, selected_preflight=f,
                selected_scope_only=True, rights_assessment_allows=f["rights_assessment_allows"],
                actual_installed_closure_verified=False,
                external_dispatch_authorized=False, production_authorized=False,
                sqlite_mutation_authorized=False, operator_approval_verified=False,
                formal_g0_accepted=False, freeze_allowed=False,
                next_step="separate operation acknowledgement and actual artifact checks"
                if f["rights_assessment_allows"] else "resolve selected rights/conditions first")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("profile")
    p.add_argument("stage")
    a = p.parse_args()
    print(json.dumps(preflight(a.profile, a.stage), sort_keys=True))
