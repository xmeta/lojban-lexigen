#!/usr/bin/env python3
"""Verify the fixed recorded public release-history delta, not upstream code.

Offline verification of these recorded claims is not a repeat of the publisher
text retrieval or a proof of a historical Git revision or wheel contents.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
DELTA = "docs/evidence/g0-cpython16-historical-ref-evidence-20261206.json"
BASELINE = "docs/evidence/g0-source-rights-supplement-20261206.json"
PINS = {
    DELTA: ("5d3518b94387fc2f32535a2239e644f4d44651e6",
            "57423de03c24b09506fe9c9e26c136e77ccde66c6e82bb88a873491bb7e36d36"),
    BASELINE: ("7737e84e2653cd99af8a53fc10c86bd42aa4b520",
               "db5c4755f4e791353ecb9c8f3dc6bb572096e209c18d13ca6dd74897e5f0eccf"),
}
CANONICAL_DELTA = "36e695b7f2c92d29b8863ac922226ad8326b51577f228603523bfc82a306a861"
LIMIT = 2**20


def require(ok, why):
    if not ok:
        raise ValueError(why)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def reject(_):
    raise ValueError("nonfinite JSON")


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT, "metadata size/type")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=reject)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(raw, relative):
    require(relative in PINS, "unknown evidence path")
    value = decode(raw)
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    require((blob, sha(raw)) == PINS[relative], "fixed evidence byte pin")
    return value


def read_fixed(relative, root=ROOT):
    require(relative in PINS, "unknown evidence path")
    path = Path(root).resolve(strict=True) / relative
    require(path.resolve(strict=True) == path and path.is_file() and not path.is_symlink(),
            "fixed evidence path")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    return raw


def validate_document(delta, baseline_raw):
    require(type(delta) is dict, "delta object")
    canonical = json.dumps(delta, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode("utf-8")
    # Pins the complete nested schema, types and values, including all negative
    # claims, without permitting newly invented records or alternate refs.
    require(sha(canonical) == CANONICAL_DELTA, "fixed canonical delta pin")
    baseline = pinned(baseline_raw, BASELINE)
    historical = baseline["new_public_evidence"]["historical_cpython_cnri"]
    license_record = historical["official_final_license"]
    require(delta["baseline"]["final_license_handle"] == license_record["persistent_identifier"]
            and delta["baseline"]["final_license_sha256"] == license_record["sha256"]
            and delta["historical_release"]["final_release_date"] == historical["release_date"],
            "historical final license binding")
    require(license_record["source_revision_verified"] is False
            and historical["git_resolution"]["exact_final_tag_or_branch_resolved"] is False,
            "baseline historical revision promotion")
    require(delta["historical_git_revision"] is None
            and delta["historical_release"]["historical_vcs"] == "CVS"
            and delta["historical_release"]["current_release_registry_branch"] == ""
            and delta["historical_release"]["registry_reports_no_branch_or_tag"] is True,
            "historical/current ref distinction")
    return {"recorded_metadata_consistent": True,
            "recorded_public_text_pins": len(delta["publisher_sources"]["files"]),
            "recorded_exact_ref_404_observations": len(delta["bounded_current_ref_observations"]["refs"]),
            "publisher_text_retrieved_by_this_verifier": False,
            "historical_revision_verified": False,
            "regex_inherited_code_mapping_verified": False,
            "archive_notice_verified": False,
            "execution_authorized": False, "redistribution_authorized": False,
            "formal_g0_accepted": False}


def validate(delta_raw, baseline_raw):
    return validate_document(pinned(delta_raw, DELTA), baseline_raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.parse_args(argv)
    try:
        result = validate(read_fixed(DELTA), read_fixed(BASELINE))
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
        print("fixed historical ref evidence rejected: " + str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
