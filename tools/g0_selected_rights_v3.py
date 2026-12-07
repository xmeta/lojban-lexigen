"""ADR 0003 selected-asset rights assessment, not operational authority.

The caller must establish the trust of the review pin independently (e.g. a
reviewed repository revision). A matching digest is identity, not authenticity.
Legacy receipts remain unchanged. This module never reads assets or executes.
"""
import hashlib
import json
import re

OPERATIONS = ("fetch", "inspect", "execute", "modify", "redistribute")
KINDS = ("wheel", "model", "dictionary", "native")
LIMIT = 2 * 1024 * 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None and value != "0" * 64


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate key")
        result[key] = value
    return result


def reject(_):
    raise ValueError("nonfinite JSON")


def parse(raw, expected):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT and pin(expected) and digest(raw) == expected,
            "review byte pin")
    return json.loads(raw.decode("utf8"), object_pairs_hook=unique, parse_constant=reject)


def keys(value, expected):
    require(type(value) is dict and set(value) == set(expected.split()), "schema")


def nonempty(value):
    return type(value) is str and bool(value.strip()) and len(value) <= 4096


def identity(value):
    fields = "id kind version source_url filename sha256"
    # Non-LFS model files are pinned by the Git blob of their actual content,
    # not by the SHA256 of an LFS pointer. Do not invent a payload SHA256.
    git_identity = type(value) is dict and "git_blob_sha1" in value
    keys(value, fields + (" git_blob_sha1" if git_identity else ""))
    if git_identity:
        require(value["kind"] == "model" and value["sha256"] is None
                and type(value["git_blob_sha1"]) is str
                and re.fullmatch(r"[0-9a-f]{40}", value["git_blob_sha1"]) is not None
                and value["git_blob_sha1"] != "0" * 40, "Git model blob identity")
    else:
        require(pin(value["sha256"]), "asset SHA256")
    require(all(nonempty(value[k]) for k in ("id", "version", "filename", "source_url"))
            and value["kind"] in KINDS
            and value["source_url"].startswith("https://")
            and "/" not in value["filename"] and "\\" not in value["filename"]
            and value["filename"] not in (".", ".."), "asset identity")
    return value["id"]


def validate_operation(*, review_bytes, review_sha256, operation, expected_assets):
    """Evaluate rights only, for an independently chosen exact asset census.

    The review is an assessment by the project, not a rights-holder receipt.
    Source texts and applicability/condition conclusions must be reviewed
    outside this validator. Actual asset verification and operator consent
    are separate preconditions enforced by the operational caller.
    """
    require(operation in OPERATIONS, "operation")
    require(type(expected_assets) is list and bool(expected_assets), "selected asset census")
    expected = {}
    for asset in expected_assets:
        aid = identity(asset)
        require(aid not in expected, "duplicate selected asset")
        expected[aid] = asset
    doc = parse(review_bytes, review_sha256)
    keys(doc, "schema evidence_kind assets")
    require(type(doc["schema"]) is int and doc["schema"] == 3
            and doc["evidence_kind"] in ("synthetic", "reviewed-public-license"), "review schema")
    require(type(doc["assets"]) is list, "assets")
    seen = set()
    blockers = []
    for row in doc["assets"]:
        keys(row, "identity license applicability basis decisions")
        aid = identity(row["identity"])
        require(aid in expected and aid not in seen and row["identity"] == expected[aid], "selected identity")
        seen.add(aid)
        require(row["applicability"] in ("established", "unknown", "not-applicable"), "applicability")
        require(row["license"] is None or nonempty(row["license"]), "license")
        require(type(row["basis"]) is list, "basis")
        basis = set()
        for source in row["basis"]:
            keys(source, "url sha256")
            require(nonempty(source["url"]) and source["url"].startswith("https://")
                    and pin(source["sha256"]) and source["url"] not in basis, "license evidence")
            basis.add(source["url"])
        keys(row["decisions"], " ".join(OPERATIONS))
        for op, decision in row["decisions"].items():
            keys(decision, "status conditions")
            require(decision["status"] in ("allow", "deny", "unknown"), "decision")
            require(type(decision["conditions"]) is list
                    and all(nonempty(x) for x in decision["conditions"]), "conditions")
            if decision["status"] == "allow":
                require(row["applicability"] == "established" and nonempty(row["license"])
                        and bool(basis) and bool(decision["conditions"]), "unsupported allowance")
        if row["decisions"][operation]["status"] != "allow":
            blockers.append(aid)
    require(seen == set(expected), "missing selected asset")
    return {
        "operation": operation,
        "selected_asset_count": len(expected),
        "review_sha256": review_sha256,
        "rights_assessment_allows": not blockers,
        "blocked_assets": sorted(blockers),
        "evidence_kind": doc["evidence_kind"],
        "review_authenticity_verified": False,
        "artifact_bytes_verified": False,
        "operational_authorized": False,
        "redistribution_authorized": False,
        "formal_g0_accepted": False,
        "freeze_allowed": False,
    }
