"""Pure policy for a future versioned nonexact-candidate dismissal route.

Not a runner, receipt authenticator, or adoption validator. The integration
caller must independently validate the admitted fresh baseline and replay,
external request/receipt pins and source/DB/morphology bindings. Never use
this module to authorize DB mutations or to upgrade historical v1 receipts.
"""
import hashlib
import json
import re

SCOPE = "current-Q explicit user query nonexact dismissal v2; no adoption"
FIELDS = {"scope", "request_sha256", "baseline_evidence_sha256",
          "baseline_request_sha256", "baseline_stdout_sha256", "mode",
          "dismissed_existing_ids", "ids", "relation", "definition"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    def constant(value):
        raise ValueError("nonfinite_json_number")

    require(type(raw) is bytes, "expected_bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=constant)


def hash_ok(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def text_ok(value):
    return isinstance(value, str) and bool(value.strip()) and "\0" not in value and len(value.encode("utf-8")) <= 4096


def census(rows):
    require(isinstance(rows, list), "candidate_census")
    result = {}
    for item in rows:
        require(isinstance(item, dict) and isinstance(item.get("id"), str)
                and bool(item["id"]) and item["id"] not in result
                and isinstance(item.get("row"), dict), "candidate_identity")
        row = item["row"]
        require(isinstance(row.get("word"), str) and bool(row["word"])
                and isinstance(row.get("gloss"), str), "candidate_row")
        result[item["id"]] = row
    return result


def prepare(selection_raw, *, reviewed_baseline_raw, fresh_baseline_raw,
            request_sha256, baseline_evidence_sha256, selection_sha256):
    """Return a non-adoptable decision draft from separately supplied bytes.

    External pins must come from the real parent verifier, not from this
    helper or from untrusted selection fields. Equality here binds the full
    baseline bytes; it does not prove the caller actually reran the CLI.
    """
    require(all(hash_ok(p) for p in (request_sha256, baseline_evidence_sha256,
                                    selection_sha256)), "external_pins")
    require(type(reviewed_baseline_raw) is bytes and type(fresh_baseline_raw) is bytes
            and reviewed_baseline_raw == fresh_baseline_raw, "fresh_baseline_changed")
    require(type(selection_raw) is bytes and digest(selection_raw) == selection_sha256,
            "selection_pin")
    selection = strict(selection_raw)
    require(isinstance(selection, dict) and set(selection) == FIELDS
            and canonical(selection) == selection_raw, "selection_schema")
    base = strict(fresh_baseline_raw)
    require(isinstance(base, dict) and isinstance(base.get("request"), dict)
            and isinstance(base.get("result"), dict), "baseline_shape")
    req, result = base["request"], base["result"]
    require(hash_ok(base.get("request_sha256")) and text_ok(req.get("query")), "baseline_request")
    require(base.get("index_status", "validated_index") == "validated_index", "fallback")
    require(result.get("outcome") == "ambiguous" and result.get("model_status") == "not_requested"
            and result.get("approval_status") == "unapproved" and result.get("new_candidates") == []
            and all(result.get(k) == "unknown" for k in ("semantic_status", "place_status", "syntax_status")),
            "nonneutral_baseline")
    require(selection["scope"] == SCOPE and selection["mode"] == "compose"
            and selection["request_sha256"] == request_sha256
            and selection["baseline_evidence_sha256"] == baseline_evidence_sha256
            and selection["baseline_request_sha256"] == base["request_sha256"]
            and selection["baseline_stdout_sha256"] == digest(fresh_baseline_raw), "stale_selection")
    existing = census(req.get("existing"))
    roots = census(req.get("roots"))
    require(bool(existing), "use_v1_for_empty_existing")
    require(not any(row["word"] == req["query"] or row["gloss"] == req["query"]
                    for row in existing.values()), "exact_existing_requires_review")
    evidence = result.get("existing_candidates")
    require(isinstance(evidence, list) and len(evidence) == len(existing)
            and all(isinstance(v, dict) and isinstance(v.get("candidate_id"), str)
                    and v["candidate_id"] in existing and v.get("row") == existing[v["candidate_id"]]
                    for v in evidence)
            and len({v["candidate_id"] for v in evidence}) == len(existing), "baseline_evidence_census")
    dismissed = selection["dismissed_existing_ids"]
    require(isinstance(dismissed, list) and all(isinstance(i, str) for i in dismissed)
            and len(dismissed) == len(existing) and set(dismissed) == set(existing), "dismissal_census")
    ids = selection["ids"]
    require(isinstance(ids, list) and 2 <= len(ids) <= 6
            and all(isinstance(i, str) and i in roots for i in ids), "component_ids")
    require(text_ok(selection["relation"]) and text_ok(selection["definition"]), "composition_text")
    return {"scope": SCOPE, "selection_sha256": selection_sha256,
            "request_sha256": request_sha256, "baseline_evidence_sha256": baseline_evidence_sha256,
            "baseline_stdout_sha256": digest(fresh_baseline_raw),
            "dismissed_existing_ids": list(dismissed), "approval_status": "unapproved",
            "adoption_eligible": False, "auto_published": False,
            "semantic_status": "unknown", "place_status": "unknown", "syntax_status": "unknown",
            "decision": {"request_sha256": base["request_sha256"], "selection": {
                "decision": "compose", "existing_ids": [], "component_ids": list(ids),
                "relation": selection["relation"], "definition": selection["definition"],
                "places": [], "examples": [],
                "uncertainty": "Explicit user selection; meaning, relation, places and syntax are not verified; not approval."}}}
