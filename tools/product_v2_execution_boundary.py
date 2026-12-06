"""Prospective v2 execution denial and historical synthetic evidence binding.

Only the pinned launcher may import project modules for this entry point.
A successful metadata comparison is never a capability or authorization.
Historical quality evidence cannot establish prospective runtime admission.
"""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

# Ordinary execution/import must not import an unverified project module.
if (__name__ == "__main__" or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        or type(globals().get("__loader__")).__name__ != "CapturedSources"):
    raise RuntimeError("use the pinned v2 boundary launcher")
import product_runtime_admission_v2 as runtime

BASE = "82ad917bc333bdf61896d5aa47ee3baf7eb525ec"
SCOPE = "v2 product execution boundary; no operational authorization"
LIMIT = 4 * 2**20
OPERATIONS = {"resolve": "product_user_query_resolve_v2.py",
              "adopt": "product_user_adoption_v2.py",
              "edit": "product_user_lifecycle_v2.py",
              "revoke": "product_user_lifecycle_v2.py"}
FIELDS = set("schema scope source_revision mode evidence_kind operation attempt step runtime_role "
             "request_sha256 packet_sha256 approval_sha256 base_db_sha256 "
             "runtime_policy_sha256 runtime_input_binding_sha256 "
             "quality_bundle_sha256 offline_required".split())
RUNTIME_RAW = {"policy_bytes", "selection_bytes", "target_bytes", "receipt_bytes"}
RUNTIME_PINS = {"policy_sha256", "selection_sha256", "target_sha256", "receipt_sha256"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None and value != "0" * 64


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate key")
        out[k] = v
    return out


def load(raw, expected):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT and pin(expected) and sha(raw) == expected,
            "external byte pin")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    require(type(value) is dict and canonical(value) == raw, "canonical object")
    return value


def action(raw, expected):
    doc = load(raw, expected)
    require(set(doc) == FIELDS and type(doc["schema"]) is int and doc["schema"] == 1
            and doc["scope"] == SCOPE and doc["source_revision"] == BASE, "action schema")
    require(doc["mode"] in ("prospective", "historical-synthetic")
            and doc["evidence_kind"] in ("synthetic", "external-claim")
            and doc["offline_required"] is True and doc["runtime_role"] == "candidate-only", "action scope/offline/runtime role")
    op, step, n = doc["operation"], doc["step"], doc["attempt"]
    require(type(op) is str and op in OPERATIONS and type(n) is int and 1 <= n <= 999
            and type(step) is int and step in {"resolve": (-1,), "adopt": (0,),
                "edit": (1,), "revoke": (1, 2)}[op], "action operation/stage")
    require(all(pin(doc[k]) for k in ("request_sha256", "runtime_policy_sha256",
                                      "runtime_input_binding_sha256")), "action pins")
    fields = ("packet_sha256", "approval_sha256", "base_db_sha256")
    if op == "resolve":
        require(all(doc[k] is None for k in fields), "resolve cannot authorize mutation")
    else:
        require(all(pin(doc[k]) for k in fields), "mutation action pins")
    if doc["mode"] == "historical-synthetic":
        require(op != "resolve" and doc["evidence_kind"] == "synthetic"
                and pin(doc["quality_bundle_sha256"]), "historical synthetic scope")
    else:
        require(doc["quality_bundle_sha256"] is None, "historical quality cannot authorize prospective operation")
    return doc


def evaluate(*, action_bytes, action_sha256, runtime_inputs):
    """Compare exact prospective/historical action commitment and real runtime verifier."""
    a = action(action_bytes, action_sha256)
    require(runtime_inputs["policy_sha256"] == a["runtime_policy_sha256"], "action runtime policy")
    r = runtime.evaluate(**runtime_inputs)
    require(r["runtime_input_binding_sha256"] == a["runtime_input_binding_sha256"]
            and r["evidence_kind"] == a["evidence_kind"], "action runtime input binding")
    require(r["execution_authorized"] is False and r["operation_capability"] is False
            and r["formal_g0_accepted"] is False, "runtime authority promotion")
    return dict(scope=SCOPE, action_sha256=action_sha256, operation=a["operation"],
                entrypoint=OPERATIONS[a["operation"]], attempt=a["attempt"], step=a["step"],
                mode=a["mode"], runtime_input_binding_sha256=r["runtime_input_binding_sha256"],
                runtime=r, action_metadata_bound=True, action_packet_metadata_bound=False,
                historical_synthetic_quality_metadata_consistent=False, actual_runtime_use_verified=False,
                execution_authorized=False, mutation_authorized=False,
                operation_capability=False, formal_g0_accepted=False, formal_gate=False,
                gold_set_count=0, freeze=False, freeze_allowed=False)


def require_execution(**kwargs):
    """A denial-only operational boundary; no legacy entrypoint import or dispatch."""
    evaluate(**kwargs)
    raise PermissionError("G0 blocked: no operational execution or mutation capability")


def evaluate_prepared(*, action_bytes, action_sha256, runtime_inputs, packet_bytes, approval_bytes):
    """Check a prospective prepared approval against actual pure v2 validators.

    No identity, live freshness, DB state, or permission is established here.
    This is available only in the captured-source review/test path.
    """
    a = action(action_bytes, action_sha256)
    require(a["mode"] == "prospective" and a["operation"] != "resolve", "prepared mutation action")
    require(sha(packet_bytes) == a["packet_sha256"] and sha(approval_bytes) == a["approval_sha256"],
            "prepared packet/approval pin")
    import product_user_review_view_v2 as review
    import preflight_approval_trust_v2 as trust
    review.view(packet_bytes, a["packet_sha256"])
    p, approval = load(packet_bytes, a["packet_sha256"]), load(approval_bytes, a["approval_sha256"])
    b = trust.approval_binding(p, approval, a["packet_sha256"], a["approval_sha256"])
    require(b["attempt"] == a["attempt"] and b["step"] == a["step"]
            and b["operation"] == a["operation"] and b["base_db_sha256"] == a["base_db_sha256"]
            and p["pins"]["request_sha256"] == a["request_sha256"], "prepared action identity")
    result = evaluate(action_bytes=action_bytes, action_sha256=action_sha256, runtime_inputs=runtime_inputs)
    return dict(result, action_packet_metadata_bound=True, approval_metadata_consistent=True,
                user_identity_authenticated=False, live_freshness_verified=False)


def audit_historical(*, action_bytes, action_sha256, runtime_inputs,
                     n, step, chain_pins, trust_documents, trust_pins, quality_inputs):
    """Verify actual historical public synthetic chain, separate from runtime use."""
    a = action(action_bytes, action_sha256)
    require(a["mode"] == "historical-synthetic" and a["attempt"] == n and a["step"] == step,
            "historical action identity")
    result = evaluate(action_bytes=action_bytes, action_sha256=action_sha256,
                      runtime_inputs=runtime_inputs)
    require(result["runtime"]["joint_metadata_consistent"] is True, "historical candidate runtime metadata incomplete")
    require(a["quality_bundle_sha256"] == quality_inputs["quality_bundle_sha256"]
            and a["request_sha256"] == chain_pins["request_sha256"], "historical quality/request pin")
    prefix = "adoption" if step == 0 else "step" + str(step)
    require(a["packet_sha256"] == chain_pins[prefix + "_packet_sha256"]
            and a["approval_sha256"] == chain_pins[prefix + "_approval_sha256"], "historical stage pins")
    # Loaded only by the fixed-source launcher, never by the prospective gate.
    import verify_product_quality_chain_v2 as quality
    q = quality.verify(n, step, chain_pins, trust_documents, trust_pins, **quality_inputs)
    require(q["metadata_consistent"] is True and q["operational"] is False
            and q["mutation_authorized"] is False and q["formal_g0_accepted"] is False
            and q["formal_quality_verified"] is False, "historical quality authority")
    packet, _, _, pp, ap, _ = quality.trusted.read_stage(n, step, chain_pins)
    p = quality.trusted.raw.ls.strict_json(packet)
    stage_op = "adopt" if step == 0 else p["operation"]
    require(pp == a["packet_sha256"] and ap == a["approval_sha256"]
            and p["base_db_sha256"] == a["base_db_sha256"] and stage_op == a["operation"],
            "historical stage identity")
    require(sha(packet) == pp, "historical packet bytes")
    # Repeat actual validators after binding stage and runtime evidence.
    require(evaluate(action_bytes=action_bytes, action_sha256=action_sha256,
                     runtime_inputs=runtime_inputs) == result, "runtime evidence changed")
    require(quality.verify(n, step, chain_pins, trust_documents, trust_pins, **quality_inputs) == q,
            "historical quality changed")
    return dict(result, action_packet_metadata_bound=True, historical_synthetic_quality_metadata_consistent=True,
                quality=q, runtime_quality_relation="separately-bound-synthetic-evidence; not actual runtime use")


def decode(value):
    require(type(value) is str, "base64 type")
    raw = base64.b64decode(value, validate=True)
    require(0 < len(raw) <= LIMIT and base64.b64encode(raw).decode("ascii") == value, "canonical base64")
    return raw


def unpack(raw, expected):
    b = load(raw, expected)
    require(set(b) == {"action_bytes", "action_sha256", "runtime_inputs"}, "bundle schema")
    r = b["runtime_inputs"]
    require(type(r) is dict and set(r) == RUNTIME_RAW | RUNTIME_PINS | {"claim_bytes", "claim_pins"},
            "runtime input census")
    require(type(r["claim_bytes"]) is dict and 0 < len(r["claim_bytes"]) <= 23, "claim census")
    require(type(r["claim_pins"]) is dict and set(r["claim_pins"]) == set(r["claim_bytes"]), "claim pin census")
    inputs = {k: decode(v) if k in RUNTIME_RAW else v for k, v in r.items()}
    inputs["claim_bytes"] = {k: decode(v) for k, v in r["claim_bytes"].items()}
    return dict(action_bytes=decode(b["action_bytes"]), action_sha256=b["action_sha256"], runtime_inputs=inputs)


def cli(raw, expected):
    """No operational commands or arbitrary callback are accepted."""
    try:
        args = unpack(raw, expected)
        require(action(args["action_bytes"], args["action_sha256"])["mode"] == "prospective",
                "historical audit requires synthetic API")
        result = evaluate(**args)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    except (ValueError, TypeError, KeyError, AttributeError, OSError, OverflowError, RecursionError) as exc:
        print(json.dumps(dict(scope=SCOPE, execution_authorized=False, mutation_authorized=False,
                              operation_capability=False, formal_g0_accepted=False, error=type(exc).__name__)))
    return 2


def review_cli(packet_path, packet_pin, runtime_inputs):
    """Interactive local approval preparation, then explicit denial of execution.

    The caller supplies the initial independent packet and runtime pins once.
    Internal action hashes are locally constructed consistency references, not
    external authentication. No approval file is emitted or written.
    """
    import product_user_review_view_v2 as review
    import product_user_session_v2 as session
    try:
        r = runtime.evaluate(**runtime_inputs)
        raw = review.read_packet(packet_path)
        s = session.ReviewSession(raw, packet_pin)
        p = load(raw, packet_pin)
        print(s.display())
        if p["scope"] == review.ADOPT:
            selection = dict(candidate_word=input("採用候補の語: "),
                             definition=input("登録予定の語義: "),
                             sense_id=input("ローカル語義ID: "))
        else:
            selection = {}
        print(s.plan(review.read_packet(packet_path), **selection))
        confirmed = input("別途明示同意する場合のみ「同意」と入力: ") == "同意"
        prepared = s.consent(review.read_packet(packet_path), confirmed=confirmed)
        if prepared is None:
            print("承認拒否。変更なし。")
            return 2
        doc = dict(schema=1,scope=SCOPE,source_revision=BASE,mode="prospective",
            evidence_kind=r["evidence_kind"],runtime_role="candidate-only",operation=prepared["operation"],
            attempt=prepared["attempt"],step=prepared["step"],request_sha256=p["pins"]["request_sha256"],
            packet_sha256=packet_pin,approval_sha256=prepared["approval_sha256"],base_db_sha256=p["base_db_sha256"],
            runtime_policy_sha256=runtime_inputs["policy_sha256"],runtime_input_binding_sha256=r["runtime_input_binding_sha256"],
            quality_bundle_sha256=None,offline_required=True)
        b = canonical(doc)
        checked = evaluate_prepared(action_bytes=b,action_sha256=sha(b),runtime_inputs=runtime_inputs,
            packet_bytes=review.read_packet(packet_path),approval_bytes=prepared["approval_bytes"])
        require(checked["mutation_authorized"] is False and checked["execution_authorized"] is False,
                "unexpected authorization")
        print("承認文書の形式整合性を確認。G0未充足のため実行拒否。承認ファイル・DBは変更していません。")
    except (EOFError, KeyboardInterrupt, ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        print("入力・証拠の不一致または取消。変更なし。")
    return 2
