"""v2 authorization contract and isolated synthetic transaction service.

External trust assertions are validated as assertions, never as authenticated
identity, live authorization, or permission. The production path always
denies. Only a service-created synthetic sandbox may be mutated.
"""
import hashlib
import sys

_loader = getattr(__spec__, "loader", None)
if (__name__ == "__main__" or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        or type(_loader).__name__ != "CapturedSources" or _loader not in sys.meta_path
        or not isinstance(getattr(_loader, "sources", None), dict)
        or not {"product_v2_authorized_service", "product_v2_execution_boundary",
                "preflight_approval_trust_v2", "product_synthetic_transaction_v2"} <= _loader.sources.keys()):
    raise ImportError("use pinned v2 service launcher")

import product_v2_execution_boundary as boundary
import preflight_approval_trust_v2 as trust
import product_user_session_v2 as session
import product_synthetic_transaction_v2 as tx

BASE = "f749afc6ba5cea68fec8e1740ad8bebedb773c26"
SCOPE = "v2 operation authorization contract; production denied"
OPERATIONS = {"adopt", "edit", "revoke"}
REQUIRED_PRODUCTION_EVIDENCE = (
    "authenticated_independent_trust_anchor",
    "cryptographically_verified_operation_signature",
    "authenticated_subject_and_operation_permission",
    "trusted_live_clock_and_revocation",
    "durable_nonce_consumption_and_atomic_db",
    "actual_runtime_selection_and_source_integrity",
    "all_eight_g0_gates_accepted",
)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def assess(*, action_bytes, action_sha256, runtime_inputs, documents, external_pins):
    """Revalidate exact prior runtime, packet/approval and trust contracts.

    The caller's separately supplied pins are not authenticated by this API.
    The result is diagnostics, not a bearer capability or a mutation receipt.
    """
    a = boundary.action(action_bytes, action_sha256)
    require(a["mode"] == "prospective" and a["operation"] in OPERATIONS, "prospective mutation required")
    require(type(documents) is dict and type(external_pins) is dict
            and set(documents) == set(external_pins) == trust.NAMES, "trust document census")
    require(external_pins["packet"] == a["packet_sha256"]
            and external_pins["approval"] == a["approval_sha256"], "authorization action pins")
    # Copy the inputs, not a caller's mutable result; byte strings are immutable.
    docs, pins = dict(documents), dict(external_pins)
    checked = boundary.evaluate_prepared(action_bytes=action_bytes, action_sha256=action_sha256,
        runtime_inputs=runtime_inputs, packet_bytes=docs["packet"], approval_bytes=docs["approval"])
    asserted = trust.preflight(docs, pins)
    b = asserted["binding"]
    require(asserted["consistent_with_supplied_evidence"] is True
            and b["attempt"] == a["attempt"] and b["step"] == a["step"]
            and b["operation"] == a["operation"] and b["packet_sha256"] == a["packet_sha256"]
            and b["approval_sha256"] == a["approval_sha256"] and b["base_db_sha256"] == a["base_db_sha256"]
            and b["lineage"]["request_sha256"] == a["request_sha256"], "authorization operation binding")
    require(all(asserted[k] is False for k in ("operational","mutation_authorized",
        "user_identity_authenticated","signature_cryptographically_verified","trust_anchor_authenticated",
        "wall_clock_authenticated","revocation_live_verified","nonce_consumed","replay_prevention_enforced")),
        "external assertion authority promotion")
    require(all(checked[k] is False for k in ("execution_authorized","mutation_authorized",
        "operation_capability","formal_g0_accepted","user_identity_authenticated","live_freshness_verified")),
        "runtime authority promotion")
    require((a["evidence_kind"] == "synthetic") == (asserted["mode"] == "synthetic"),
            "runtime/trust evidence kind mismatch")
    context = trust.load_documents(docs,pins)["context"]
    return dict(scope=SCOPE,source_revision=BASE,action_sha256=action_sha256,
        runtime_input_binding_sha256=a["runtime_input_binding_sha256"],operation=a["operation"],
        binding=b,nonce=context["nonce"],evidence_kind=a["evidence_kind"],
        trust_metadata_consistent=True,approval_metadata_consistent=True,
        candidate_runtime_metadata_consistent=checked["runtime"]["joint_metadata_consistent"],
        required_production_evidence=list(REQUIRED_PRODUCTION_EVIDENCE),
        g0_blockers=checked["runtime"]["blockers"],external_trust_pins=pins,
        production_authorized=False,execution_authorized=False,mutation_authorized=False,
        user_identity_authenticated=False,signature_cryptographically_verified=False,
        live_authorization_verified=False,formal_g0_accepted=False,formal_gate=False,
        gold_set_count=0,freeze=False,freeze_allowed=False)


def require_production(**kwargs):
    assess(**kwargs)
    raise PermissionError("production authorization unavailable; G0 blocked")


def unpack_authorization(raw, expected):
    """Pinned outer bundle, independently specified inner and trust pins."""
    bundle=boundary.load(raw,expected)
    require(set(bundle)=={"request","trust_documents","trust_pins"},"authorization bundle schema")
    require(type(bundle["request"]) is dict and type(bundle["trust_documents"]) is dict
            and type(bundle["trust_pins"]) is dict and
            set(bundle["trust_documents"])==set(bundle["trust_pins"])==trust.NAMES,
            "authorization bundle census")
    request=boundary.canonical(bundle["request"])
    args=boundary.unpack(request,sha(request))
    return dict(args,documents={k:boundary.decode(v) for k,v in bundle["trust_documents"].items()},
                external_pins=bundle["trust_pins"])


def production_route(operation, raw, expected):
    """No production dispatch; a full authorization claim is required to assess."""
    require(type(operation) is str and operation in OPERATIONS,"unsupported mutation route")
    args=unpack_authorization(raw,expected)
    require(boundary.action(args["action_bytes"],args["action_sha256"])["operation"]==operation,
            "production route mismatch")
    require_production(**args)
    raise PermissionError("production dispatch unavailable")


def prepare_session(packet_bytes, packet_sha256, *, candidate_word=None, definition=None, sense_id=None):
    """Return a reviewed, planned session; explicit consent remains separate."""
    s = session.ReviewSession(packet_bytes, packet_sha256)
    display = s.display()
    proposal = s.plan(packet_bytes,candidate_word=candidate_word,definition=definition,sense_id=sense_id)
    return s,display,proposal


def command_for(checked, packet_bytes, approval_bytes):
    """Projection of the already validated v2 operation into synthetic DB schema."""
    b = checked["binding"]
    p = boundary.load(packet_bytes,b["packet_sha256"])
    a = boundary.load(approval_bytes,b["approval_sha256"])
    op = b["operation"]
    if op == "adopt":
        candidate = a["candidate"]
        word,definition,prior,revision = candidate["word"],a["definition"],None,0
    else:
        cur = p["current"]
        candidate = cur["evidence"]["candidate"]
        word,prior,revision = cur["word"],cur["definition"],cur["revision"]
        definition = p["new_definition"] if op == "edit" else prior
        require(candidate["word"] == word,"current candidate identity")
    return dict(schema=1,scope=tx.COMMAND_SCOPE,evidence_kind="synthetic",
        nonce=checked["nonce"],approval_sha256=b["approval_sha256"],packet_sha256=b["packet_sha256"],
        action_sha256=checked["action_sha256"],runtime_input_binding_sha256=checked["runtime_input_binding_sha256"],
        candidate_sha256=tx.candidate_digest(word,definition),
        selected_candidate_sha256=sha(trust.canonical(candidate)),sense_id=b["sense_id"],
        action=op,expected_revision=revision,expected_current_definition=prior,word=word,definition=definition)


def apply_synthetic(sandbox, *, prepared_session, action_bytes, action_sha256, runtime_inputs, documents, external_pins):
    """Only service-created disposable SQLite. No real path, external auth or callback.

    The synthetic permit is issued by the sandbox after actual metadata checks.
    It is not an authorization token that can be used against real DBs or routes.
    """
    require(type(sandbox) is tx.Sandbox, "synthetic sandbox required")
    docs,pins = dict(documents),dict(external_pins)
    # Exact fixed ReviewSession implementation from #97. Its process-local
    # state is not identity authentication and cannot grant production access.
    require(type(prepared_session) is session.ReviewSession and
            prepared_session.state == "approval_prepared" and
            prepared_session._raw == docs["packet"] and
            prepared_session._pin == pins["packet"] and
            prepared_session._approval == docs["approval"], "separately consented session required")
    checked = assess(action_bytes=action_bytes, action_sha256=action_sha256,
                     runtime_inputs=runtime_inputs, documents=docs,external_pins=pins)
    require(checked["evidence_kind"] == "synthetic"
            and checked["candidate_runtime_metadata_consistent"] is True,
            "synthetic evidence and complete candidate metadata required")
    command=command_for(checked,docs["packet"],docs["approval"])
    raw=tx.canonical(command);digest=tx.sha(raw)
    permit,permit_pin=sandbox.authorize(raw,digest)
    # No actual external identity or authority is being granted; the fresh
    # sandbox checks the permit and current revision within the transaction.
    result=sandbox.connect().apply(raw,digest,permit,permit_pin)
    return dict(scope=SCOPE,synthetic_transaction=result,authorization=checked,
                synthetic_fixture_operation=True,production_authorized=False,
                formal_g0_accepted=False,mutation_authorized=False)
