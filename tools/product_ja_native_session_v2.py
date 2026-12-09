"""Synthetic native session with explicit full-census nonexact review.

The Rust decision helper has no database access. The existing v1 session
retains ownership of native operations, rights checks, and separate consent.
This version is available only to the explicit CI synthetic harness; it
does not open a real dictionary, user database, or production route.
"""
import hashlib
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
V1_PIN = "18a9f86506ebb1c05d3b4e46dd5464785e6e348532d23c9dbd8c6961cb4d73e8"
RANK_PIN = "870a307028e3d0b8ce38283512333c90dff367dd35f5d4892b080a80623607aa"
path = ROOT / "tools/product_ja_native_session_v1.py"
raw = path.read_bytes()
if hashlib.sha256(raw).hexdigest() != V1_PIN:
    raise ValueError("v1 session source pin")
V1 = {"__name__": "_native_session_v1", "__file__": str(path)}
exec(compile(raw, str(path), "exec", dont_inherit=True), V1)
require, FLAGS = V1["require"], V1["FLAGS"]
_original_loader = V1["load_fixed"]


def load_fixed(name, expected=None):
    # Pin the ranker before its first execution inside the parent constructor.
    if name == "product_ja_search_v2.py":
        require(expected in (None, RANK_PIN), "ranker pin mismatch")
        expected = RANK_PIN
    return _original_loader(name, expected)


V1["load_fixed"] = load_fixed
EVIDENCE = {"exact_word": "word", "exact_gloss": "gloss", "normalized_exact": "normalized",
            "contiguous_phrase": "other", "content_anchor": "other", "bounded_inflection": "other",
            "kana_phrase": "other", "weak_or_absent": "other", "legacy_non_japanese": "other"}


def decision_packet(session_id, view_sha, db_sha, view, dismissed):
    require(type(dismissed) is list and len(dismissed) <= 20
            and all(type(x) is str and len(x) == 67 and x.startswith("j2-")
                    and all(c in "0123456789abcdef" for c in x[3:]) for x in dismissed),
            "explicit candidate ID list required")
    require(type(view["candidate_scan_complete"]) is bool
            and type(view["matching_rows"]) is int and 0 <= view["matching_rows"] <= 100000
            and type(view["candidates"]) is list and len(view["candidates"]) <= 20
            and view["returned_rows"] == len(view["candidates"])
            and view["omitted_rows"] == view["matching_rows"] - len(view["candidates"]),
            "invalid review census")
    fields = [session_id, view_sha, db_sha, str(int(view["candidate_scan_complete"])),
              str(view["matching_rows"]), str(len(view["candidates"]))]
    for item in view["candidates"]:
        ident, evidence = item["candidate_id"], item["evidence"]
        require(type(ident) is str and len(ident) == 67 and ident.startswith("j2-")
                and all(c in "0123456789abcdef" for c in ident[3:]) and evidence in EVIDENCE,
                "unknown candidate evidence")
        fields.extend((EVIDENCE[evidence], ident))
    fields.extend(dismissed)
    return (" ".join(fields) + "\n").encode("ascii")


class Session(V1["Session"]):
    def __init__(self, binary, *, test_harness, review_gate, ci_test=False):
        require(ci_test is True and test_harness is not None, "CI-only reviewed synthetic session")
        super().__init__(binary, test_harness=test_harness, ci_test=True)
        supplied = Path(review_gate)
        self.gate = supplied.resolve(strict=True)
        require(not supplied.is_symlink() and self.gate.parent == ROOT / "target/debug"
                and self.gate.name in ("lexigen_review_gate_fixture", "lexigen_review_gate_fixture.exe")
                and self.gate not in (self.binary, self.harness), "CI review gate path")
        self.gate_pin = V1["regular_hash"](self.gate)
        self._review_sequence = 0
        self._review_token = None
        self._active_snapshot = None

    def _reset(self):
        self._review_token = None
        super()._reset()

    def search(self, query):
        self._assert_current()
        snapshot = self._native("operation-snapshot", self.db)["snapshot_sha256"]
        out = super().search(query)
        require(self._native("operation-snapshot", self.db)["snapshot_sha256"] == snapshot,
                "native snapshot changed during search")
        self._assert_current()
        self.view = dict(out["view"], native_operation_snapshot_sha256=snapshot)
        out = dict(view=self.view, view_sha256=self._digest(self.view))
        self._review_sequence += 1
        self._review_token = self._digest(dict(session=self._session_id,
            sequence=self._review_sequence, view=out["view_sha256"], db=self.db_pin))
        return dict(out, review_token=self._review_token)

    def select(self, candidate_id, view_sha256):
        self._review_token = None
        return super().select(candidate_id, view_sha256)

    def compose(self, roots, view_sha256):
        raise ValueError("use explicit compose-reviewed command")

    def compose_reviewed(self, roots, view_sha256, review_token, dismissed_ids):
        # Consume before validation; stale, partial, replayed or rejected
        # requests cannot reuse this review. Do not alter the actual view.
        token, self._review_token = self._review_token, None
        self.chosen = self.generated = self.pending = None
        self._assert_current()
        require(token is not None and review_token == token and self.view is not None
                and self._digest(self.view) == view_sha256, "stale review")
        require(type(roots) is list and 2 <= len(roots) <= 6
                and all(x in ("melbi", "nanmu", "namcu") for x in roots), "unknown synthetic root")
        self._admit("inspect")
        packet = decision_packet(self._session_id, view_sha256, self.db_pin, self.view, dismissed_ids)
        require(V1["regular_hash"](self.gate) == self.gate_pin, "review gate changed")
        result = subprocess.run([str(self.gate)], input=packet, cwd=self.root,
                                capture_output=True, timeout=10)
        require(result.returncode == 0 and not result.stderr
                and result.stdout in (b"NO_HITS\n", b"ALL_NONEXACT_DISMISSED\n",
                                      b"NO_HITS\r\n", b"ALL_NONEXACT_DISMISSED\r\n")
                and V1["regular_hash"](self.gate) == self.gate_pin, "Rust review decision rejected")
        self._assert_current()
        # The native test bridge independently checks that every actual FTS
        # hit (including a possible 21st hit) is among these reviewed rows.
        reviewed = [item["row"] for item in self.view["candidates"]]
        out = self._morph("compose-reviewed-multi", self.db, self.g, self.rf,
                          self.view["query"], self._canonical(reviewed).decode("utf-8"),
                          self.view["native_operation_snapshot_sha256"], *roots)
        require(out["outcome"] == "proposed" and out["approval_status"] == "unapproved"
                and bool(out["candidates"]), "no proposed candidates")
        for c in out["candidates"]:
            require(c["components"] == roots and self._morph("decompose-multi", self.g, self.rf,
                    c["word"])["candidates"] == [c], "synthetic morphology mismatch")
        self._assert_current()
        # Bind the accepted review to the generated set. v1 prepare/confirm
        # continues to require independent, one-use operation consent.
        self.generated = dict(view_sha256=view_sha256, candidates=out["candidates"],
            review_token=token, dismissed_ids=sorted(dismissed_ids),
            review_decision=result.stdout.decode("ascii").strip())
        return dict(generated=self.generated, generated_sha256=self._digest(self.generated),
                    approval_status="unapproved", **FLAGS)

    def _prepare(self, action, payload):
        self.pending = None
        require(self.view is not None, "search first")
        snapshot = self.view["native_operation_snapshot_sha256"]
        require(self._native("operation-snapshot", self.db)["snapshot_sha256"] == snapshot,
                "native snapshot changed before prepare")
        payload = dict(payload, native_operation_snapshot_sha256=snapshot)
        if action == "adopt":
            require(self.generated is not None, "reviewed generation required")
            payload = dict(payload, reviewed_generation_sha256=self._digest(self.generated))
        return super()._prepare(action, payload)

    def confirm(self, operation_sha256, confirmation):
        try:
            if self.pending is not None:
                payload = self.pending["payload"]
                require(self.view is not None and payload["native_operation_snapshot_sha256"] ==
                        self.view["native_operation_snapshot_sha256"], "operation snapshot changed")
                if self.pending["action"] == "adopt":
                    require(self.generated is not None and
                            payload["reviewed_generation_sha256"] == self._digest(self.generated),
                            "reviewed generation changed")
                self._active_snapshot = payload["native_operation_snapshot_sha256"]
            return super().confirm(operation_sha256, confirmation)
        except BaseException:
            self._reset()
            raise
        finally:
            self._active_snapshot = None

    def _native(self, *args):
        if args[0] in ("edit-approved", "revoke-approved"):
            require(self._active_snapshot is not None, "native mutation requires active consent")
            return super()._morph(args[0] + "-at-snapshot", *args[1:-1], self._active_snapshot, args[-1])
        return super()._native(*args)

    def _morph(self, *args):
        if args[0] == "approve-multi":
            require(self._active_snapshot is not None, "native adoption requires active consent")
            return super()._morph("approve-multi-at-snapshot", *args[1:7], self._active_snapshot, *args[7:])
        return super()._morph(*args)

    def _dispatch(self, request):
        if type(request) is dict and request.get("op") == "compose-reviewed":
            require(set(request) == {"op", "roots", "view_sha256", "review_token", "dismissed_ids"},
                    "closed reviewed command")
            return self.compose_reviewed(**{k: v for k, v in request.items() if k != "op"})
        # Selection/new search/cancel and every failed command reset the
        # review. Preparing or confirming any operation also retires it.
        if type(request) is dict and request.get("op") in ("prepare-adopt", "prepare-edit", "prepare-revoke", "confirm"):
            self._review_token = None
        return super()._dispatch(request)
