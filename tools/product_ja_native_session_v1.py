"""Managed D1 native lexical session on a disposable public synthetic corpus.

No caller database, real dictionary, model, wheel, or production dispatch.
The native CLI owns imports and actual SQLite lifecycle operations. The
existing CI-only morphology bridge supplies synthetic roots for composition.
The ordinary local command accepts only the prior fixed public-core binary
and cannot use the test-only morphology bridge. Explicit synthetic consent
is in-memory, subject-bound, one-use; it is not an actual user's approval.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED_BINARY_SHA = "62bb983087590f0870b34ed80a621c71904680ac17a6b0da56f56d3a42a7736a"
PUBLISHED_BINARY = (ROOT.parent / ".scratch-v01-offline-test-e9778238-prime"
                    / "target-repro-a/release/lexigen.exe")
V1_PIN = "81521a26e6edeb3419a3bcdf9e2612524b20a9c5c05960baf3f5dc9ac505856b"
RIGHTS_PIN = "3156176a48abb52c48612f82e22ec17fe6970bd52781d5615e47467601bafae7"
SOURCE = "public-ja-search-fixture-v2"
DRAFT = "public-ja-search-unreviewed-fixture-v2"
STATES = {SOURCE: "synthetic", DRAFT: "unreviewed_draft"}
FLAGS = dict(scope="disposable synthetic D1 native session",
             actual_user_database=False, actual_dictionary_used=False,
             actual_model_used=False, production_authorized=False,
             actual_user_operation_authorized=False, external_dispatch_authorized=False,
             formal_g0_accepted=False, freeze_allowed=False, formal_quality_verified=False)
MAX_OUTPUT = 4 * 1024 * 1024


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def load_fixed(name, expected=None):
    p = ROOT / "tools" / name
    raw = p.read_bytes()
    require(expected is None or sha(raw) == expected, "module source pin")
    # Execute captured bytes rather than import an ambient module.
    ns = {"__file__": str(p), "__name__": "_native_ja_session_fixed"}
    exec(compile(raw, str(p), "exec", dont_inherit=True), ns)
    return ns


def regular_hash(path, limit=256 * 1024 * 1024):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit,
            "bounded regular file")
    before = path.stat()
    h, size = hashlib.sha256(), 0
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            size += len(chunk)
            require(size <= limit, "file size")
            h.update(chunk)
    after = path.stat()
    require(size == before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns
            and before.st_ino == after.st_ino, "file changed")
    return h.hexdigest()


def ci_harness_path(path):
    """Accept only the Cargo-selected public test executable layouts.

    The existing CI obtains the unique executable from a compiler-artifact
    record. Observed runner paths also include build/lexigen/<hash>/out.
    This check applies only to the explicit CI-test constructor.
    """
    try:
        parts = path.relative_to(ROOT / "target/debug").parts
    except ValueError:
        return False
    match = re.fullmatch(r"product_public_fixture-([0-9a-f]+)(?:\.exe)?", path.name)
    if match is None:
        return False
    return ((len(parts) == 2 and parts[0] == "deps")
            or (len(parts) == 5 and parts[:2] == ("build", "lexigen")
                and parts[2] == match[1] and parts[3] == "out"))


def fixture():
    def row(source, sense, word, gloss):
        return dict(source_id=source, sense_id=sense, word=word,
                    language="ja", kind="gismu", gloss=gloss)
    # Deliberately incorrect synthetic distractors. These are not a dictionary.
    noise = ("sipna", "cinfo", "gerku", "cipni", "finpe", "djacu", "solri",
             "lunra", "cmalu", "barda", "citka", "pinxe", "zgana", "tirna",
             "viska", "cusku", "blanu", "xunre", "pelxu", "crino", "mlatu",
             "melbi", "nanmu", "namcu", "bangu", "girzu")
    rows = [row(SOURCE, "noise-%02d" % i, w, "生えている")
            for i, w in enumerate(noise)]
    # A separate long-phrase counterexample: all four individual query
    # characters occur in short distractors, but never as the actual phrase.
    # This tests recovery BEFORE the legacy FTS top-20 cut, not just reranking.
    rows.extend(row(SOURCE, "phrase-noise-%02d" % i, w, "物水動生")
                for i, w in enumerate(noise))
    rows.extend([
        row(SOURCE, "tree", "tricu", "木。植物の種類を表す樹木という長い説明。"),
        row(SOURCE, "cat", "mlatu", "ねこ。猫科の動物。"),
        row(SOURCE, "run", "bajra", "走る。足を使う移動。"),
        row(SOURCE, "walk", "cadzu", "歩く。足を使う移動。"),
        row(SOURCE, "color", "blanu", "青色。"),
        row(SOURCE, "aquatic", "finpe", "水生動物。河川や海洋などの環境を説明するための長い合成試験専用語義。"),
        row(DRAFT, "echo", "finpe", "木が生えている"),
    ])
    return rows


class Session:
    """One new DB and one local interaction lifetime; no recovery or transfer."""
    def __init__(self, binary, *, test_harness=None, ci_test=False):
        self.binary = Path(binary).resolve(strict=True)
        if ci_test is True:
            require(self.binary.parent == ROOT / "target/debug"
                    and self.binary.name in ("lexigen", "lexigen.exe"), "CI native fixture path")
        else:
            require(self.binary == PUBLISHED_BINARY.resolve(strict=True),
                    "fixed local development binary path")
        self.binary_pin = regular_hash(self.binary)
        require(ci_test is True or self.binary_pin == PUBLISHED_BINARY_SHA,
                "not the fixed D0 development binary")
        require(test_harness is None or ci_test is True, "test-only morphology")
        self.harness = Path(test_harness).resolve(strict=True) if test_harness else None
        if self.harness is not None:
            require(ci_harness_path(self.harness), "CI morphology fixture path")
        self.harness_pin = regular_hash(self.harness) if self.harness else None
        require(self.harness != self.binary, "separate fixture harness")
        self.v1 = load_fixed("product_ja_ranking_v1.py", V1_PIN)
        self.rank = load_fixed("product_ja_search_v2.py")
        self.rights = load_fixed("g0_selected_rights_v3.py", RIGHTS_PIN)
        self.base = fixture()
        self.manifests = {}
        self.view = self.chosen = self.generated = self.pending = None
        self.closed = False
        self.root = None
        self.db_pin = None
        self._init_consent()

    def _init_consent(self):
        # Session-local freshness, not an authentication or production grant.
        self._session_id = secrets.token_hex(32)
        self._operation_sequence = 0

    def _json(self, raw):
        return self.v1["decode"](raw)

    def _canonical(self, value):
        return self.rank["canonical"](value)

    def _digest(self, value):
        return self.rank["digest"](value)

    def _assert_current(self):
        require(not self.closed and self.root is not None
                and not any(Path(str(self.db) + suffix).exists()
                            or Path(str(self.db) + suffix).is_symlink()
                            for suffix in ("-wal", "-shm", "-journal"))
                and regular_hash(self.db) == self.db_pin, "session database changed or closed")

    def _native(self, *args):
        require(regular_hash(self.binary) == self.binary_pin, "native binary changed")
        p = subprocess.run([str(self.binary), *map(str, args)], cwd=self.root,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        require(p.returncode == 0 and not p.stderr and len(p.stdout) <= MAX_OUTPUT,
                "native command failed")
        require(regular_hash(self.binary) == self.binary_pin, "native binary changed")
        return self._json(p.stdout)

    def _morph(self, *args):
        require(self.harness is not None and regular_hash(self.harness) == self.harness_pin,
                "CI-only synthetic morphology unavailable")
        env = dict(os.environ, LEXIGEN_PUBLIC_FIXTURE_ARGS=self._canonical(list(map(str, args))).decode())
        p = subprocess.run([str(self.harness), "--exact", "public_fixture_bridge", "--nocapture"],
                           cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30)
        prefix = b"PUBLIC_FIXTURE_RESPONSE "
        lines = [x[len(prefix):] for x in p.stdout.splitlines() if x.startswith(prefix)]
        require(p.returncode == 0 and not p.stderr and len(p.stdout) <= MAX_OUTPUT
                and len(lines) == 1 and regular_hash(self.harness) == self.harness_pin,
                "synthetic morphology harness failed")
        result = self._json(lines[0])
        require(result["ok"] is True, "synthetic morphology rejected")
        return result["value"]

    def _admit(self, operation):
        # Only the project-created fixture sources are in this census.
        # A synthetic assessment is not genuine rights or production authority.
        assets = []
        for sid, manifest in sorted(self.manifests.items()):
            assets.append(dict(id=sid, kind="dictionary", version="synthetic-v2",
                               source_url=manifest["canonical_url"], filename=sid + ".json",
                               sha256=manifest["sha256"]))
        require(set(self.manifests) == set(STATES), "unselected source")
        decisions = []
        for asset in assets:
            decisions.append(dict(identity=asset, license="project-created synthetic fixture",
                applicability="established", basis=[dict(url=asset["source_url"],
                    sha256=sha(b"public project synthetic test data; no third-party grant"))],
                decisions={op: dict(status="allow" if op in ("inspect", "execute", "modify") else "unknown",
                    conditions=["Disposable test database only; no production or redistribution."])
                    for op in self.rights["OPERATIONS"]}))
        raw = self._canonical(dict(schema=3, evidence_kind="synthetic", assets=decisions))
        out = self.rights["validate_operation"](review_bytes=raw, review_sha256=sha(raw),
                  operation=operation, expected_assets=assets)
        require(out["rights_assessment_allows"] and out["evidence_kind"] == "synthetic"
                and out["operational_authorized"] is False, "fixture assessment rejected")
        return out

    def __enter__(self):
        require(self.root is None and not self.closed, "session reentry")
        self._temp = tempfile.TemporaryDirectory(prefix="lexigen-ja-session-v1-")
        self.root = Path(self._temp.name).resolve(strict=True)
        self.db = self.root / "fixture.sqlite"
        self.g, self.rf = self.root / "gismu.fixture", self.root / "rafsi.fixture"
        try:
            for sid in STATES:
                rows = [r for r in self.base if r["source_id"] == sid]
                raw = self._canonical(rows)
                path = self.root / (sid + ".json")
                path.write_bytes(raw)
                manifest = dict(schema_version=1, sha256=sha(raw), row_count=len(rows),
                    source_id=sid, language="ja", canonical_url="https://example.invalid/" + sid,
                    revision="synthetic-v2", license_status="local_use_permitted")
                self.manifests[sid] = manifest
                (self.root / (sid + ".manifest")).write_bytes(self._canonical(manifest))
            self._admit("modify")
            for sid, manifest in self.manifests.items():
                out = self._native("import", self.db, self.root / (sid + ".manifest"),
                                   self.root / (sid + ".json"))
                require(out["imported"] == manifest["row_count"], "native import count")
            self.g.write_bytes(b"melbi\nnanmu\nnamcu")
            self.rf.write_bytes(b"mel melbi\nnau nanmu\nna'u namcu")
            self.db_pin = regular_hash(self.db)
            return self
        except BaseException:
            self.closed = True
            self._temp.cleanup()
            raise

    def __exit__(self, *exc):
        self.closed = True
        self.view = self.chosen = self.generated = self.pending = None
        self._temp.cleanup()

    def _reset(self):
        self.view = self.chosen = self.generated = self.pending = None

    def _census(self):
        entries = self._native("export-approved", self.db, "--local-export")["entries"]
        rows = self.base + [dict(source_id="approved", sense_id=e["sense_id"],
                                 word=e["word"], language="und", kind="lujvo",
                                 gloss=e["definition"]) for e in entries]
        states = dict(STATES)
        if entries:
            states["approved"] = "local_approved"
        ordered = self.rank["prepare"](rows, states)
        require(self._native("index-input", self.db) == [r["gloss"] for r in ordered],
                "native corpus census mismatch")
        return ordered, states

    def _lookup(self, query):
        doc = self._native("lookup", self.db, query)
        self.v1["validate"](doc)
        require(doc["query"] == query
                and sorted(doc["sources"], key=lambda x: x["source_id"])
                    == sorted(self.manifests.values(), key=lambda x: x["source_id"]),
                "native selected source mismatch")
        return doc

    def search(self, query):
        self._reset()
        self._assert_current()
        require(self.rank["text"](query, self.rank["MAX_QUERY"]), "invalid query")
        self._admit("inspect")
        rows, states = self._census()
        legacy = self._lookup(query)
        key = self.rank["key"]
        by_key = {key(r): r for r in rows}
        require(all(by_key.get(key(r)) == r for r in legacy["candidates"]),
                "legacy corpus mismatch")
        view = self.rank["search"](query, rows, states, [key(r) for r in legacy["candidates"]])
        proofs = {key(r): (r, p) for r, p in zip(legacy["candidates"], legacy["provenance"])}
        # Recover candidates outside the legacy top 20 using native exact-word
        # retrieval. If the native proof limit prevents a match, fail closed.
        for item in view["candidates"]:
            row = item["row"]
            if key(row) not in proofs:
                doc = self._lookup(row["word"])
                proofs.update({key(r): (r, p) for r, p in zip(doc["candidates"], doc["provenance"])
                               if r["word"] == row["word"]})
            require(key(row) in proofs and proofs[key(row)][0] == row,
                    "native exact provenance unavailable")
            item["provenance"] = proofs[key(row)][1]
        self._assert_current()
        view.update(db_sha256=self.db_pin, sources=legacy["sources"],
                    native_lexical_evidence_verified=True, **FLAGS)
        self.view = view
        return dict(view=view, view_sha256=self._digest(view))

    def select(self, candidate_id, view_sha256):
        self._assert_current()
        self.chosen = self.generated = self.pending = None
        require(self.view is not None, "search first")
        out = self.rank["select"](self.view, candidate_id, view_sha256)
        self.chosen = out["candidate"]
        return dict(out, **FLAGS)

    def compose(self, roots, view_sha256):
        self._assert_current()
        self.chosen = self.generated = self.pending = None
        require(self.view is not None and self._digest(self.view) == view_sha256
                and self.view["matching_rows"] == 0, "review existing candidates first")
        require(type(roots) is list and 2 <= len(roots) <= 6
                and all(x in ("melbi", "nanmu", "namcu") for x in roots),
                "unknown synthetic root")
        self._admit("inspect")
        out = self._morph("compose-multi", self.db, self.g, self.rf, self.view["query"], *roots)
        require(out["outcome"] == "proposed" and out["approval_status"] == "unapproved"
                and bool(out["candidates"]), "no proposed candidates")
        for c in out["candidates"]:
            require(c["components"] == roots and self._morph("decompose-multi", self.g, self.rf,
                    c["word"])["candidates"] == [c], "synthetic morphology mismatch")
        self._assert_current()
        self.generated = dict(view_sha256=view_sha256, candidates=out["candidates"])
        return dict(generated=self.generated, generated_sha256=self._digest(self.generated),
                    approval_status="unapproved", **FLAGS)

    def _prepare(self, action, payload):
        self._assert_current()
        self.pending = None
        self._admit("modify")
        require(self.view is not None, "search first")
        self._operation_sequence += 1
        packet = dict(action=action, payload=payload, db_sha256=self.db_pin,
                      session_id=self._session_id, operation_sequence=self._operation_sequence,
                      view_sha256=self._digest(self.view), scope=FLAGS["scope"])
        self.pending = packet
        return dict(operation=packet, operation_sha256=self._digest(packet),
                    approval_status="unapproved", separate_operation_approval_required=True, **FLAGS)

    def prepare_adopt(self, word, definition, sense_id, generated_sha256):
        self.pending = None
        self._assert_current()
        require(self.generated is not None and self._digest(self.generated) == generated_sha256
                and self.rank["text"](definition, 1024)
                and type(sense_id) is str and re.fullmatch(r"fixture-[a-z0-9-]{1,60}", sense_id),
                "invalid generated selection")
        candidates = [x for x in self.generated["candidates"] if x["word"] == word]
        require(len(candidates) == 1, "unknown generated selection")
        require(not self._native("history", self.db, sense_id)["history"], "used sense identity")
        return self._prepare("adopt", dict(candidate=candidates[0], definition=definition, sense_id=sense_id))

    def prepare_change(self, action, revision, definition=None):
        self.pending = None
        self._assert_current()
        require(action in ("edit", "revoke") and self.chosen is not None
                and self.chosen["row"]["source_id"] == "approved"
                and type(revision) is int and revision >= 1, "select approved row")
        row = self.chosen["row"]
        history = self._native("history", self.db, row["sense_id"])["history"]
        require(bool(history) and history[-1]["revision"] == revision
                and history[-1]["action"] != "revoked" and history[-1]["definition"] == row["gloss"],
                "stale approval revision")
        require((action == "edit" and self.rank["text"](definition, 1024))
                or (action == "revoke" and definition is None), "invalid change")
        return self._prepare(action, dict(sense_id=row["sense_id"], word=row["word"],
                                          revision=revision, definition=definition,
                                          prior_history_sha256=self._digest(history)))

    def confirm(self, operation_sha256, confirmation):
        # Consume the pending operation before validation/execution. A new
        # search, selection, cancellation, failed consent, or exit expires it.
        packet, self.pending = self.pending, None
        self._assert_current()
        require(packet is not None and self._digest(packet) == operation_sha256
                and confirmation == "APPROVE SYNTHETIC " + operation_sha256
                and packet["session_id"] == self._session_id
                and packet["operation_sequence"] == self._operation_sequence
                and self.view is not None and self._digest(self.view) == packet["view_sha256"]
                and self.db_pin == packet["db_sha256"], "separate synthetic consent required")
        self._admit("modify")
        payload, action = packet["payload"], packet["action"]
        try:
            if action == "adopt":
                c = payload["candidate"]
                out = self._morph("approve-multi", self.db, self.g, self.rf, c["word"],
                                  payload["definition"], payload["sense_id"], *c["components"], "--approve")
                require(out["approval_status"] == "approved_local_only", "approval outcome")
            elif action == "edit":
                out = self._native("edit-approved", self.db, payload["sense_id"],
                                   payload["revision"], payload["definition"], "--approve")
                require(out["revision"] == payload["revision"] + 1, "edit outcome")
            elif action == "revoke":
                out = self._native("revoke-approved", self.db, payload["sense_id"],
                                   payload["revision"], "--revoke")
                require(out["revision"] == payload["revision"] + 1, "revoke outcome")
            else:
                raise ValueError("unsupported operation")
            self.db_pin = regular_hash(self.db)
            history = self._native("history", self.db, payload["sense_id"])["history"]
            self._assert_current()
            require(history and history[-1]["action"] == {"adopt": "approved", "edit": "edited", "revoke": "revoked"}[action],
                    "native history outcome")
            last = history[-1]
            if action == "adopt":
                require(len(history) == 1 and last["revision"] == 1
                        and last["word"] == payload["candidate"]["word"]
                        and last["definition"] == payload["definition"]
                        and last["evidence"]["candidate"] == payload["candidate"],
                        "native adoption identity")
            else:
                require(len(history) >= 2 and self._digest(history[:-1]) == payload["prior_history_sha256"]
                        and last["revision"] == payload["revision"] + 1
                        and last["word"] == payload["word"]
                        and last["evidence"] == history[-2]["evidence"]
                        and last["definition"] == (payload["definition"] if action == "edit"
                                                    else history[-2]["definition"]),
                        "native history identity")
        except BaseException:
            # Unknown transaction outcome: retire the local session; no retry.
            self.closed = True
            self._reset()
            raise
        self._reset()
        return dict(result=out, history=history, synthetic_operation_executed=True,
                    operation_sha256=operation_sha256, db_sha256=self.db_pin, **FLAGS)

    def dispatch(self, request):
        """Closed JSON command interface. No arbitrary paths/SQL/dispatch."""
        try:
            return self._dispatch(request)
        except BaseException:
            self._reset()
            raise

    def _dispatch(self, request):
        require(type(request) is dict and type(request.get("op")) is str, "command schema")
        op = request["op"]
        schemas = {"search": {"query"}, "select": {"candidate_id", "view_sha256"},
                   "compose": {"roots", "view_sha256"},
                   "prepare-adopt": {"word", "definition", "sense_id", "generated_sha256"},
                   "prepare-edit": {"revision", "definition"}, "prepare-revoke": {"revision"},
                   "confirm": {"operation_sha256", "confirmation"}, "cancel": set()}
        require(op in schemas and set(request) == schemas[op] | {"op"}, "closed command")
        args = {k: v for k, v in request.items() if k != "op"}
        if op == "cancel":
            self._reset()
            return dict(status="cancelled", **FLAGS)
        if op in ("prepare-edit", "prepare-revoke"):
            return self.prepare_change(op[8:], **args)
        fn = {"search": self.search, "select": self.select, "compose": self.compose,
              "prepare-adopt": self.prepare_adopt, "confirm": self.confirm}[op]
        return fn(**args)
