"""Transactional PUBLIC SYNTHETIC ONLY SQLite fixture service.

No caller-supplied DB path, production adapter, identity or authorization.
A sandbox creates its own temporary DB, with distinct schema/application ID.
Permits are process-local HMAC fixture markers, not an authentication system.
The command pins are opaque upstream bindings; their provenance is not proven
here. Word syntax is a bounded fixture subset, not a morphology validator.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile
from contextlib import contextmanager

COMMAND_SCOPE="product synthetic transaction v2 command; public fixture only"
AUTH_SCOPE="product synthetic transaction v2 permit; public fixture only"
APPLICATION_ID=0x4c535932
SCHEMA_VERSION=1002
CAP=16384
MAX_EVENTS=256
PINS=("nonce","approval_sha256","packet_sha256","candidate_sha256",
      "selected_candidate_sha256","action_sha256","runtime_input_binding_sha256")
COMMAND_FIELDS={"schema","scope","evidence_kind","sense_id","action","expected_revision",
                "word","definition","expected_current_definition",*PINS}
FLAGS=dict(production_authorized=False,execution_authorized=False,
           identity_authenticated=False,formal_g0_accepted=False,
           actual_morphology_verified=False,upstream_authorization_verified=False)
ACTIONS={"adopt":"approved","edit":"edited","revoke":"revoked"}
SCHEMA="""
CREATE TABLE synthetic_sandbox(id TEXT PRIMARY KEY CHECK(length(id)=64),scope TEXT NOT NULL);
CREATE TABLE senses(
    id INTEGER PRIMARY KEY AUTOINCREMENT, source_id TEXT NOT NULL CHECK(source_id='approved'),
    sense_id TEXT NOT NULL UNIQUE, word TEXT NOT NULL UNIQUE, language TEXT NOT NULL CHECK(language='und'),
    kind TEXT NOT NULL CHECK(kind='lujvo'), gloss TEXT NOT NULL, approved INTEGER NOT NULL CHECK(approved=1));
CREATE VIRTUAL TABLE search_fts USING fts5(tokens);
CREATE TABLE approval_evidence(
    sense_row INTEGER PRIMARY KEY REFERENCES senses(id), evidence TEXT NOT NULL);
CREATE TABLE synthetic_commands(
    command_sha256 TEXT PRIMARY KEY, nonce TEXT NOT NULL UNIQUE,
    approval_sha256 TEXT NOT NULL UNIQUE, packet_sha256 TEXT NOT NULL UNIQUE,
    action_sha256 TEXT NOT NULL UNIQUE, authorization_sha256 TEXT NOT NULL UNIQUE,
    command BLOB NOT NULL);
CREATE TABLE approval_history(
    sense_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
    action TEXT NOT NULL CHECK(action IN ('approved','edited','revoked')),
    word TEXT NOT NULL, definition TEXT NOT NULL, evidence TEXT NOT NULL,
    command_sha256 TEXT NOT NULL UNIQUE REFERENCES synthetic_commands(command_sha256),
    PRIMARY KEY(sense_id,revision));
CREATE INDEX synthetic_history_word ON approval_history(word);
"""


def require(ok,reason):
    if not ok:raise ValueError(reason)


def sha(data):return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf8")


def pin(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value) is not None and value!="0"*64


def unique(pairs):
    result={}
    for k,v in pairs:
        require(k not in result,"duplicate_json_key")
        result[k]=v
    return result


def reject(_):raise ValueError("nonfinite_json")


def read_document(data,digest):
    require(type(data) is bytes and 0<len(data)<=CAP and pin(digest) and sha(data)==digest,"external_byte_pin")
    value=json.loads(data.decode("utf8"),object_pairs_hook=unique,parse_constant=reject)
    require(type(value) is dict and canonical(value)==data,"canonical_document")
    return value


def word_ok(word):
    # Public fixture words only: lowercase Lojban alphabet and apostrophes.
    # No inference or dictionary access; not a complete lujvo grammar.
    return type(word) is str and 2<=len(word)<=64 and re.fullmatch(r"[abcdefgijklmnoprstuvxyz]+(?:'[abcdefgijklmnoprstuvxyz]+)*",word) is not None


def definition_ok(value):
    return type(value) is str and 0<len(value)<=512 and value==value.strip() and all(
        c.isprintable() and not (0xD800<=ord(c)<=0xDFFF) for c in value)


def sense_ok(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}",value) is not None


def candidate_digest(word,definition):
    require(word_ok(word) and definition_ok(definition),"candidate_projection")
    return sha(canonical(dict(word=word,definition=definition)))


def command_check(data,digest):
    c=read_document(data,digest)
    require(set(c)==COMMAND_FIELDS and type(c["schema"]) is int and c["schema"]==1
            and c["scope"]==COMMAND_SCOPE and c["evidence_kind"]=="synthetic","command_scope_schema")
    require(all(pin(c[k]) for k in PINS),"command_pin")
    require(c["candidate_sha256"]==candidate_digest(c["word"],c["definition"]) and
            sense_ok(c["sense_id"]),"command_candidate")
    action=c["action"];rev=c["expected_revision"];old=c["expected_current_definition"]
    require(type(action) is str and action in ACTIONS and type(rev) is int and 0<=rev<MAX_EVENTS,
            "command_action_revision")
    if action=="adopt":
        require(rev==0 and old is None,"adopt_revision")
    else:
        require(rev>0 and definition_ok(old),"prior_definition")
        require((c["definition"]==old)==(action=="revoke"),"edit_revoke_definition")
    return c


def regular(path,directory=False):
    st=path.lstat()
    require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,"st_file_attributes",0)&0x400)
            and (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink==1),
            "sandbox_file_type")
    return st.st_dev,st.st_ino


def _checkpoint(_label):
    """Internal test patch point; never a caller-provided operation callback."""


class Sandbox:
    """Create only a fresh, private temporary fixture DB; no reopen-by-path API."""
    def __init__(self):
        self._temp=None
        self._key=None
        self._id=None

    def __enter__(self):
        require(self._temp is None and self._id is None,"sandbox_reentry")
        self._temp=tempfile.TemporaryDirectory(prefix="lexigen-public-synthetic-v2-")
        try:
            self._root=Path(self._temp.name).resolve(strict=True)
            self._root_id=regular(self._root,True)
            self._path=self._root/"synthetic.sqlite"
            fd=os.open(self._path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_BINARY",0),0o600)
            os.close(fd)
            self._file_id=regular(self._path)
            self._key=secrets.token_bytes(32)
            self._id=secrets.token_hex(32)
            with self._db(initial=True) as db:
                db.execute("PRAGMA journal_mode=DELETE")
                db.execute("PRAGMA synchronous=FULL")
                db.executescript(SCHEMA)
                db.execute("PRAGMA application_id="+str(APPLICATION_ID))
                db.execute("PRAGMA user_version="+str(SCHEMA_VERSION))
                db.execute("INSERT INTO synthetic_sandbox VALUES(?,?)",(self._id,COMMAND_SCOPE))
                self._check_db(db)
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self,*_):
        temp=self._temp;self._temp=None;self._key=None
        if temp is not None:temp.cleanup()

    def _checked(self):
        require(self._temp is not None and self._key is not None,"sandbox_closed")
        require(regular(self._root,True)==self._root_id and regular(self._path)==self._file_id and
                self._path.resolve(strict=True)==self._path,"sandbox_identity")
        # Only SQLite's own rollback journal may coexist with the service DB.
        for p in self._root.iterdir():
            require(p.name in ("synthetic.sqlite","synthetic.sqlite-journal"),"sandbox_file_census")
            try:regular(p)
            except FileNotFoundError:
                # Journal may disappear when a concurrent transaction commits.
                if p.name!="synthetic.sqlite-journal":raise

    def _check_db(self,db):
        require(db.execute("PRAGMA application_id").fetchone()[0]==APPLICATION_ID and
                db.execute("PRAGMA user_version").fetchone()[0]==SCHEMA_VERSION and
                db.execute("SELECT id,scope FROM synthetic_sandbox").fetchall()==[(self._id,COMMAND_SCOPE)],
                "sandbox_database_scope")

    @contextmanager
    def _db(self,initial=False):
        self._checked()
        db=sqlite3.connect(self._path.as_uri()+"?mode=rw",uri=True,isolation_level=None,timeout=1.5)
        try:
            self._checked()
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=1500")
            if not initial:self._check_db(db)
            yield db
        finally:
            db.close()

    def connect(self):
        self._checked()
        return _Service(self)

    def permit(self,command_bytes,command_sha256):
        """Issue a fixture-only marker for an exact command and this sandbox.

        This demonstrates command binding, not authentication of a person or
        authorization by upstream evidence. Any sandbox owner may issue it.
        """
        self._checked();command_check(command_bytes,command_sha256)
        d=dict(schema=1,scope=AUTH_SCOPE,evidence_kind="synthetic",sandbox_id=self._id,
               command_sha256=command_sha256,decision="synthetic-fixture-only",production_authorized=False)
        d["mac"]=hmac.new(self._key,canonical(d),hashlib.sha256).hexdigest()
        raw=canonical(d)
        return raw,sha(raw)

    authorize=permit

    def _verify_permit(self,data,digest,command_sha256):
        d=read_document(data,digest)
        require(set(d)=={"schema","scope","evidence_kind","sandbox_id","command_sha256","decision",
                         "production_authorized","mac"} and type(d["schema"]) is int and d["schema"]==1
                and d["scope"]==AUTH_SCOPE and d["evidence_kind"]=="synthetic"
                and d["sandbox_id"]==self._id and d["command_sha256"]==command_sha256
                and d["decision"]=="synthetic-fixture-only" and d["production_authorized"] is False
                and pin(d["mac"]),"synthetic_permit_binding")
        mac=d.pop("mac")
        require(hmac.compare_digest(mac,hmac.new(self._key,canonical(d),hashlib.sha256).hexdigest()),
                "synthetic_permit_mac")


def _tokens(word,definition):
    # FTS5 fixture uses unicode61 over raw word/gloss, not the Rust tokenizer.
    return word+" "+definition


def _history(db,sense):
    rows=db.execute("""SELECT h.revision,h.action,h.word,h.definition,h.evidence,h.command_sha256,
            c.command,c.nonce,c.approval_sha256,c.packet_sha256,c.action_sha256,c.authorization_sha256
        FROM approval_history h JOIN synthetic_commands c USING(command_sha256)
        WHERE h.sense_id=? ORDER BY h.revision""",(sense,)).fetchall()
    require(len(rows)<=MAX_EVENTS,"history_budget")
    out=[]
    for i,row in enumerate(rows,1):
        rev,action,word,definition,evidence,cp,raw,nonce,ap,pp,act,auth=row
        c=command_check(raw,cp)
        require(rev==i and c["sense_id"]==sense and ACTIONS[c["action"]]==action
                and c["expected_revision"]==i-1 and c["word"]==word and c["definition"]==definition
                and (c["nonce"],c["approval_sha256"],c["packet_sha256"],c["action_sha256"])==(nonce,ap,pp,act)
                and pin(auth),"history_command_binding")
        require(evidence==canonical(dict(selected_candidate_sha256=c["selected_candidate_sha256"])).decode("utf8"),
                "history_candidate_binding")
        if i==1:require(action=="approved" and c["expected_current_definition"] is None,"history_initial")
        else:
            prior=out[-1]
            require(prior["action"]!="revoked" and action in ("edited","revoked")
                    and word==prior["word"] and c["expected_current_definition"]==prior["definition"]
                    and c["selected_candidate_sha256"]==prior["selected_candidate_sha256"],"history_lineage")
        out.append(dict(sense_id=sense,revision=rev,action=action,word=word,definition=definition,
                        command_sha256=cp,authorization_sha256=auth,**{k:c[k] for k in PINS}))
    return out


def _state(db,sense):
    h=_history(db,sense)
    row=db.execute("""SELECT s.id,s.word,s.gloss,e.evidence FROM senses s
        LEFT JOIN approval_evidence e ON e.sense_row=s.id WHERE s.sense_id=?""",(sense,)).fetchone()
    if not h or h[-1]["action"]=="revoked":
        require(row is None,"inactive_state_has_live_row")
        return h,None
    require(row is not None,"active_state_missing")
    sid,word,definition,evidence=row;last=h[-1]
    require((word,definition)==(last["word"],last["definition"]) and
            evidence==canonical(dict(selected_candidate_sha256=last["selected_candidate_sha256"])).decode("utf8"),
            "active_state_binding")
    require(db.execute("SELECT tokens FROM search_fts WHERE rowid=?",(sid,)).fetchall()==[(_tokens(word,definition),)]
            and db.execute("SELECT rowid FROM search_fts WHERE search_fts MATCH ? AND rowid=?",
                           ('"'+word+'"',sid)).fetchall()==[(sid,)],"fts_exact_binding")
    return h,dict(sense_id=sense,word=word,definition=definition,revision=last["revision"],
                  selected_candidate_sha256=last["selected_candidate_sha256"])


def _census(db):
    counts=[db.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in
            ("synthetic_commands","approval_history","senses","approval_evidence","search_fts")]
    require(counts[0]==counts[1]<=MAX_EVENTS and counts[2]==counts[3]==counts[4] and
            not db.execute("SELECT 1 FROM search_fts f LEFT JOIN senses s ON s.id=f.rowid WHERE s.id IS NULL LIMIT 1").fetchone()
            and not db.execute("SELECT 1 FROM senses s LEFT JOIN search_fts f ON s.id=f.rowid WHERE f.rowid IS NULL LIMIT 1").fetchone(),
            "synthetic_database_census")
    return counts[0]


class _Service:
    def __init__(self,owner):
        require(type(owner) is Sandbox,"synthetic_sandbox_required")
        owner._checked()
        self._owner=owner

    def history(self,sense_id):
        require(sense_ok(sense_id),"sense_id")
        with self._owner._db() as db:
            db.execute("BEGIN");_census(db);h,_=_state(db,sense_id)
            return h

    def lookup(self,word):
        require(word_ok(word),"lookup_word")
        with self._owner._db() as db:
            db.execute("BEGIN");_census(db)
            row=db.execute("SELECT sense_id FROM senses WHERE word=?",(word,)).fetchone()
            if row is None:return None
            _,state=_state(db,row[0])
            require(state is not None and state["word"]==word,"exact_lookup_binding")
            return state

    def apply(self,command_bytes,command_sha256,authorization_bytes,authorization_sha256):
        c=command_check(command_bytes,command_sha256)
        owner=self._owner;owner._checked()
        owner._verify_permit(authorization_bytes,authorization_sha256,command_sha256)
        sense=c["sense_id"];word=c["word"];definition=c["definition"];action=c["action"]
        try:
            with owner._db() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    owner._check_db(db)
                    require(_census(db)<MAX_EVENTS,"transaction_budget")
                    replay=db.execute("SELECT command_sha256 FROM synthetic_commands WHERE nonce=?",(c["nonce"],)).fetchone()
                    if replay is not None:
                        raise ValueError("command_replayed" if replay[0]==command_sha256 else "nonce_conflict")
                    for key in ("approval_sha256","packet_sha256","action_sha256"):
                        require(db.execute("SELECT 1 FROM synthetic_commands WHERE "+key+"=?",(c[key],)).fetchone() is None,
                                "replayed_"+key)
                    history,current=_state(db,sense)
                    if action=="adopt":
                        require(not history and current is None,"retired_or_existing_sense")
                        require(db.execute("SELECT 1 FROM approval_history WHERE word=? LIMIT 1",(word,)).fetchone() is None,
                                "retired_or_existing_word")
                    else:
                        require(current is not None,"inactive_sense")
                        require(current["revision"]==c["expected_revision"],"stale_revision")
                        require(current["word"]==word and current["definition"]==c["expected_current_definition"]
                                and current["selected_candidate_sha256"]==c["selected_candidate_sha256"],"prior_candidate_binding")
                    revision=c["expected_revision"]+1
                    evidence=canonical(dict(selected_candidate_sha256=c["selected_candidate_sha256"])).decode("utf8")
                    db.execute("INSERT INTO synthetic_commands VALUES(?,?,?,?,?,?,?)",
                               (command_sha256,c["nonce"],c["approval_sha256"],c["packet_sha256"],c["action_sha256"],
                                authorization_sha256,command_bytes))
                    _checkpoint("after_nonce")
                    db.execute("INSERT INTO approval_history VALUES(?,?,?,?,?,?,?)",
                               (sense,revision,ACTIONS[action],word,definition,evidence,command_sha256))
                    _checkpoint("after_history")
                    if action=="adopt":
                        rowid=db.execute("INSERT INTO senses(source_id,sense_id,word,language,kind,gloss,approved) VALUES('approved',?,?,'und','lujvo',?,1)",
                                         (sense,word,definition)).lastrowid
                        db.execute("INSERT INTO approval_evidence VALUES(?,?)",(rowid,evidence))
                        db.execute("INSERT INTO search_fts(rowid,tokens) VALUES(?,?)",(rowid,_tokens(word,definition)))
                    else:
                        rowid=db.execute("SELECT id FROM senses WHERE sense_id=?",(sense,)).fetchone()[0]
                        db.execute("DELETE FROM search_fts WHERE rowid=?",(rowid,))
                        if action=="edit":
                            db.execute("UPDATE senses SET gloss=? WHERE id=?",(definition,rowid))
                            db.execute("INSERT INTO search_fts(rowid,tokens) VALUES(?,?)",(rowid,_tokens(word,definition)))
                        else:
                            db.execute("DELETE FROM approval_evidence WHERE sense_row=?",(rowid,))
                            db.execute("DELETE FROM senses WHERE id=?",(rowid,))
                            require(db.execute("SELECT 1 FROM search_fts WHERE rowid=?",(rowid,)).fetchone() is None,
                                    "revoked_fts_row")
                    _checkpoint("after_fts")
                    h,state=_state(db,sense);_census(db)
                    require(len(h)==revision and h[-1]["command_sha256"]==command_sha256 and
                            ((state is None)==(action=="revoke")),"transaction_postcondition")
                    result=dict(h[-1],operation=action,active=state is not None,lookup=state,
                                history=h,synthetic_transaction_committed=True,**FLAGS)
                    _checkpoint("before_commit")
                    db.execute("COMMIT")
                    return result
                except BaseException:
                    if db.in_transaction:db.execute("ROLLBACK")
                    raise
        except sqlite3.OperationalError as exc:
            if getattr(exc,"sqlite_errorcode",None) in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED):
                raise ValueError("sqlite_contention_retry") from exc
            raise
