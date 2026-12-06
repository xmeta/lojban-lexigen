"""In-memory review and consent preparation; existing v2 gates remain mandatory.

Load through the pinned public source launcher. No files are written, no
operations are invoked, and receipt association does not verify a DB or identity.
"""
import hashlib
import json
import re
import sys
import unicodedata

# Supported only through the trusted launcher, which captures and validates
# every pinned source before executing project imports. This is not a sandbox.
_loader = getattr(__spec__, 'loader', None)
_required = {'product_user_session_v2', 'product_user_review_view_v2', 'product_user_adoption_v2', 'product_user_lifecycle_v2'}
if (__name__ == '__main__' or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        or type(_loader).__name__ != 'CapturedSources' or _loader not in sys.meta_path
        or not isinstance(getattr(_loader, 'sources', None), dict) or not _required <= _loader.sources.keys()):
    raise ImportError('use the pinned public source launcher with python -I -B -S')

import product_user_review_view_v2 as review
import product_user_adoption_v2 as adoption
import product_user_lifecycle_v2 as lifecycle


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_json(doc):
    value = json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False)
    return ''.join(json.dumps(c, ensure_ascii=True)[1:-1] if unicodedata.category(c) in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp') and c != '\n' else c for c in value)


class ReviewSession:
    """Single-use, process-local session. It is not a global replay registry.

    Caller displays the returned text, obtains separate explicit consent, and
    supplies current packet bytes again. Only the existing product entrypoints
    may act on the resulting approval, subject to their independent gates.
    """
    def __init__(self, raw, external_pin):
        self._display = review.render(raw, external_pin)
        self._raw = raw
        self._pin = external_pin
        self._packet = json.loads(raw)
        self._step = 0 if self._packet['scope'] == adoption.SCOPE else self._packet['step']
        self._operation = 'adopt' if self._step == 0 else self._packet['operation']
        if self._step == 0:
            adoption.pins_ok(self._packet['attempt'], self._packet['pins'])
        else:
            lifecycle.pins_ok(self._packet['attempt'], self._packet['pins'], self._step)
        self._state = 'review_pending'
        self._selection = None
        self._approval = None
        self._receipt = None

    @property
    def state(self):
        return self._state

    def display(self):
        require(self._state == 'review_pending', 'session_review_state')
        self._state = 'reviewed'
        return self._display

    def _fresh(self, raw):
        if type(raw) is not bytes or raw != self._raw:
            self._state = 'stale'
            self._selection = None
            self._approval = None
            raise ValueError('session_stale_packet')

    def plan(self, current_raw, *, candidate_word=None, definition=None, sense_id=None):
        require(self._state == 'reviewed', 'session_plan_state')
        self._fresh(current_raw)
        p = self._packet
        if self._step == 0:
            require(isinstance(candidate_word, str), 'session_candidate_required')
            candidates = [c for c in p['candidates'] if c['word'] == candidate_word]
            require(len(candidates) == 1, 'session_candidate_not_reviewed')
            require(adoption.v1.valid_text(definition) and isinstance(sense_id, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', sense_id), 'session_approval_text')
            self._selection = (candidate_word, definition, sense_id)
            proposed = {'操作案': '採用', '対象候補': review.candidate(candidates[0]), '語義': definition, '語義ID': sense_id, '版': 1}
        else:
            require(candidate_word is definition is sense_id is None, 'session_lifecycle_no_override')
            lifecycle.validate_prefix(p)
            proposed = review.view(self._raw, self._pin)
        # Only the proposal is captured before explicit consent.
        self._state = 'consent_pending'
        proposed['確認'] = 'この内容について別途明示同意が必要。操作権限なし。'
        return safe_json(proposed)

    def consent(self, current_raw, *, confirmed):
        require(self._state == 'consent_pending', 'session_consent_state')
        self._fresh(current_raw)
        require(type(confirmed) is bool, 'session_explicit_boolean_required')
        if not confirmed:
            self._selection = None
            self._approval = None
            self._state = 'refused'
            return None
        p = self._packet
        if self._step == 0:
            word, definition, sense_id = self._selection
            candidate, = [c for c in p['candidates'] if c['word'] == word]
            doc = dict(scope=adoption.SCOPE, packet_sha256=self._pin,
                       resolve_evidence_sha256=p['pins']['resolve_evidence_sha256'],
                       base_db_sha256=p['base_db_sha256'], candidate=candidate,
                       definition=definition, sense_id=sense_id, confirm_local_adoption=True)
            adoption.validate_approval(doc, p, self._pin)
        else:
            doc = lifecycle.approval_fields(p, self._pin)
            lifecycle.validate_approval(doc, p, self._pin)
        self._approval = review.canonical(doc)
        self._selection = None
        self._state = 'approval_prepared'
        return dict(approval_bytes=self._approval, packet_sha256=self._pin,
                    approval_sha256=sha(self._approval), attempt=self._packet['attempt'],
                    step=self._step, operation=self._operation, pins=dict(p['pins']),
                    operational_authorization=False, user_identity_authenticated=False)

    def observe_receipt(self, raw, external_pin):
        """Associate pinned host receipt only; do not claim historical validation."""
        require(self._state == 'approval_prepared', 'session_receipt_state')
        require(type(raw) is bytes and 0 < len(raw) <= 2**20 and isinstance(external_pin, str) and sha(raw) == external_pin, 'session_receipt_pin')
        try:
            h = json.loads(raw.decode('ascii'), object_pairs_hook=review.unique)
            p = self._packet
            require(isinstance(h, dict) and review.canonical(h) == raw, 'session_receipt_canonical')
            require(h['scope'] == p['scope'] and type(h['attempt']) is int and h['attempt'] == p['attempt'] and h['pins'] == p['pins'] and h['packet_sha256'] == self._pin and h['approval_sha256'] == sha(self._approval), 'session_receipt_binding')
            require((self._step == 0 and 'step' not in h) or (type(h['step']) is int and h['step'] == self._step), 'session_receipt_step')
            require(h['complete'] is True and h['quarantined'] is False and h['auto_published'] is False, 'session_receipt_not_complete')
            flags = adoption.FLAGS if self._step == 0 else lifecycle.FLAGS
            require(all(h[k] is value for k, value in flags.items()), 'session_receipt_flags')
            require(adoption.raw.hash_ok(h['candidate_db_sha256']), 'session_receipt_db_pin')
        except (KeyError, TypeError, UnicodeError, RecursionError) as exc:
            raise ValueError('session_receipt_shape') from exc
        self._state = 'receipt_observed'
        self._receipt = (external_pin, h['candidate_db_sha256'])
        return dict(step=self._step, operation=self._operation, evidence_sha256=external_pin,
                    candidate_db_sha256=h['candidate_db_sha256'], receipt_claims_complete=True,
                    historical_validation=False, operational_authorization=False,
                    user_identity_authenticated=False)

    def next_stage(self, raw, external_pin):
        """Review the next pinned packet; bind it to the observed receipt claim.

        This is a local consistency check, not proof of a successful operation.
        The actual lifecycle entrypoints independently validate the predecessor.
        """
        require(self._state == 'receipt_observed' and self._operation in ('adopt', 'edit'), 'session_next_state')
        next_session = ReviewSession(raw, external_pin)
        p, q = self._packet, next_session._packet
        evidence_pin, db_pin = self._receipt
        prefix = 'adoption' if self._step == 0 else 'prior_lifecycle'
        pins = dict(p['pins'], **{prefix + '_packet_sha256': self._pin, prefix + '_approval_sha256': sha(self._approval), prefix + '_evidence_sha256': evidence_pin})
        require(next_session._step == self._step + 1 and q['attempt'] == p['attempt'] and q['base_db_sha256'] == db_pin and q['pins'] == pins, 'session_next_lineage')
        require(q['dismissed_existing_ids'] == p['dismissed_existing_ids'] and q['existing_candidates'] == p['existing_candidates'], 'session_next_dismissal')
        if self._step == 0:
            ap = json.loads(self._approval)
            cur = q['current']
            require(cur['sense_id'] == ap['sense_id'] and cur['word'] == ap['candidate']['word'] and cur['definition'] == ap['definition'] and cur['evidence']['candidate'] == ap['candidate'], 'session_next_candidate')
            require(q['prior_scope'] == adoption.SCOPE and q['history_prefix'] == [cur], 'session_next_history')
        else:
            cur = lifecycle.next_revision(p)
            require(q['prior_scope'] == lifecycle.SCOPE and q['current'] == cur and q['history_prefix'] == p['history_prefix'] + [cur], 'session_next_history')
        require(q['query_scope'] == adoption.v2.SCOPE, 'session_next_query_scope')
        self._state = 'advanced'
        return next_session
