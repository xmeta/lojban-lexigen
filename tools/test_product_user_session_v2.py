"""Use session consent at the actual synthetic v2 approval write boundary."""
import json
import sys
import unittest
from unittest.mock import patch

_loader = getattr(__spec__, 'loader', None)
if (__name__ == '__main__' or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        or type(_loader).__name__ != 'CapturedSources' or _loader not in sys.meta_path
        or not isinstance(getattr(_loader, 'sources', None), dict)
        or not {'test_product_user_session_v2', 'product_user_session_v2', 'test_verify_product_user_trusted_chain_v2'} <= _loader.sources.keys()):
    raise ImportError('use the pinned public source launcher with python -I -B -S')

import product_user_session_v2 as session
import test_verify_product_user_trusted_chain_v2 as live


class Tests(unittest.TestCase):
    def test_session_to_real_synthetic_lineage(self):
        a, l = live.a, live.l
        write_a, write_l = a.write, l.write
        sessions = []
        prepared = []
        observed = []

        def plan(s, raw, doc):
            text = s.display()
            self.assertIn('操作権限なし', text)
            if doc['scope'] == a.SCOPE:
                return s.plan(raw, candidate_word=doc['candidate']['word'], definition=doc['definition'], sense_id=doc['sense_id'])
            return s.plan(raw)

        def receive(i, raw, pin):
            s = sessions[i]
            with live.readonly():
                with self.assertRaises(ValueError):
                    s.observe_receipt(raw, '0' * 64)
                bad = json.loads(raw)
                for key, value in (('approval_sha256', '0' * 64), ('packet_sha256', '0' * 64), ('quarantined', True), ('auto_published', True)):
                    data = session.review.canonical(dict(bad, **{key: value}))
                    with self.assertRaises(ValueError):
                        s.observe_receipt(data, session.sha(data))
                result = s.observe_receipt(raw, pin)
                self.assertFalse(result['historical_validation'])
                self.assertFalse(result['operational_authorization'])
                with self.assertRaises(ValueError):
                    s.observe_receipt(raw, pin)
            observed.append(result)

        def prepare(path, doc, original):
            if not isinstance(doc, dict) or not (doc.get('confirm_local_adoption') is True or doc.get('confirm_local_lifecycle') is True):
                return original(path, doc)
            i = 0 if doc['scope'] == a.SCOPE else doc['step']
            self.assertEqual(i, len(sessions))
            n = 1 if i == 0 else doc['attempt']
            packet_path = (a.review_dir(n) if i == 0 else l.review_dir(n, i)) / 'packet.json'
            raw = session.review.read_packet(packet_path)
            pin = doc['packet_sha256']
            with live.readonly():
                with self.assertRaises(ValueError):
                    session.ReviewSession(raw, '0' * 64)
                # Refusal and stale paths cannot release approval bytes.
                refused = session.ReviewSession(raw, pin)
                with self.assertRaises(ValueError):
                    refused.consent(raw, confirmed=True)
                proposal = plan(refused, raw, doc)
                self.assertIn('明示同意', proposal)
                with self.assertRaises(ValueError):
                    refused.consent(raw, confirmed=1)
                self.assertIsNone(refused.consent(raw, confirmed=False))
                self.assertEqual(refused.state, 'refused')
                with self.assertRaises(ValueError):
                    refused.consent(raw, confirmed=True)
                stale = session.ReviewSession(raw, pin)
                plan(stale, raw, doc)
                with self.assertRaisesRegex(ValueError, 'stale'):
                    stale.consent(raw + b' ', confirmed=True)
                self.assertEqual(stale.state, 'stale')
                if i == 0:
                    s = session.ReviewSession(raw, pin)
                    s.display()
                    for params in (dict(candidate_word='not-reviewed', definition=doc['definition'], sense_id=doc['sense_id']), dict(candidate_word=doc['candidate']['word'], definition='\0', sense_id=doc['sense_id']), dict(candidate_word=doc['candidate']['word'], definition=doc['definition'], sense_id='../invalid')):
                        with self.assertRaises(ValueError):
                            s.plan(raw, **params)
                    s.plan(raw, candidate_word=doc['candidate']['word'], definition=doc['definition'], sense_id=doc['sense_id'])
                else:
                    previous = a.output(n) if i == 1 else l.output(n, 1)
                    prev_raw = (previous / 'evidence.json').read_bytes()
                    receive(i - 1, prev_raw, doc['prior_evidence_sha256'])
                    # A coherently re-pinned but wrong predecessor must fail.
                    wrong = json.loads(raw)
                    wrong['base_db_sha256'] = '0' * 64
                    wrong_raw = session.review.canonical(wrong)
                    with self.assertRaises(ValueError):
                        sessions[-1].next_stage(wrong_raw, session.sha(wrong_raw))
                    s = sessions[-1].next_stage(raw, pin)
                    with self.assertRaises(ValueError):
                        sessions[-1].next_stage(raw, pin)
                    s.display()
                    with self.assertRaises(ValueError):
                        s.plan(raw, definition='override')
                    s.plan(raw)
                self.assertEqual(s.state, 'consent_pending')
                result = s.consent(raw, confirmed=True)
                self.assertEqual(result['approval_bytes'], session.review.canonical(doc))
                self.assertEqual(result['packet_sha256'], pin)
                self.assertEqual(result['approval_sha256'], session.sha(result['approval_bytes']))
                self.assertEqual(result['step'], i)
                self.assertFalse(result['operational_authorization'])
                self.assertFalse(result['user_identity_authenticated'])
                with self.assertRaises(ValueError):
                    s.consent(raw, confirmed=True)
                sessions.append(s)
                prepared.append(result)
            # Only the frozen synthetic fixture performs the write, using the
            # actual approval bytes prepared by the separately consented session.
            written = original(path, json.loads(result['approval_bytes']))
            self.assertEqual(written, result['approval_sha256'])
            return written

        def check(n, step, pins, docs, external, result):
            self.assertEqual(len(sessions), 3)
            final_raw = (l.output(n, 2) / 'evidence.json').read_bytes()
            receive(2, final_raw, pins['step2_evidence_sha256'])
            self.assertEqual([s.state for s in sessions], ['advanced', 'advanced', 'receipt_observed'])
            self.assertEqual([x['operation'] for x in prepared], ['adopt', 'edit', 'revoke'])
            self.assertTrue(result['verified'])
            self.assertFalse(result['user_identity_authenticated'])
            with live.readonly():
                with self.assertRaises(ValueError):
                    sessions[2].next_stage(final_raw, pins['step2_evidence_sha256'])
                for i in range(3):
                    packet, approval, receipt, pp, ap, ep = live.v.read_stage(n, i, pins)
                    self.assertEqual(prepared[i]['approval_bytes'], approval)
                    self.assertEqual(observed[i]['evidence_sha256'], ep)
                    folder, h, pkt, approved = live.c.stage_documents(n, i, pins)
                    evidence = live.c.lookup_evidence(folder, h, pkt, approved, i)
                    self.assertEqual(len(evidence['history']), i + 1)
                    self.assertEqual(evidence['current']['revision']['revision'], i + 1)
                    self.assertEqual(evidence['current']['revision']['action'], ('approved', 'edited', 'revoked')[i])
                    self.assertEqual(evidence['exact_lookup']['target_present'], i != 2)
                    self.assertEqual(evidence['fts']['live_row_present'], i != 2)
                    if i == 1:
                        self.assertIn('青', evidence['fts']['absent_prior_terms'])
                        self.assertIn('赤', evidence['fts']['matched_terms'])
                    if i == 2:
                        self.assertIsNone(evidence['export_target'])

        with patch.object(a, 'write', side_effect=lambda path, doc: prepare(path, doc, write_a)), patch.object(l, 'write', side_effect=lambda path, doc: prepare(path, doc, write_l)):
            live.exercise_live(check)
        self.assertEqual(len(observed), 3)


