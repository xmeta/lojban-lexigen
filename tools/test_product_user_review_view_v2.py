"""Display tests using the existing pinned public synthetic lineage."""
import copy
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
from pathlib import Path
import tempfile
import unittest

import product_user_review_view_v2 as v
import test_verify_product_user_trusted_chain_v2 as live


class Tests(unittest.TestCase):
    def test_live_packets(self):
        def check(n, step, pins, docs, external, result):
            for i, op in enumerate(('採用', '編集', '取消')):
                packet, _, _, pin, _, _ = live.v.read_stage(n, i, pins)
                out = v.view(packet, pin)
                self.assertEqual(out['操作案'], op)
                self.assertEqual(out['操作承認'], '未確認')
                self.assertEqual(len(out['除外候補']), 2)
                self.assertEqual(out['意味'], '未確定')
                if i == 0:
                    self.assertEqual(out['生成候補'][0]['語'], 'melbau')
                    self.assertEqual(out['構成語の語義'][0]['語'], 'melbi')
                    self.assertTrue(out['検索語'])
                else:
                    self.assertEqual(out['現行']['版'], i)
                    self.assertEqual(out['変更案']['版'], i + 1)
                    self.assertIsNone(out['検索語'])
                with self.assertRaises(ValueError):
                    v.view(packet, '0' * 64)
                p = live.raw.ls.strict_json(packet)
                self.assertEqual(v.canonical(p), packet)
                def reject(doc):
                    data = v.canonical(doc)
                    with self.assertRaises(ValueError):
                        v.view(data, hashlib.sha256(data).hexdigest())
                reject(dict(p, semantic_status='verified'))
                reject(dict(p, dismissed_existing_ids=[]))
                reject(dict(p, unexpected=True))
                if i == 0:
                    reject(dict(p, candidates=p['candidates'] * 2))
                    reject(dict(p, resolve_receipt=dict(p['resolve_receipt'], approval=True)))
                    reject(dict(p, proposed_definition='別の語義'))
                    reject(dict(p, query='異なる検索語', request=dict(p['request'], query='異なる検索語')))
                    reject(dict(p, request=dict(p['request'], hints=['changed'])))
                    for key, value in (('outcome', 'proposed'), ('approval_status', 'approved'), ('model_requested_decision', 'select')):
                        altered = copy.deepcopy(p)
                        altered['resolve_receipt']['result']['result'][key] = value
                        reject(altered)
                    bad = copy.deepcopy(p)
                    bad['existing_candidates'][0]['row']['gloss'] = '語\x1b\u202e\u0085'
                    bad['resolve_receipt']['result']['result']['existing_candidates'] = bad['existing_candidates']
                    data = v.canonical(bad)
                    rendered = v.render(data, hashlib.sha256(data).hexdigest())
                    for c in ('\x1b', '\u202e', '\u0085'):
                        self.assertNotIn(c, rendered)
                    self.assertIn('語', rendered)
                    with tempfile.TemporaryDirectory() as tmp:
                        path = Path(tmp) / 'packet.json'
                        path.write_bytes(packet)
                        before = path.stat()
                        args = ['--packet', str(path), '--packet-sha256', pin]
                        self.assertEqual(v.read_packet(path), packet)
                        self.assertIn('採用', v.render(v.read_packet(path), pin))
                        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
                            self.assertEqual(v.main(args), 0)
                            self.assertIn('採用', output.getvalue())
                            self.assertEqual(v.main(args + ['--packet', str(path)]), 2)
                            self.assertEqual(v.main(args[:-1] + ['0' * 64]), 2)
                            with self.assertRaises(SystemExit) as cm:
                                v.main(['--help'])
                            self.assertEqual(cm.exception.code, 0)
                            with self.assertRaises(SystemExit):
                                v.main(args + ['--approve'])
                        self.assertEqual(path.read_bytes(), packet)
                        self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)
        live.exercise_live(check)


if __name__ == '__main__':
    unittest.main()
