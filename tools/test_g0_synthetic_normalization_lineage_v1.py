"""Actual fixed pure normalizer, independent oracle, and repinned negatives."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).absolute().parent
NAME = 'g0_synthetic_normalization_lineage_v1.py'
raw = (ROOT / NAME).read_bytes()
if hashlib.sha256(raw).hexdigest() != '3ef415a2fe3aadc99fd0678df777dacab3da5e0897401eed414d5e20c73300c7':
    raise ValueError('test module source pin')
M = types.ModuleType('_fixed_normalizer_lineage')
M.__file__ = str(ROOT / NAME)
exec(compile(raw, M.__file__, 'exec', dont_inherit=True), M.__dict__)


class Tests(unittest.TestCase):
    def test_actual_ja_en_normalization_and_identity(self):
        all_ids = set()
        for language in M.LANG:
            b = M.bundle(language)
            result = M.validate(**b)
            self.assertIs(result['synthetic_normalization_lineage_verified'], True)
            for k,v in M.FLAGS.items():
                self.assertIs(result[k], v)
            rows = json.loads(b['output_bytes'])
            self.assertEqual([r['word'] for r in rows], ['melbi','melbi','nanmu'])
            self.assertEqual([r['sense_id'] for r in rows], [language+':'+str(i) for i in (1,2,3)])
            self.assertFalse(all_ids.intersection(r['sense_id'] for r in rows))
            all_ids.update(r['sense_id'] for r in rows)
            self.assertTrue(all(set(r) == {'source_id','sense_id','word','language','kind','gloss'} for r in rows))
            self.assertNotIn(b'synthetic omitted', b['output_bytes'])
            self.assertNotIn(b'invented omitted', b['output_bytes'])
            receipt = json.loads(b['receipt_bytes'])
            self.assertEqual([d['disposition'] for d in receipt['dispositions']],
                             ['retained']*3+['excluded_word_type','conservative_word_shape','invalid_definition'])
            self.assertEqual([d['normalized_row_sha256'] for d in receipt['dispositions'][:3]],
                             [M.sha(M.canonical(r)) for r in rows])
            self.assertTrue(all(d['normalized_row_sha256'] is None for d in receipt['dispositions'][3:]))

    def test_repin_output_and_receipt_together(self):
        for mutate in (lambda r:r.pop(1), lambda r:r[0].update(sense_id='ja:2'),
                       lambda r:r[0].update(gloss='forged'), lambda r:r[0].update(notes='forged'),
                       lambda r:r[0].update(source_id='LL-EN'), lambda r:r.reverse()):
            b=M.bundle('ja')
            rows=json.loads(b['output_bytes']);mutate(rows)
            b['output_bytes']=(json.dumps(rows,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode('utf8')
            b['output_sha256']=M.sha(b['output_bytes'])
            rec=json.loads(b['receipt_bytes']);rec['normalized_output_sha256']=b['output_sha256']
            b['receipt_bytes']=M.canonical(rec);b['receipt_sha256']=M.sha(b['receipt_bytes'])
            with self.assertRaisesRegex(ValueError,'normalized output binding'):
                M.validate(**b)

    def test_coherently_repinned_input_rejected_before_normalize(self):
        for mutate in (lambda r:r[0].update(definition='forged'),
                       lambda r:r[3].update(definition_id=1),
                       lambda r:r[0].update(definition_id=True),
                       lambda r:r[0].update(notes='different'),
                       lambda r:r.pop()):
            b=M.bundle('ja')
            rows=json.loads(b['input_bytes']);mutate(rows)
            b['input_bytes']=M.canonical(rows);b['input_sha256']=M.sha(b['input_bytes'])
            with mock.patch.object(M,'normalizer',side_effect=AssertionError('untrusted input reached normalizer')):
                with self.assertRaisesRegex(ValueError,'fixed synthetic input'):
                    M.validate(**b)

    def test_receipt_census_field_and_authority_mutations(self):
        for mutate in (lambda r:r['audit'].update(accepted_count=4),
                       lambda r:r['dispositions'].pop(),
                       lambda r:r['dispositions'][0].update(normalized_row_sha256='a'*64),
                       lambda r:r['dispositions'][3].update(disposition='retained'),
                       lambda r:r['retained_source_fields'].append('score'),
                       lambda r:r['comparison_only_fields'].pop(),
                       lambda r:r.update(rights_authenticated=True),
                       lambda r:r.update(actual_comparison={}),
                       lambda r:r.update(formal_g0_accepted=True)):
            b=M.bundle('en');r=json.loads(b['receipt_bytes']);mutate(r)
            b['receipt_bytes']=M.canonical(r);b['receipt_sha256']=M.sha(b['receipt_bytes'])
            with self.assertRaisesRegex(ValueError,'normalization receipt binding'):
                M.validate(**b)

    def test_cross_language_and_pin_rejection(self):
        b=M.bundle('ja');b['language']='en'
        with self.assertRaises(ValueError):M.validate(**b)
        for key in ('input_sha256','output_sha256','receipt_sha256'):
            b=M.bundle('en');b[key]='a'*64
            with self.assertRaises(ValueError):M.validate(**b)
        b=M.bundle('en')
        b['receipt_bytes']=b['receipt_bytes'].replace(b'{',b'{"schema":1,',1)
        b['receipt_sha256']=M.sha(b['receipt_bytes'])
        with self.assertRaises(ValueError):M.validate(**b)

    def test_pure_normalizer_only_not_file_conversion(self):
        mod=M.normalizer()
        with mock.patch.object(mod,'convert',side_effect=AssertionError('file conversion called')), \
             mock.patch.object(mod,'destination',side_effect=AssertionError('destination called')), \
             mock.patch.object(M,'normalizer',return_value=mod):
            for lang in M.LANG:
                self.assertTrue(M.validate(**M.bundle(lang))['synthetic_normalized_bytes_verified'])

    def test_actual_cli_and_fixed_source_tamper(self):
        def run(path,*args):
            return subprocess.run([sys.executable,'-I','-B','-S',str(path),*args],
                                  capture_output=True,timeout=30)
        for lang in M.LANG:
            r=run(ROOT/NAME,'--fixture',lang)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(json.loads(r.stdout),M.validate(**M.bundle(lang)))
        self.assertNotEqual(run(ROOT/NAME,'--fixture','ja','--dictionary','arbitrary').returncode,0)
        with tempfile.TemporaryDirectory(prefix='synthetic-normalizer-test-') as tmp:
            p=Path(tmp)
            (p/NAME).write_bytes((ROOT/NAME).read_bytes())
            (p/M.NAME).write_bytes(b'raise AssertionError("tampered source executed")\n')
            r=run(p/NAME,'--fixture','ja')
            self.assertEqual(r.returncode,2,r.stderr)
            self.assertNotIn(b'tampered source executed',r.stderr)
            self.assertEqual(json.loads(r.stdout)['status'],'REJECTED')


if __name__ == '__main__':
    unittest.main(verbosity=2)
