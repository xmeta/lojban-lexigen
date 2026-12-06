"""Actual cross-contract synthetic lineage and coherent semantic repins."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT=Path(__file__).absolute().parent
NAME='g0_synthetic_joint_lineage_v3.py'
raw=(ROOT/NAME).read_bytes()
if hashlib.sha256(raw).hexdigest()!='c3fff30150170b24a25c4d746cf339bf460b7b387aabad7aca3409789f0fda3b':
    raise ValueError('test source pin')
M=types.ModuleType('_joint_synthetic_lineage')
M.__file__=str(ROOT/NAME)
exec(compile(raw,M.__file__,'exec',dont_inherit=True),M.__dict__)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p,cls.n,cls.normal=M.load()
        cls.fixed=M.fixture()

    def bundle(self):
        return copy.deepcopy(self.fixed)

    def receipt(self,b,mutate):
        d=json.loads(b['receipt_bytes']);mutate(d)
        b['receipt_bytes']=M.canonical(d);b['receipt_sha256']=M.sha(b['receipt_bytes'])
        return b

    def repin_projection(self,mutate):
        docs=self.p.fixture();mutate(docs)
        b=self.p.assemble(docs)
        old=self.p.modules()['g0_common_snapshot_stage_lineage.py']
        ks=('stage_bundles','stage_pins','rights_bytes','derivation_bytes','derivation_pins')
        self.assertIs(old.validate(**{k:b[k] for k in ks})['metadata_consistent'],True)
        return b

    def test_actual_joint_rows_and_flags(self):
        b=self.bundle();v=M.validate(**b)
        self.assertIs(v['synthetic_joint_lineage_verified'],True)
        for k,x in M.FLAGS.items():self.assertIs(v[k],x)
        rec=json.loads(b['receipt_bytes'])
        self.assertEqual(rec['retained_fields'],list(M.RETAINED))
        self.assertEqual(rec['comparison_only_fields'],list(M.COMPARISON))
        self.assertEqual(rec['source_id'],'constructed-public-lineage-v2')
        self.assertEqual(rec['declared_source_rows'],6)
        for arm,ids in (('lexigen',['ja:1','ja:4']),('jbotci',['ja:2','ja:4'])):
            parent=json.loads(b['normalized_outputs'][arm][M.STAGES[0]])
            child=json.loads(b['normalized_outputs'][arm][M.STAGES[1]])
            self.assertEqual([r['sense_id'] for r in parent],['ja:1','ja:2','ja:4'])
            self.assertEqual([r['sense_id'] for r in child],ids)
            self.assertEqual([r['word'] for r in parent],['melbi','melbi','logji'])
            self.assertTrue(all(set(r)=={'source_id','sense_id','word','language','kind','gloss'} for r in parent+child))
            self.assertEqual([r['definition_id'] for r in rec['arms'][arm]['rows']],['1','2','3','4'])
            entry=rec['arms'][arm]['rows'][2]
            self.assertEqual(entry['disposition'],'undefined')
            self.assertIsNone(entry['raw_normalized_row_sha256'])
            self.assertIsNone(entry['selected_normalized_row_sha256'])

    def test_real_pure_normalizer_receives_exact_projection_rows(self):
        p,n,normal=M.load()
        with mock.patch.object(normal,'normalize',wraps=normal.normalize) as call, \
             mock.patch.object(normal,'convert',side_effect=AssertionError('convert')), \
             mock.patch.object(normal,'destination',side_effect=AssertionError('destination')), \
             mock.patch.object(M,'load',return_value=(p,n,normal)):
            self.assertTrue(M.validate(**self.bundle())['synthetic_joint_lineage_verified'])
        self.assertEqual(call.call_count,4)
        for index,(arm,stage) in enumerate((('lexigen',M.STAGES[0]),('lexigen',M.STAGES[1]),
                                          ('jbotci',M.STAGES[0]),('jbotci',M.STAGES[1]))):
            projection=json.loads(self.fixed['projection_bundle']['artifacts'][stage][arm])
            self.assertEqual(call.call_args_list[index].args,
                ([dict(r,definition_id=int(r['definition_id'])) for r in projection['rows']],'ja'))

    def test_prior_content_rejections_not_bypassed(self):
        for mutate in (
            lambda d:d[M.STAGES[1]]['lexigen']['rows'][0].update(definition='forged'),
            lambda d:d[M.STAGES[1]]['lexigen']['rows'][0].update(notes=''),
            lambda d:d[M.STAGES[1]]['lexigen']['rows'][0].update(rafsi=['maz']),
            lambda d:d[M.STAGES[1]]['lexigen']['rows'][0].update(definition_id='5'),
            lambda d:d[M.STAGES[0]]['lexigen']['rows'].reverse(),
            lambda d:d[M.STAGES[1]]['lexigen']['rows'].append(copy.deepcopy(d[M.STAGES[1]]['lexigen']['rows'][0])),
            lambda d:d[M.STAGES[1]]['lexigen']['rows'][0].update(user='extra field'),
        ):
            with self.subTest(mutate=mutate):
                b=self.bundle();b['projection_bundle']=self.repin_projection(mutate)
                with self.assertRaises(ValueError):M.validate(**b)

    def test_reordered_or_cross_arm_selected_rows_pass_prior_but_not_joint(self):
        for mutate in (
            lambda d:d[M.STAGES[1]]['lexigen']['rows'].reverse(),
            lambda d:d[M.STAGES[1]]['lexigen'].update(rows=copy.deepcopy(d[M.STAGES[1]]['jbotci']['rows'])),
        ):
            b=self.bundle();p=self.repin_projection(mutate)
            self.assertTrue(self.p.validate(**p)['synthetic_content_lineage_verified'])
            b['projection_bundle']=p
            with self.assertRaisesRegex(ValueError,'ordered fixture ID census'):M.validate(**b)

    def test_repin_normalized_output_semantic_mutations(self):
        for mutate in (lambda r:r.reverse(),lambda r:r.pop(),lambda r:r.append(copy.deepcopy(r[0])),
                       lambda r:r[0].update(gloss='forged'),lambda r:r[0].update(sense_id='en:1'),
                       lambda r:r[0].update(rafsi=['mel']),lambda r:r[0].update(source_id='LL-EN')):
            b=self.bundle();stage=M.STAGES[0];arm='lexigen'
            rows=json.loads(b['normalized_outputs'][arm][stage]);mutate(rows)
            raw=(json.dumps(rows,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode('utf8')
            b['normalized_outputs'][arm][stage]=raw
            self.receipt(b,lambda d:d['arms'][arm]['stages'][stage].update(normalized_output_sha256=M.sha(raw)))
            with self.assertRaisesRegex(ValueError,'exact normalized output'):M.validate(**b)

    def test_receipt_semantics_and_census_mutations(self):
        for mutate in (
            lambda d:d.update(unknown_count_only=0),
            lambda d:d['arms']['lexigen']['rows'].pop(),
            lambda d:d['arms']['lexigen']['rows'].reverse(),
            lambda d:d['arms']['lexigen']['rows'][2].update(raw_normalized_row_sha256='a'*64),
            lambda d:d['arms']['lexigen']['rows'][1].update(disposition='selected'),
            lambda d:d['arms']['jbotci']['stages'][M.STAGES[1]]['normalization_audit'].update(accepted_count=3),
            lambda d:d['comparison_only_fields'].pop(),
            lambda d:d['source_pins'][M.NORMALIZATION].__setitem__(1,'a'*64),
            lambda d:d.update(rights_authenticated=True),
            lambda d:d.update(actual_comparison={}),
            lambda d:d.update(formal_gate=True),
        ):
            b=self.receipt(self.bundle(),mutate)
            with self.assertRaisesRegex(ValueError,'joint receipt binding'):M.validate(**b)

    def test_count_only_drift_and_prior_disposition_repin(self):
        def mutate(d):
            d[M.STAGES[1]]['lexigen']['unknown_count']=2
            d[M.STAGES[1]]['lexigen']['excluded_counts'].pop('rights_excluded')
        b=self.bundle();b['projection_bundle']=self.repin_projection(mutate)
        with self.assertRaises(ValueError):M.validate(**b)
        b=self.bundle();p=b['projection_bundle'];d=json.loads(p['disposition_bytes']['lexigen'])
        d['rows'][0]['disposition']='not_selected'
        raw=M.canonical(d);p['disposition_bytes']['lexigen']=raw;p['disposition_pins']['lexigen']=M.sha(raw)
        with self.assertRaisesRegex(ValueError,'per-ID disposition binding'):M.validate(**b)

    def test_malformed_json_missing_census_and_wrong_pins(self):
        b=self.bundle();b['receipt_bytes']=b['receipt_bytes'].replace(b'{',b'{"schema":3,',1)
        b['receipt_sha256']=M.sha(b['receipt_bytes'])
        with self.assertRaises(ValueError):M.validate(**b)
        b=self.bundle();b['normalized_outputs']['lexigen'].pop(M.STAGES[1])
        with self.assertRaises(ValueError):M.validate(**b)
        b=self.bundle();b['receipt_sha256']='a'*64
        with self.assertRaises(ValueError):M.validate(**b)

    def test_cli_fixed_source_tamper_and_no_arbitrary_path(self):
        def run(path,*args):
            return subprocess.run([sys.executable,'-I','-B','-S',str(path),*args],
                                  capture_output=True,timeout=30)
        r=run(ROOT/NAME,'--fixture')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout),M.validate(**self.bundle()))
        self.assertNotEqual(run(ROOT/NAME,'--fixture','--dictionary','arbitrary').returncode,0)
        with tempfile.TemporaryDirectory(prefix='joint-lineage-fixture-') as tmp:
            path=Path(tmp)
            for n in (NAME,*M.PINS):(path/n).write_bytes((ROOT/n).read_bytes())
            for n in (M.PROJECTION,M.NORMALIZATION,'normalize_community.py'):
                original=(path/n).read_bytes()
                (path/n).write_bytes(b'raise AssertionError("unverified source executed")\n')
                r=run(path/NAME,'--fixture')
                self.assertEqual(r.returncode,2,r.stderr)
                self.assertNotIn(b'unverified source executed',r.stderr)
                self.assertEqual(json.loads(r.stdout)['status'],'REJECTED')
                (path/n).write_bytes(original)


if __name__=='__main__':
    unittest.main(verbosity=2)
