"""Synthetic-only semantic negatives, including coherently repinned artifacts."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

ROOT=Path(__file__).resolve().parent
NAME='g0_synthetic_projection_content_lineage_v2.py'
PIN='525c097ba7c81c8d50f5a2f197447368da537117ca7be04851add6b2929307d0'
raw=(ROOT/NAME).read_bytes()
assert hashlib.sha256(raw).hexdigest()==PIN
M=types.ModuleType('_fixed_lineage_v2')
M.__file__=str(ROOT/NAME)
exec(compile(raw,M.__file__,'exec',dont_inherit=True),M.__dict__)


class Tests(unittest.TestCase):
    def legacy(self,args):
        old=M.modules()['g0_common_snapshot_stage_lineage.py']
        keys=('stage_bundles','stage_pins','rights_bytes','derivation_bytes','derivation_pins')
        self.assertIs(old.validate(**{k:args[k] for k in keys})['metadata_consistent'],True)

    def rejected_repin(self,mutate,reason):
        docs=M.fixture()
        mutate(docs)
        a=M.assemble(docs)
        self.legacy(a)
        with self.assertRaisesRegex(ValueError,reason):
            M.validate(**a)

    def test_actual_artifact_lineage(self):
        a=M.assemble()
        self.legacy(a)
        r=M.validate(**a)
        self.assertIs(r['synthetic_content_lineage_verified'],True)
        self.assertIs(r['synthetic_artifact_bytes_verified'],True)
        self.assertEqual(r['arms'],{arm:dict(selected=2,undefined=1,not_selected=1) for arm in M.ARMS})
        for k,v in M.FLAGS.items():
            self.assertIs(r[k],v)

    def test_selected_id_replacement(self):
        def mutate(d):
            d[M.STAGES[1]]['lexigen']['rows'][0]['definition_id']='5'
        self.rejected_repin(mutate,'selected ID not in parent')

    def test_selected_content_and_presence_mutations(self):
        for mutate in (lambda r:r.update(definition='forged'),
                       lambda r:r.update(notes=''),
                       lambda r:r.pop('notes'),
                       lambda r:r.update(score=2.0),
                       lambda r:r.update(rafsi=['maz']),
                       lambda r:r.update(experimental_rafsi=['mep'])):
            with self.subTest(mutate=mutate):
                self.rejected_repin(lambda d:mutate(d[M.STAGES[1]]['lexigen']['rows'][0]),
                                    'selected row content changed')

    def test_parent_and_selected_coherent_replacement(self):
        def mutate(d):
            d[M.STAGES[0]]['lexigen']['rows'][0]['definition']='replacement'
            d[M.STAGES[1]]['lexigen']['rows'][0]['definition']='replacement'
        self.rejected_repin(mutate,'fixed synthetic parent')

    def test_exclusion_and_unknown_drift(self):
        def shifted(d):
            s=d[M.STAGES[1]]['lexigen']
            s['unknown_count']=2
            s['excluded_counts'].pop('rights_excluded')
        self.rejected_repin(shifted,'raw unknown/exclusion drift')
        def swapped(d):
            s=d[M.STAGES[1]]['jbotci']
            s['excluded_counts']['undefined']=2
            s['excluded_counts'].pop('not_selected')
        self.rejected_repin(swapped,'selected exclusion census')

    def test_unique_defined_row_cannot_disappear(self):
        def mutate(d):
            s=d[M.STAGES[1]]['lexigen']
            s['rows'].pop()
            s['excluded_counts']['not_selected']=2
        self.rejected_repin(mutate,'defined word omitted')

    def test_disposition_and_authority(self):
        for change in (lambda d:d['rows'][0].update(disposition='not_selected'),
                       lambda d:d['rows'][0].update(row_sha256='a'*64),
                       lambda d:d['rows'].pop(),
                       lambda d:d['rows'].append(copy.deepcopy(d['rows'][0])),
                       lambda d:d.update(rights_authenticated=True),
                       lambda d:d.update(formal_g0_accepted=True)):
            a=M.assemble()
            d=json.loads(a['disposition_bytes']['lexigen']);change(d)
            b=M.canonical(d)
            a['disposition_bytes']['lexigen']=b;a['disposition_pins']['lexigen']=M.sha(b)
            self.legacy(a)
            with self.assertRaisesRegex(ValueError,'per-ID disposition binding'):
                M.validate(**a)

    def test_pin_and_noncanonical(self):
        a=M.assemble()
        a['artifact_pins'][M.STAGES[0]]['lexigen']='a'*64
        with self.assertRaises(ValueError):
            M.validate(**a)
        a=M.assemble()
        d=a['disposition_bytes']['jbotci'].replace(b'{',b'{"schema":1,',1)
        a['disposition_bytes']['jbotci']=d;a['disposition_pins']['jbotci']=M.sha(d)
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):
            M.validate(**a)

    def test_actual_cli_and_source_rejection(self):
        def run(path,*args):
            return subprocess.run([sys.executable,'-I','-B','-S',str(path),*args],
                                  capture_output=True,timeout=30)
        r=run(ROOT/NAME,'--fixture')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout),M.validate(**M.assemble()))
        self.assertNotEqual(run(ROOT/NAME,'--fixture','--dictionary','arbitrary').returncode,0)
        with tempfile.TemporaryDirectory(prefix='synthetic-lineage-test-') as temp:
            p=Path(temp)
            for name in (*M.PINS,NAME):
                (p/name).write_bytes((ROOT/name).read_bytes())
            (p/'g0_snapshot_audit.py').write_bytes(b'raise AssertionError("modified source executed")\n')
            r=run(p/NAME,'--fixture')
            self.assertEqual(r.returncode,2,r.stderr)
            self.assertNotIn(b'modified source executed',r.stderr)
            self.assertEqual(json.loads(r.stdout)['status'],'REJECTED')


if __name__=='__main__':
    unittest.main(verbosity=2)
