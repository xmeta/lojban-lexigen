"""Joint lineage for the SAME fixed projection rows and actual pure normalization.

The two preceding contracts retain their distinct fixtures. This bridge uses
the v2 projection's actual bytes, not the independent v1 normalization fixture.
Count-only observations never become invented records. No real corpus or rights.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import types

ROOT = Path(__file__).absolute().parent
SCOPE = 'fixed public synthetic projection normalization joint lineage v3; no actual authority'
PROJECTION = 'g0_synthetic_projection_content_lineage_v2.py'
NORMALIZATION = 'g0_synthetic_normalization_lineage_v1.py'
PINS = {
    PROJECTION: ('12a0f322599eee96835defbd4ab59750b3e496a9','525c097ba7c81c8d50f5a2f197447368da537117ca7be04851add6b2929307d0'),
    NORMALIZATION: ('4baa97f14788eb65f5bb7b57c6497e695d208064','3ef415a2fe3aadc99fd0678df777dacab3da5e0897401eed414d5e20c73300c7'),
    'g0_common_snapshot_receipt.py': ('f3ea6f0c660e4ade98961d7868e08d527211a29b','93125d598a82ab15eb345e27e5e09aaa74d319c0a9f21f7497576a243ef26cb9'),
    'g0_common_snapshot_stage_lineage.py': ('bd181588f34c19660ebdaf5ff3ef396394037fa8','0f8e11ed909a1afa4c5428746278b45631e728e6e7d3e85e5d9460717f45c25f'),
    'g0_snapshot_audit.py': ('02da22a9c52fda539747a93747793d68da742bf5','b79f593dd30355785852a8646c78b6a7473c1db7951df5dd218adb914e0dd618'),
    'normalize_community.py': ('aa739904298e1674a34881b75bc1b76236a2e19e','17578d1717f0c3aca739a1a2ac987549dacfa4988c0a7e952fc0f5521222ce0f'),
}
ARMS = ('lexigen','jbotci')
STAGES = ('raw-import','selected-definition')
LANG = 'ja'
RETAINED = ('definition_id','word','word_type','definition')
COMPARISON = ('notes','score','gloss_keywords','place_keywords','etymology','jargon','selmaho','rafsi','experimental_rafsi')
FLAGS = dict(actual_dictionary_used=False, actual_comparison=None,
             actual_derivation_verified=False, producer_independence_authenticated=False,
             rights_authenticated=False, comparison_authorized=False,
             production_authorized=False, execution_authorized=False,
             redistribution_authorized=False, formal_g0_accepted=False,
             formal_gate=False, freeze=False, freeze_allowed=False, gold_set_count=0)
LIMIT = 65536


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return json.dumps(doc,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')


def fixed(name):
    require(name in PINS,'source census')
    path=ROOT/name
    for part in (*reversed(path.parents),path):
        s=part.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not (getattr(s,'st_file_attributes',0)&0x400),'source link')
    def identity(s):
        return s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,'st_file_attributes',0)
    before=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1
            and 0<before.st_size<=LIMIT,'source file')
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
    with os.fdopen(os.open(path,flags),'rb') as f:
        a=os.fstat(f.fileno())
        require(a.st_nlink==1 and identity(a)==identity(before),'source changed')
        raw=f.read(LIMIT+1)
        b=os.fstat(f.fileno())
        require(b.st_nlink==1 and identity(b)==identity(a) and b.st_ctime_ns==a.st_ctime_ns,'source changed')
    after=path.lstat()
    require(after.st_nlink==1 and identity(after)==identity(before)
            and after.st_ctime_ns==before.st_ctime_ns and len(raw)==before.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw


def load():
    # Verify ALL inherited source bytes before executing any inherited code.
    captured={n:fixed(n) for n in PINS}
    def module(n):
        m=types.ModuleType('_captured_'+n[:-3])
        m.__file__=str(ROOT/n)
        exec(compile(captured[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        return m
    p=module(PROJECTION);n=module(NORMALIZATION)
    audit=module('g0_snapshot_audit.py')
    receipt=module('g0_common_snapshot_receipt.py')
    normal=module('normalize_community.py')
    require(tuple(audit.FIELDS)==tuple(receipt.FIELDS)==RETAINED+COMPARISON
            and tuple(n.RETAINED)==RETAINED and tuple(n.COMPARISON_ONLY)==COMPARISON
            and n.PIN==PINS['normalize_community.py']
            and all(p.PINS[k]==PINS[k] for k in p.PINS),'field/source partition')
    return p,n,normal


def normalize_stage(normal,doc,ids):
    # The projection schema uses canonical decimal strings; the old normalizer
    # requires integer IDs. No arbitrary projection rows reach this function:
    # the caller has already validated the fixed v2 synthetic corpus.
    rows=doc['rows']
    require(doc['language']==LANG and [r['definition_id'] for r in rows]==list(ids),'ordered fixture ID census')
    require(all(type(r['definition_id']) is str and str(int(r['definition_id']))==r['definition_id']
                and 0<int(r['definition_id'])<2**64 for r in rows),'lossless ID conversion')
    adapted=[dict(r,definition_id=int(r['definition_id'])) for r in rows]
    input_bytes=canonical(adapted)
    out,audit=normal.normalize(normal.read_json(input_bytes),LANG)
    # Independent, explicit expected rows and exclusion counts. No inference
    # from the normalizer's output or a second copy of its filtering algorithm.
    known={'1':('melbi','合成語義A'),'2':('melbi','合成語義B'),'4':('logji','合成語義C')}
    expected=[dict(source_id='LS-JA',sense_id='ja:'+i,word=known[i][0],language=LANG,
                   kind='gismu',gloss=known[i][1]) for i in ids if i in known]
    rejected=int('3' in ids)
    expected_audit=dict(input_count=len(ids),unique_definition_ids=len(ids),
        accepted_count=len(expected),accepted_by_kind={'gismu':len(expected)},
        rejected_count=rejected,rejection_reasons={'invalid_definition':1} if rejected else {})
    require(canonical(out)==canonical(expected) and canonical(audit)==canonical(expected_audit),'actual normalization oracle')
    output=normal.json_bytes(out)
    expected_bytes=(json.dumps(expected,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode('utf8')
    require(output==expected_bytes,'normalized output bytes')
    return input_bytes,output,out,audit


def build(projection_bundle):
    p,n,normal=load()
    # Reuse the actual old metadata + parser + content/disposition validation.
    result=p.validate(**projection_bundle)
    require(result['synthetic_content_lineage_verified'] is True
            and result['synthetic_artifact_bytes_verified'] is True
            and result['prior_metadata_lineage_verified'] is True
            and all(result[k] is v for k,v in p.FLAGS.items()),'prior lineage authority')
    require(result['arms']=={a:dict(selected=2,undefined=1,not_selected=1) for a in ARMS}
            and result['declared_source_rows']==6 and result['known_parent_rows_per_arm']==4
            and result['unknown_observations_per_arm']==result['raw_excluded_observations_per_arm']==1,
            'prior census')
    outputs={};arms={}
    for arm in ARMS:
        selected=('1','4') if arm=='lexigen' else ('2','4')
        expected_ids={STAGES[0]:('1','2','3','4'),STAGES[1]:selected}
        docs={};states={};normalized={};outputs[arm]={}
        for stage in STAGES:
            raw=projection_bundle['artifacts'][stage][arm]
            pin=projection_bundle['artifact_pins'][stage][arm]
            doc=p.decode(raw,pin)
            docs[stage]=doc
            # v2 is fixed to ja. LS-JA is the existing normalizer's output
            # namespace, not proof that the synthetic source came from Lensisku.
            require(doc['source_id']=='constructed-public-lineage-v2'
                    and doc['language']=='ja' and doc['unknown_count']==1,'synthetic source')
            adapted,output,rows,audit=normalize_stage(normal,doc,expected_ids[stage])
            outputs[arm][stage]=output
            normalized[stage]={r['sense_id']:r for r in rows}
            states[stage]=dict(artifact_sha256=pin,stage_pin=projection_bundle['stage_pins'][stage],
                adapted_input_sha256=sha(adapted),normalized_output_sha256=sha(output),
                normalized_row_ids=[r['sense_id'] for r in rows],normalization_audit=audit,
                projection_excluded_counts=doc['excluded_counts'],unknown_observations=doc['unknown_count'])
        parent=normalized[STAGES[0]];child=normalized[STAGES[1]]
        require(set(child)<=set(parent) and all(canonical(parent[k])==canonical(child[k]) for k in child),
                'normalized child-parent mismatch')
        disposition=p.decode(projection_bundle['disposition_bytes'][arm],projection_bundle['disposition_pins'][arm])
        rows=[]
        for r,d in zip(docs[STAGES[0]]['rows'],disposition['rows']):
            i=r['definition_id'];sid='ja:'+i
            require(d['definition_id']==i and d['row_sha256']==sha(canonical(r)),'per-ID projection binding')
            expected_status='selected' if i in selected else 'undefined' if i=='3' else 'not_selected'
            require(d['disposition']==expected_status,'per-ID disposition')
            rows.append(dict(definition_id=i,source_local_sense_id=sid,projection_row_sha256=d['row_sha256'],
                disposition=expected_status,raw_normalized_row_sha256=sha(canonical(parent[sid])) if sid in parent else None,
                selected_normalized_row_sha256=sha(canonical(child[sid])) if sid in child else None))
        require(len(rows)==4 and len(parent)==3 and len(child)==2
                and 6==len(rows)+1+1,'independent known/count-only census')
        arms[arm]=dict(stages=states,disposition_sha256=projection_bundle['disposition_pins'][arm],
                       derivation_sha256=projection_bundle['derivation_pins'][arm],rows=rows)
    require(outputs['lexigen'][STAGES[0]]==outputs['jbotci'][STAGES[0]],'common normalized parent')
    for k in PINS:fixed(k)
    doc=dict(schema=3,scope=SCOPE,source_id='constructed-public-lineage-v2',language='ja',
        normalized_source_namespace='LS-JA (synthetic output label only)',
        source_manifest_sha256=p.source()['snapshot_sha256'],source_pins={k:list(v) for k,v in PINS.items()},
        rights_fixture_sha256=sha(projection_bundle['rights_bytes']),retained_fields=list(RETAINED),
        comparison_only_fields=list(COMPARISON),known_parent_rows=4,declared_source_rows=6,
        unknown_count_only=1,rights_excluded_count_only=1,arms=arms,**FLAGS)
    return outputs,canonical(doc)


def validate(*,projection_bundle,normalized_outputs,receipt_bytes,receipt_sha256):
    outputs,receipt=build(projection_bundle)
    require(type(normalized_outputs) is dict and set(normalized_outputs)==set(ARMS),'normalized arm census')
    for arm in ARMS:
        require(type(normalized_outputs[arm]) is dict and set(normalized_outputs[arm])==set(STAGES),'normalized stage census')
        for stage in STAGES:
            raw=normalized_outputs[arm][stage]
            require(type(raw) is bytes and raw==outputs[arm][stage],'exact normalized output')
    require(type(receipt_bytes) is bytes and receipt_bytes==receipt and type(receipt_sha256) is str
            and sha(receipt_bytes)==receipt_sha256,'joint receipt binding')
    return dict(scope=SCOPE,synthetic_joint_lineage_verified=True,prior_metadata_lineage_verified=True,
        actual_pure_normalizer_on_synthetic_projection_verified=True,known_parent_rows_per_arm=4,
        raw_normalized_rows_per_arm=3,selected_normalized_rows_per_arm=2,
        count_only_not_normalized_per_arm=2,retained_source_fields=4,comparison_only_fields=9,**FLAGS)


def fixture():
    p,_,_=load()
    b=p.assemble()
    outputs,receipt=build(b)
    return dict(projection_bundle=b,normalized_outputs=outputs,receipt_bytes=receipt,receipt_sha256=sha(receipt))


def main():
    import argparse
    import sys
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('--fixture',required=True,action='store_true')
    parser.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated interpreter')
        print(json.dumps(validate(**fixture()),sort_keys=True,allow_nan=False))
        return 0
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError):
        print(json.dumps(dict(status='REJECTED',**FLAGS),sort_keys=True))
        return 2


if __name__=='__main__':
    raise SystemExit(main())
