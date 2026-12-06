"""Fixed public synthetic projection content lineage; no actual dictionary/rights.

Validate the old stage metadata lineage, then parse the actual constructed
projection bytes and independently verify every retained and omitted row.
Never accepts an external corpus, filesystem path or operational authority.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import types

ROOT = Path(__file__).resolve().parent
SCOPE = 'public synthetic projection content lineage v2; no comparison authority'
PINS = {
    'g0_common_snapshot_receipt.py': ('f3ea6f0c660e4ade98961d7868e08d527211a29b','93125d598a82ab15eb345e27e5e09aaa74d319c0a9f21f7497576a243ef26cb9'),
    'g0_common_snapshot_stage_lineage.py': ('bd181588f34c19660ebdaf5ff3ef396394037fa8','0f8e11ed909a1afa4c5428746278b45631e728e6e7d3e85e5d9460717f45c25f'),
    'g0_snapshot_audit.py': ('02da22a9c52fda539747a93747793d68da742bf5','b79f593dd30355785852a8646c78b6a7473c1db7951df5dd218adb914e0dd618'),
}
ARMS = ('lexigen','jbotci')
STAGES = ('raw-import','selected-definition')
LIMIT = 65536
FLAGS = dict(actual_dictionary_used=False, actual_comparison=None,
             actual_derivation_verified=False, producer_independence_authenticated=False,
             rights_authenticated=False, comparison_authorized=False,
             production_authorized=False, redistribution_authorized=False,
             formal_g0_accepted=False, formal_gate=False, freeze=False,
             freeze_allowed=False, gold_set_count=0)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return json.dumps(doc, sort_keys=True, ensure_ascii=False,
                      separators=(',',':'), allow_nan=False).encode('utf8')


def unique(items):
    d = {}
    for k,v in items:
        require(k not in d, 'duplicate JSON key')
        d[k] = v
    return d


def decode(raw, pin):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT and type(pin) is str
            and sha(raw)==pin, 'exact document pin')
    d = json.loads(raw.decode('utf8'), object_pairs_hook=unique,
                   parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
    require(canonical(d)==raw, 'canonical document')
    return d


def fixed(name):
    path = ROOT/name
    require(name in PINS and path.resolve(strict=True)==path, 'fixed source path')
    for part in (*reversed(path.parents),path):
        s=part.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not (getattr(s,'st_file_attributes',0)&0x400), 'source link')
    before=path.lstat()
    def identity(s):
        return s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,'st_file_attributes',0)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=LIMIT,'source file')
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
    with os.fdopen(os.open(path,flags),'rb') as f:
        a=os.fstat(f.fileno())
        require(a.st_nlink==1 and identity(a)==identity(before),'source changed')
        raw=f.read(LIMIT+1)
        b=os.fstat(f.fileno())
        require(b.st_nlink==1 and identity(a)==identity(b) and a.st_ctime_ns==b.st_ctime_ns,'source changed')
    after=path.lstat()
    require(after.st_nlink==1 and identity(after)==identity(before) and after.st_ctime_ns==before.st_ctime_ns
            and len(raw)==before.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw


def modules():
    # Capture and verify all source bytes before executing any.
    raw={n:fixed(n) for n in PINS}
    out={}
    for name,b in raw.items():
        mod=types.ModuleType('_fixed_'+name[:-3])
        mod.__file__=str(ROOT/name)
        exec(compile(b,mod.__file__,'exec',dont_inherit=True),mod.__dict__)
        out[name]=mod
    return out


def row(i,word,definition,**fields):
    return dict(definition_id=str(i),word=word,word_type='gismu',definition=definition,**fields)


def raw_rows():
    # Invented rows; only word spellings are public fixture identifiers.
    return [row(1,'melbi','合成語義A',notes=None,score=2,rafsi=['mel'],experimental_rafsi=[]),
            row(2,'melbi','合成語義B',notes='',score=1,gloss_keywords=[dict(word='fixture',meaning=None)]),
            row(3,'nanmu','',score=0),
            row(4,'logji','合成語義C',place_keywords=[dict(word='fixture')])]


def source():
    # Four invented visible rows and two count-only synthetic observations.
    # This is a fixture manifest digest, not a hash of six real source rows.
    manifest=dict(scope=SCOPE,known_rows=raw_rows(),unknown_count=1,
                  excluded_counts={'rights_excluded':1},declared_source_rows=6)
    return dict(source_id='constructed-public-lineage-v2',language='ja',revision='fixture-v2',
                snapshot_sha256=sha(canonical(manifest)),source_row_count=6)


def producers():
    return {arm:dict(identity='synthetic-'+arm,revision=sha(arm.encode())[:40]) for arm in ARMS}


def rights(m):
    return canonical(dict(schema=1,purpose=m.PURPOSE,source=source(),issuer='fixture-only',
        evidence_kind='synthetic',fields=[dict(field=f,purpose=m.PURPOSE,decision='allow',
        privacy_review='cleared',evidence_sha256=sha(('synthetic-not-rights:'+f).encode())) for f in m.FIELDS]))


def projection(arm,stage,selected=None):
    rows=raw_rows();excluded={'rights_excluded':1}
    if stage==STAGES[1]:
        require(selected in ('1','2'),'fixture selection')
        rows=[r for r in rows if r['definition_id'] in (selected,'4')]
        excluded.update(undefined=1,not_selected=1)
    s=source();m=modules()['g0_common_snapshot_receipt.py']
    return dict(schema=2,arm=arm,projection_stage=stage,producer_revision=producers()[arm]['revision'],
        source_id=s['source_id'],language=s['language'],snapshot_sha256=s['snapshot_sha256'],
        rights_receipt_sha256=sha(rights(m)),source_row_count=6,excluded_counts=excluded,unknown_count=1,rows=rows)


def fixture():
    return {stage:{arm:projection(arm,stage,('1' if arm=='lexigen' else '2'))
                   for arm in ARMS} for stage in STAGES}


def disposition(arm,parent,selected,stage_pins):
    p=parent['rows'];ids={r['definition_id'] for r in selected['rows']}
    return dict(schema=1,scope=SCOPE,arm=arm,parent_artifact_sha256=sha(canonical(parent)),
        selected_artifact_sha256=sha(canonical(selected)),stage_pins=stage_pins,
        rows=[dict(definition_id=r['definition_id'],row_sha256=sha(canonical(r)),
                   disposition='selected' if r['definition_id'] in ids else
                   ('undefined' if not r['definition'] else 'not_selected')) for r in p],
        rights_authenticated=False,comparison_authorized=False,formal_g0_accepted=False)


def assemble(docs=None):
    """Only construct synthetic evidence documents, never grants or real evidence."""
    m=modules()['g0_common_snapshot_receipt.py']
    docs=fixture() if docs is None else docs
    rb=rights(m);rp=sha(rb);src=source();ps=producers()
    artifacts={stage:{arm:canonical(docs[stage][arm]) for arm in ARMS} for stage in STAGES}
    ap={stage:{arm:sha(artifacts[stage][arm]) for arm in ARMS} for stage in STAGES}
    bundles={};pins={}
    for stage in STAGES:
        eb=canonical(dict(schema=1,purpose=m.PURPOSE,source=src,rights_receipt_sha256=rp,
            evidence_kind='synthetic',projection_stage=stage,projections=[
            dict(arm=arm,producer_identity=ps[arm]['identity'],producer_revision=ps[arm]['revision'],
                 artifact_sha256=ap[stage][arm],source=src,rights_receipt_sha256=rp,
                 projection_stage=stage,fields=list(m.FIELDS)) for arm in ARMS]))
        pb=canonical(dict(schema=1,purpose=m.PURPOSE,rights_sha256=rp,envelope_sha256=sha(eb),
            expected_source=src,expected_producers=ps,expected_artifacts=ap[stage],expected_issuer='fixture-only',
            expected_evidence_kind='synthetic',expected_stage=stage))
        bundles[stage]=dict(pins_bytes=pb,envelope_bytes=eb);pins[stage]=sha(pb)
    derivations={};dispositions={}
    for arm in ARMS:
        derivations[arm]=canonical(dict(schema=1,arm=arm,evidence_kind='synthetic',purpose=m.PURPOSE,
            source=src,rights_sha256=rp,issuer='fixture-only',producer=ps[arm],parent_stage=STAGES[0],
            selected_stage=STAGES[1],parent_bundle_sha256=pins[STAGES[0]],selected_bundle_sha256=pins[STAGES[1]],
            parent_artifact_sha256=ap[STAGES[0]][arm],selected_artifact_sha256=ap[STAGES[1]][arm],
            fields=list(m.FIELDS),decision='allow',claimant='fixture-claimant-not-authenticated'))
        dispositions[arm]=canonical(disposition(arm,docs[STAGES[0]][arm],docs[STAGES[1]][arm],pins))
    return dict(artifacts=artifacts,artifact_pins=ap,stage_bundles=bundles,stage_pins=pins,rights_bytes=rb,
        derivation_bytes=derivations,derivation_pins={a:sha(b) for a,b in derivations.items()},
        disposition_bytes=dispositions,disposition_pins={a:sha(b) for a,b in dispositions.items()})


def validate(*,artifacts,artifact_pins,stage_bundles,stage_pins,rights_bytes,derivation_bytes,
             derivation_pins,disposition_bytes,disposition_pins):
    loaded=modules()
    m=loaded['g0_common_snapshot_receipt.py'];audit=loaded['g0_snapshot_audit.py']
    lineage=loaded['g0_common_snapshot_stage_lineage.py']
    require(rights_bytes==rights(m),'synthetic rights fixture only')
    meta=lineage.validate(stage_bundles=stage_bundles,stage_pins=stage_pins,rights_bytes=rights_bytes,
                          derivation_bytes=derivation_bytes,derivation_pins=derivation_pins)
    require(meta['metadata_consistent'] is True and meta['evidence_kind']=='synthetic'
            and all(v is False for k,v in meta.items() if type(v) is bool and k!='metadata_consistent')
            and meta['actual_comparison'] is None,'prior lineage is nonauthorizing')
    require(type(artifacts) is dict and type(artifact_pins) is dict
            and set(artifacts)==set(artifact_pins)==set(STAGES),'artifact stage census')
    require(type(disposition_bytes) is dict and type(disposition_pins) is dict
            and set(disposition_bytes)==set(disposition_pins)==set(ARMS),'disposition arm census')
    docs={};indexed={};src=source();ps=producers()
    for stage in STAGES:
        require(set(artifacts[stage])==set(artifact_pins[stage])==set(ARMS),'artifact arm census')
        p=decode(stage_bundles[stage]['pins_bytes'],stage_pins[stage])
        require(p['expected_source']==src and p['expected_producers']==ps
                and p['expected_issuer']=='fixture-only' and p['expected_evidence_kind']=='synthetic'
                and p['expected_artifacts']==artifact_pins[stage],'exact synthetic artifact binding')
        docs[stage]={};indexed[stage]={}
        for arm in ARMS:
            raw=artifacts[stage][arm];pin=artifact_pins[stage][arm]
            docs[stage][arm]=decode(raw,pin)
            indexed[stage][arm]=audit.parse_projection(raw,pin,arm,ps[arm]['revision'],
                src['source_id'],src['language'],src['snapshot_sha256'],sha(rights_bytes),6,stage)
    result={}
    for arm in ARMS:
        parent=docs[STAGES[0]][arm];selected=docs[STAGES[1]][arm]
        require(canonical(parent['rows'])==canonical(raw_rows()) and parent['unknown_count']==1
                and parent['excluded_counts']=={'rights_excluded':1},'fixed synthetic parent')
        a,ua,ea=indexed[STAGES[0]][arm];b,ub,eb=indexed[STAGES[1]][arm]
        require(set(b)<=set(a),'selected ID not in parent')
        # Compare canonical original JSON rows, preserving missing/null/empty and numeric types.
        ar={r['definition_id']:r for r in parent['rows']};br={r['definition_id']:r for r in selected['rows']}
        require(all(canonical(ar[i])==canonical(br[i]) for i in br),'selected row content changed')
        require(ua==ub and {k:v for k,v in eb.items() if k not in audit.SELECTED_EXCLUSIONS}==ea,
                'raw unknown/exclusion drift')
        selected_words={r['word'] for r in br.values()}
        require(len(selected_words)==len(br) and all(r['definition'] for r in br.values()),'selected definition shape')
        counts={'selected':0,'undefined':0,'not_selected':0}
        for i,r in ar.items():
            if i in br:
                status='selected'
            elif not r['definition']:
                status='undefined'
            else:
                require(r['word'] in selected_words,'defined word omitted without retained alternative')
                status='not_selected'
            counts[status]+=1
        require({k:v for k,v in eb.items() if k in audit.SELECTED_EXCLUSIONS}==
                {k:counts[k] for k in ('undefined','not_selected') if counts[k]},'selected exclusion census')
        expected=disposition(arm,parent,selected,stage_pins)
        actual=decode(disposition_bytes[arm],disposition_pins[arm])
        require(canonical(actual)==canonical(expected),'per-ID disposition binding')
        result[arm]=counts
    # Prior source capture is rechecked; no real projection or external rights are opened.
    for n in PINS:
        fixed(n)
    return dict(scope=SCOPE,synthetic_content_lineage_verified=True,synthetic_artifact_bytes_verified=True,
        prior_metadata_lineage_verified=True,declared_source_rows=6,
        known_parent_rows_per_arm=4,unknown_observations_per_arm=1,
        raw_excluded_observations_per_arm=1,fields=13,arms=result,**FLAGS)


def main():
    import argparse
    import sys
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument('--fixture',action='store_true',required=True)
    p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated interpreter')
        print(json.dumps(validate(**assemble()),sort_keys=True,allow_nan=False))
        return 0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,RecursionError,UnicodeError,OverflowError):
        print(json.dumps(dict(status='REJECTED',**FLAGS),sort_keys=True))
        return 2


if __name__=='__main__':
    raise SystemExit(main())
