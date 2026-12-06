"""Operation-bound external dictionary metadata claims, never dictionary rights.

Actual fixed G0 v3 and common-snapshot metadata validators are reused. The
external source/selection pins are commitments, not trusted provenance. No
source rows, artifact paths, comparison, import, or execution is permitted.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='product_external_dictionary_claim_intake_v1.py'
G0='product_g0_input_preflight_v3.py'
PIN=('0b22def3eac674657c5176d8bc7fce531314d038','8fa11bcef31b0e3072e1e9bb0ee4ae1e701964953118b1926b5076837ee63bab')
SCOPE='operation-bound external dictionary metadata claim intake v1; denied'
SELECTION_SCOPE='prospective retained-field product selection; external claim only'
PURPOSES=('product-local-import-use','product-redistribution')
LIMIT=262144
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    actual_dictionary_used=False,actual_derivation_verified=False,source_bytes_verified=False,
    artifact_bytes_verified=False,rights_authenticated=False,claimant_authenticated=False,
    producer_independence_authenticated=False,independent_pin_origin_verified=False,
    comparison_authorized=False,product_import_authorized=False,product_use_authorized=False,
    redistribution_authorized=False,actual_comparison=None,formal_g0_accepted=False,
    formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
MISSING=('independent_source_pin_origin_absent','authorized_dictionary_original_absent',
    'actual_normalization_and_projection_lineage_absent','independent_producer_authentication_absent',
    'purpose_specific_field_rights_and_privacy_authentication_absent','actual_product_snapshot_absent','g0_blocked')
ERRORS=(ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,
    UnicodeError,OverflowError,RecursionError)

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pin(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None and v!='0'*64
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,'duplicate key');d[k]=v
    return d
def reject(_):raise ValueError('nonfinite')
def parse(raw,digest):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(digest) and sha(raw)==digest,'bundle pin')
    d=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(d) is dict and canonical(d)==raw,'canonical bundle')
    return d
def capture():
    p=ROOT/'tools'/G0
    for q in (*reversed(p.parents),p):
        s=q.lstat();require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(s)==ident(a)==ident(b)==ident(z) and s.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==s.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PIN,'source pin')
    return raw
def load():
    raw=capture();g=types.ModuleType('_fixed_dictionary_claim_g0');g.__file__=str(ROOT/'tools'/G0)
    exec(compile(raw,g.__file__,'exec',dont_inherit=True),g.__dict__)
    require(g.ROOT==ROOT,'source root')
    return raw,g
def binding(request_pin,manifest_pin,comparison_pin,selection_pin,claim_pins):
    return sha(canonical(dict(scope=SCOPE,g0_request_sha256=request_pin,g0_manifest_sha256=manifest_pin,
        comparison_pins_sha256=comparison_pin,product_selection_sha256=selection_pin,claim_pins=claim_pins)))

def intake(bundle_bytes,bundle_pin,expected_request_pin,expected_manifest_pin,expected_comparison_pin,expected_selection_pin):
    d=parse(bundle_bytes,bundle_pin)
    require(set(d)=={'schema','scope','g0_request','g0_manifest','comparison','product_selection','product_claims','binding_sha256'}
        and type(d['schema']) is int and d['schema']==1 and d['scope']==SCOPE,'schema')
    request,manifest,selection=(d[k] for k in ('g0_request','g0_manifest','product_selection'))
    rb,mb,sb=map(canonical,(request,manifest,selection))
    require(all(pin(x) for x in (expected_request_pin,expected_manifest_pin,expected_comparison_pin,expected_selection_pin))
        and sha(rb)==expected_request_pin and sha(mb)==expected_manifest_pin and sha(sb)==expected_selection_pin,'independent commitments')
    comp=d['comparison'];require(type(comp) is dict and set(comp)=={'pins','rights','envelope'},'comparison schema')
    pb,rights,envelope=(canonical(comp[k]) for k in ('pins','rights','envelope'))
    require(sha(pb)==expected_comparison_pin,'comparison pin')
    p=comp['pins']
    require(p['expected_evidence_kind']=='external-claim' and p['expected_stage']=='selected-definition','external selected stage')
    # Actual source-fixed G0 manifest and common-snapshot rights/projection
    # semantics are independently recomputed; neither is permission.
    raw,g=load()
    checked=g.validate(request_bytes=rb,request_pin=expected_request_pin,manifest_bytes=mb,manifest_pin=expected_manifest_pin)
    require(checked['status']=='BLOCKED' and checked['gates_blocked']==8 and all(checked[k] is v for k,v in g.FLAGS.items()),'G0 denial')
    c=g.screen_dictionary_claim(pins_bytes=pb,pins_sha256=expected_comparison_pin,rights_bytes=rights,envelope_bytes=envelope)
    require(c['comparison_metadata_claim_consistent'] is True and c['status']=='BLOCKED'
        and c['external_pins_sha256']==expected_comparison_pin and all(c[k] is False for k in
        ('comparison_authorized','source_bytes_verified','product_use_rights_authenticated','product_import_authorized'))
        and all(c[k] is v for k,v in g.FLAGS.items()),'comparison denial')
    lineage=manifest['dictionary'];retained=lineage['retained_fields'];excluded=lineage['comparison_only_fields']
    require(len(retained)==4 and len(excluded)==9 and len(set(retained+excluded))==13
        and lineage['actual_dictionary_used'] is False and lineage['rights_authenticated'] is False,'field boundary')
    require(type(selection) is dict and set(selection)=={'schema','scope','evidence_kind','source','producer','projection_stage',
        'comparison_artifact_sha256','retained_fields','comparison_only_fields_excluded','contributor_fields_excluded',
        'normalized_artifact_sha256','normalization_receipt_sha256'}
        and type(selection['schema']) is int and selection['schema']==1 and selection['scope']==SELECTION_SCOPE
        and selection['evidence_kind']=='external-claim' and selection['source']==p['expected_source']
        and selection['producer']==p['expected_producers']['lexigen'] and selection['projection_stage']=='selected-definition'
        and selection['comparison_artifact_sha256']==p['expected_artifacts']['lexigen']
        and selection['retained_fields']==retained and selection['comparison_only_fields_excluded']==excluded
        and selection['contributor_fields_excluded']==['user','user.username','user.realname','unknown_fields']
        and pin(selection['normalized_artifact_sha256']) and pin(selection['normalization_receipt_sha256'])
        and len({selection['normalized_artifact_sha256'],selection['normalization_receipt_sha256'],
            selection['comparison_artifact_sha256'],selection['source']['snapshot_sha256']})==4,'product selection')
    claims=d['product_claims'];keys={f+'|'+purpose for f in retained for purpose in PURPOSES}
    require(type(claims) is dict and set(claims)==keys,'product claim census')
    claim_pins={};counts={purpose:{'allow':0,'deny':0,'unknown':0} for purpose in PURPOSES}
    for key in sorted(keys):
        f,purpose=key.split('|');claim=claims[key]
        require(type(claim) is dict and set(claim)=={'schema','evidence_kind','selection_sha256','source','field','purpose',
            'claimant','decision','privacy_review','evidence_sha256'}
            and type(claim['schema']) is int and claim['schema']==1 and claim['evidence_kind']=='external-claim'
            and claim['selection_sha256']==expected_selection_pin and claim['source']==selection['source']
            and claim['field']==f and claim['purpose']==purpose and claim['claimant']==p['expected_issuer']
            and type(claim['decision']) is str and claim['decision'] in ('allow','deny','unknown')
            and type(claim['privacy_review']) is str and claim['privacy_review'] in ('cleared','not-cleared','unknown')
            and (claim['decision']!='allow' or claim['privacy_review']=='cleared') and pin(claim['evidence_sha256']),'product claim binding')
        claim_pins[key]=sha(canonical(claim));counts[purpose][claim['decision']]+=1
    require(d['binding_sha256']==binding(expected_request_pin,expected_manifest_pin,expected_comparison_pin,expected_selection_pin,claim_pins),'operation binding')
    require(capture()==raw,'source changed')
    return dict(scope=SCOPE,status='BLOCKED',bundle_sha256=bundle_pin,operation=checked['operation'],
        g0_request_sha256=expected_request_pin,g0_manifest_sha256=expected_manifest_pin,
        comparison_pins_sha256=expected_comparison_pin,product_selection_sha256=expected_selection_pin,
        binding_sha256=d['binding_sha256'],comparison_metadata_claim_consistent=True,
        product_claim_metadata_consistent=True,comparison_field_count=13,retained_field_count=4,
        comparison_only_field_count=9,product_claim_count=8,claim_label_counts=counts,
        comparison_only_fields_excluded_from_product=True,contributor_fields_excluded=True,
        fixed_synthetic_lineage_sha256=lineage['joint_receipt_sha256'],
        external_normalization_lineage_authenticated=False,missing_reasons=list(MISSING),**FLAGS)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    names=('bundle-sha256','expected-request-sha256','expected-manifest-sha256','expected-comparison-sha256','expected-selection-sha256')
    for n in names:p.add_argument('--'+n,action='append',required=True)
    try:
        a=p.parse_args();args=[getattr(a,n.replace('-','_')) for n in names]
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and all(len(x)==1 for x in args),'isolated CLI')
        entry=ROOT/'tools'/NAME
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==entry,'entry')
        for part in (*reversed(entry.parents),entry):
            st=part.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        out=intake(sys.stdin.buffer.read(LIMIT+1),*(x[0] for x in args));code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code

if __name__=='__main__':raise SystemExit(main())
