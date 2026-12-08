"""External authorization intake v1: evidence consistency, never authorization.

Detached signature bytes are opaque unverified claims. No keys, trust root,
signature verification, trusted clock, revocation source, or replay ledger
exist here. This module cannot dispatch operations or open a service DB.
The fixed witness may use its own synthetic in-memory lexical index.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='product_external_operation_authorization_intake_v1.py'
WITNESS='product_synthetic_operation_witness_v1.py'
V7='run_product_synthetic_operation_boundary_v7.py'
PINS={
 WITNESS:('3b4cd14b1ce54f17bf8e2efb5996b7c7f08aefaf','7c65bdc142b11d9f156a182b7f2a51d3677040f36a0244cee4f455d698555920'),
 V7:('4e5216949e2963766faf9def3befa5bf054b3703','bd867ddb6c2858a39087d6b944d6957d38f2f179be05d167568ee5d3ac15c358'),
}
SCOPE='lexigen external operation authorization intake v1; denied'
DOMAIN='org.lojban-lexigen.external-operation-authorization.v1'
AUDIENCE='lojban-lexigen:synthetic-operation-boundary:v7'
ALGORITHM='Ed25519'
LIMIT=524288
MAX_VALIDITY_SECONDS=300
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 external_authorization_verified=False,signature_authenticated=False,issuer_authenticated=False,
 key_authenticated=False,user_identity_authenticated=False,independent_pin_origin_verified=False,
 trusted_clock_verified=False,revocation_checked=False,replay_prevention_verified=False,
 actual_rights_authenticated=False,formal_g0_accepted=False,formal_gate=False,
 freeze=False,freeze_allowed=False,gold_set_count=0,service_db_created=False,service_db_opened=False,
 service_invoked=False,live_service_state_authenticated=False)
MISSING=('external_trust_root_absent','issuer_key_registry_absent','signature_verifier_not_configured',
 'trusted_clock_absent','revocation_source_absent','durable_replay_ledger_absent',
 'live_service_state_not_authenticated','g0_blocked','operational_policy_absent')

def require(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def pin(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None and value!='0'*64
def unique(pairs):
    out={}
    for key,value in pairs:
        require(key not in out,'duplicate JSON key');out[key]=value
    return out
def reject(_):raise ValueError('nonfinite JSON')
def parse(raw,expected,limit=LIMIT):
    require(type(raw) is bytes and 0<len(raw)<=limit and pin(expected) and sha(raw)==expected,'byte commitment')
    d=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(d) is dict and canonical(d)==raw,'canonical document')
    return d
def capture(name):
    require(name in PINS,'fixed source census')
    p=ROOT/'tools'/name
    for part in (*reversed(p.parents),p):
        st=part.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=2**20,'source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(2**20+1);b=os.fstat(f.fileno())
    z=p.lstat();require(identity(st)==identity(a)==identity(b)==identity(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw
def load_witness():
    sources={name:capture(name) for name in PINS}
    # v7 is a source identity anchor, not an imported operational capability.
    w=types.ModuleType('_fixed_external_intake_witness');w.__file__=str(ROOT/'tools'/WITNESS)
    exec(compile(sources[WITNESS],w.__file__,'exec',dont_inherit=True),w.__dict__)
    require(w.ROOT==ROOT and w.NAME==WITNESS,'source origin')
    return w

def request(proof_bytes,proof_pin):
    """Derive the exact proposed external claim subject from a v7 proof.

    Structural projection only; intake() performs actual witness recomputation.
    The expected proof pin is a byte commitment, never an authentication root.
    """
    d=parse(proof_bytes,proof_pin,262144);p=d['packet'];c=d['command']
    pp=sha(canonical(p));ap=sha(canonical(d['approval']));gp=sha(canonical(d['g0_manifest']))
    op=p['operation'];rev=p['expected_revision']
    require(type(op) is str and op in ('adopt','edit','revoke') and type(rev) is int and 0<=rev<8,'operation/revision')
    require(c['action']==op and type(c['expected_revision']) is int and c['expected_revision']==rev
        and c['nonce']==p['nonce'] and c['packet_sha256']==pp and c['approval_sha256']==ap
        and all(pin(c[k]) for k in ('nonce','action_sha256','runtime_input_binding_sha256','selected_candidate_sha256')),'command projection')
    require(d['g0_manifest']['status']=='BLOCKED','G0 must remain denied')
    return dict(schema=1,domain=DOMAIN,audience=AUDIENCE,evidence_kind='synthetic',
        proof_sha256=proof_pin,command_sha256=sha(canonical(c)),operation=op,expected_revision=rev,
        nonce=c['nonce'],packet_sha256=pp,approval_sha256=ap,g0_manifest_sha256=gp,
        action_sha256=c['action_sha256'],runtime_input_binding_sha256=c['runtime_input_binding_sha256'],
        selected_candidate_sha256=c['selected_candidate_sha256'],v7_source_sha256=PINS[V7][1],
        witness_source_sha256=PINS[WITNESS][1])

def check_envelope(envelope,req,request_pin):
    require(type(envelope) is dict and set(envelope)=={'protected','signature_b64'},'envelope schema')
    p=envelope['protected']
    require(type(p) is dict and set(p)=={'schema','domain','audience','algorithm','issuer','key_id','issued_at','not_before','expires_at','request_sha256'},'protected schema')
    require(type(p['schema']) is int and p['schema']==1 and p['domain']==DOMAIN and p['audience']==AUDIENCE
        and p['algorithm']==ALGORITHM and p['request_sha256']==request_pin,'protected binding')
    for k in ('issuer','key_id'):
        require(type(p[k]) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',p[k]) is not None,'issuer/key identifier')
    i,n,e=(p[k] for k in ('issued_at','not_before','expires_at'))
    require(all(type(x) is int and 0<=x<=253402300799 for x in (i,n,e)) and i<=n<e and e-i<=MAX_VALIDITY_SECONDS,'validity bounds')
    value=envelope['signature_b64']
    require(type(value) is str and len(value)==88,'signature encoding')
    sig=base64.b64decode(value,validate=True)
    require(len(sig)==64 and base64.b64encode(sig).decode('ascii')==value,'signature encoding')
    # Future signature subject is canonical protected bytes, which commit to
    # the exact request. No cryptographic verification is implemented here.
    return sha(canonical(p))

def intake(bundle_bytes,bundle_pin,expected_proof_pin,*,cli=False):
    """Always return BLOCKED on consistent evidence; malformed input raises.

    expected_proof_pin must arrive separately; it is not proof of origin.
    Caller cannot configure issuer authority, keys, clock or verifier callbacks.
    """
    d=parse(bundle_bytes,bundle_pin)
    require(set(d)=={'proof','request','envelope'},'bundle schema')
    proof=canonical(d['proof']);req=request(proof,expected_proof_pin)
    require(canonical(d['request'])==canonical(req),'exact request binding')
    rp=sha(canonical(req));protected_pin=check_envelope(d['envelope'],req,rp)
    w=load_witness();out=w.verify(proof,expected_proof_pin,cli=cli)
    require(out['status']=='CONSISTENT_SYNTHETIC_ONLY' and out['bundle_sha256']==expected_proof_pin
        and out['command_sha256']==req['command_sha256'] and out['operation']==req['operation']
        and type(out['expected_revision']) is int and out['expected_revision']==req['expected_revision']
        and out['g0_manifest_sha256']==req['g0_manifest_sha256']
        and all(out[k] is value for k,value in w.FLAGS.items()),'witness denial')
    for name in PINS:capture(name)
    return dict(scope=SCOPE,status='BLOCKED',synthetic_evidence_consistent=True,
        signed_envelope_structure_consistent=True,signature_verification_attempted=False,
        validity_interval_structurally_consistent=True,validity_at_current_time_verified=False,
        bundle_sha256=bundle_pin,request_sha256=rp,proof_sha256=expected_proof_pin,
        protected_sha256=protected_pin,command_sha256=req['command_sha256'],operation=req['operation'],
        expected_revision=req['expected_revision'],missing_trust_reasons=list(MISSING),**FLAGS)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--bundle-sha256',action='append',required=True)
    p.add_argument('--expected-proof-sha256',action='append',required=True)
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            len(a.bundle_sha256)==len(a.expected_proof_sha256)==1,'isolated fixed CLI')
        expected=ROOT/'tools'/NAME
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for part in (*reversed(expected.parents),expected):
            st=part.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        out=intake(sys.stdin.buffer.read(LIMIT+1),a.bundle_sha256[0],a.expected_proof_sha256[0],cli=True);code=2
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError):
        out=dict(scope=SCOPE,status='REJECTED',synthetic_evidence_consistent=False,
            missing_trust_reasons=list(MISSING),**FLAGS);code=1
    print(canonical(out).decode('utf8'),flush=True)
    return code

if __name__=='__main__':sys.exit(main())

