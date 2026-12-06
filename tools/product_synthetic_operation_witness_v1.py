"""Independent process recomputation of v5 synthetic operation evidence.

Consistency only; a caller can construct coherent synthetic evidence. No
identity, execution authority, live history authentication, or service DB.
The only SQLite access is the fixed in-memory lexical snapshot.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT = Path(__file__).absolute().parents[1]
NAME = 'product_synthetic_operation_witness_v1.py'
ENTRY = 'run_product_synthetic_operation_boundary_v5.py'
ENTRY_PIN = ('f43ff4e52df034b720af6481320001fc8e875cfb',
             'ad0ee4652427c8350e56ef22af7f8804ece0f677e74b9ee598f83f1ef91e5f1d')
SCOPE = 'v5 synthetic operation evidence recomputation v1; no authority'
LIMIT = 262144
FIELDS = {'scope','receipt','stage','packet','approval','review','history','current',
          'g0_request','g0_manifest','command'}
FLAGS = dict(production_authorized=False, execution_authorized=False,
             mutation_authorized=False, user_identity_authenticated=False,
             live_service_state_authenticated=False, independent_pin_origin_verified=False,
             service_db_opened=False, service_db_created=False,
             formal_g0_accepted=False, formal_gate=False, freeze=False,
             freeze_allowed=False, gold_set_count=0)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(',',':'),
                      ensure_ascii=False, allow_nan=False).encode('utf8')


def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, 'duplicate JSON key')
        out[k] = v
    return out


def reject(_):
    raise ValueError('nonfinite JSON')


def pin(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None and value != '0'*64


def parse(raw, expected):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT and pin(expected)
            and sha(raw) == expected, 'bundle pin')
    doc = json.loads(raw.decode('utf8'), object_pairs_hook=unique, parse_constant=reject)
    require(type(doc) is dict and set(doc) == FIELDS and doc['scope'] == SCOPE
            and canonical(doc) == raw, 'bundle schema')
    return doc


def capture():
    path = ROOT/'tools'/ENTRY
    for part in (*reversed(path.parents),path):
        st = part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not (getattr(st,'st_file_attributes',0)&0x400),'source link')
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and path.resolve() == path
            and 0 < st.st_size <= 2**20, 'source type')
    identity = lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno())
        raw=f.read(2**20+1); b=os.fstat(f.fileno())
    z=path.lstat()
    require(identity(st)==identity(a)==identity(b)==identity(z) and st.st_ctime_ns==z.st_ctime_ns
            and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==ENTRY_PIN,'source pin')
    return raw


def load():
    raw=capture()
    m=types.ModuleType('_fixed_v5_operation_witness_source')
    m.__file__=str(ROOT/'tools'/ENTRY)
    # Execute definitions under their ordinary non-main name; the v5 CLI run()
    # guard remains intact. M.load independently pins all five direct sources.
    exec(compile(raw,m.__file__,'exec',dont_inherit=True),m.__dict__)
    require(m.ROOT==ROOT and m.NAME==ENTRY,'source root')
    return m


def stable_guard(v, baseline):
    """Normalize only unordered synthetic receipt nodes/edges, then reseal.

    The old fixture traverses a set, so decision order varies with hash seed.
    All declaration identities and values still pass the actual old validators.
    No old receipt/source is rewritten and no authority is gained.
    """
    guard=v.Boundary(baseline)
    r=v.W.module('product_runtime_admission_v2')
    f=v.W.module('test_product_runtime_admission_v2')
    def stable(args):
        args=dict(args)
        doc=r.pinned_doc(args['receipt_bytes'],args['receipt_sha256'])
        doc['nodes']=sorted(doc['nodes'],key=lambda x:x['name'])
        doc['decisions']=sorted(doc['decisions'],key=lambda x:(x['parent'],x['index']))
        args['receipt_bytes']=r.canonical(doc)
        args['receipt_sha256']=r.sha(args['receipt_bytes'])
        return f.reseal_policy(args)
    guard.q=stable(guard.q)
    guard.companion=v.W.companion_bundle(r,stable(r.bundle_args(guard.companion,r.sha(guard.companion))))
    return guard


def check_history(tx, packet, history, current):
    require(type(history) is list and len(history)<8,'history census')
    selected=sha(canonical(packet['candidate']))
    word=packet['candidate']['word'];sense=packet['sense_id']
    fields={'sense_id','revision','action','word','definition','command_sha256','authorization_sha256',*tx.PINS}
    used={k:set() for k in ('command_sha256','authorization_sha256','nonce','approval_sha256','packet_sha256','action_sha256')}
    previous=None
    for i,row in enumerate(history,1):
        require(type(row) is dict and set(row)==fields and type(row['revision']) is int
                and row['revision']==i and row['sense_id']==sense and row['word']==word
                and row['selected_candidate_sha256']==selected and tx.definition_ok(row['definition'])
                and row['candidate_sha256']==tx.candidate_digest(word,row['definition'])
                and row['action']==('approved' if i==1 else 'edited'),'history semantics')
        if previous is not None:
            require(previous['definition']!=row['definition'],'history edit')
        require(all(tx.pin(row[k]) for k in ('command_sha256','authorization_sha256',*tx.PINS)),'history pin')
        for k,values in used.items():
            require(row[k] not in values,'history reuse')
            values.add(row[k])
        previous=row
    expected=None if previous is None else dict(sense_id=sense,word=word,definition=previous['definition'],
                                                revision=len(history),selected_candidate_sha256=selected)
    require(canonical(current)==canonical(expected),'current/history binding')
    return used


def verify(raw, expected, *, cli=False):
    d=parse(raw,expected)
    M=load()
    v,b,g=M.load()
    with ExitStack() as stack:
        W=M.setup(v,stack)
        if cli:
            sys.addaudithook(W.offline)
        r=d['receipt'];p=d['packet'];h=d['history'];f=d['current']
        require(type(r) is dict and type(p) is dict,'receipt and packet')
        baseline=r['baseline'];dismissed=r['dismissed'];candidate=p['candidate']
        require(type(r['candidates']) is list and sum(canonical(x)==canonical(candidate) for x in r['candidates'])==1,
                'selected candidate census')
        fresh=v.checked_baseline(baseline)
        stage,_=M.stage_review(b,fresh['query'],dismissed)
        require(canonical(stage)==canonical(d['stage']) and canonical(M.evidence(v,fresh,dismissed,stage))==canonical(r),
                'actual stage and receipt')
        used=check_history(v.TX,p,h,f)
        packet=v.make_packet(r,candidate,p['operation'],f,p['new_definition'],h,nonce=p['nonce'])
        require(canonical(packet)==canonical(p),'actual packet recomputation')
        pp=sha(canonical(p));approval=canonical(d['approval']);ap=sha(approval)
        request=sha(canonical(baseline));guard=stable_guard(v,baseline)
        require(guard.request==request,'actual request')
        review=dict(scope=M.SCOPE,stage_sha256=sha(canonical(stage)),receipt_sha256=sha(canonical(r)),
            baseline_sha256=request,dismissed_sha256=sha(canonical(dismissed)),candidate_sha256=sha(canonical(candidate)),
            packet_sha256=pp,operation=p['operation'],expected_revision=p['expected_revision'],
            resolve_g0_manifest_sha256=M.preflight(g,'resolve',request),
            compose_g0_manifest_sha256=M.preflight(g,'compose',request),
            resolve_prior_denial_sha256=guard.check('resolve',request),
            compose_prior_denial_sha256=guard.check('compose',request),production_authorized=False)
        require(canonical(review)==canonical(d['review']),'actual review')
        action=p['operation'];req=g.request(action,request,pp,ap)
        require(canonical(req)==canonical(d['g0_request']),'operation G0 request')
        rb=g.canonical(req);manifest=g.canonical(d['g0_manifest']);gp=g.sha(manifest)
        checked=g.validate(request_bytes=rb,request_pin=g.sha(rb),manifest_bytes=manifest,manifest_pin=gp)
        require(checked['status']=='BLOCKED' and checked['operation']==action
                and checked['manifest_pin']==gp and checked['gates_blocked']==8
                and all(checked[k] is val for k,val in g.FLAGS.items()),'G0 denial')
        prior_raw,prior_pin=v._command(p,approval,r,guard.check(action,request,pp,ap))
        command=v.TX.command_check(prior_raw,prior_pin)
        command['runtime_input_binding_sha256']=sha(canonical(dict(scope=M.SCOPE,
            v4_binding=command['runtime_input_binding_sha256'],review_sha256=sha(canonical(review)),
            operation=action,g0_manifest_sha256=gp,packet_sha256=pp,approval_sha256=ap)))
        command['action_sha256']=sha(canonical(dict(scope=M.SCOPE,action=action,receipt_sha256=sha(canonical(r)),
            runtime_binding=command['runtime_input_binding_sha256'],prior_action_sha256=command['action_sha256'])))
        cr=v.TX.canonical(command);cp=v.TX.sha(cr)
        v.TX.command_check(cr,cp)
        require(cr==canonical(d['command']),'actual final command')
        require(cp not in used['command_sha256'] and all(command[k] not in used[k]
                for k in ('nonce','approval_sha256','packet_sha256','action_sha256')),'command replay in supplied history')
        for n in M.PINS:
            M.capture(n)
        capture()
    return dict(scope=SCOPE,status='CONSISTENT_SYNTHETIC_ONLY',bundle_sha256=expected,
                command_sha256=cp,operation=action,expected_revision=p['expected_revision'],
                g0_manifest_sha256=gp,**FLAGS)


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--bundle-sha256',action='append',required=True)
    args=parser.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
                and len(args.bundle_sha256)==1,'isolated fixed CLI')
        path=ROOT/'tools'/NAME
        require(__name__=='__main__' and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==path,'entry')
        for part in (*reversed(path.parents),path):
            st=part.lstat()
            require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        result=verify(sys.stdin.buffer.read(LIMIT+1),args.bundle_sha256[0],cli=True)
        code=0
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError):
        result=dict(scope=SCOPE,status='REJECTED',**FLAGS);code=2
    print(canonical(result).decode('utf8'),flush=True)
    return code


if __name__=='__main__':
    sys.exit(main())
