"""Official dual-role v3 candidate admission: fixed route census, then denial.

No production action, DB path or dispatch. Known legacy direct routes remain
reachable outside this launcher; this is not distribution/OS enforcement.
Use python -I -B -S. Trusted launcher and interpreter are the boundary.
"""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import types
import unittest

ROOT=Path(__file__).resolve().parents[1]
JOINT_PIN=("e624e5397319820603e884f504ef34dc211ea643","ce70570144497a4818748b3fb696ff0be11406cdcbdc46487c235fc4bdc17479")
NEW={"run_product_v3_official": ("61c11851aca80ff6dcd35655c8bcd960682e4846", "ac2b98d7581bd343e350206ea07066f99e8c8f6b1191f2c31c7d12faab8f1f7e"),
    "test_product_v3_official": ("d097a72fb561477d4955926cd776cfd6b924c973", "72bdec14858e03c5f3137bfcb63cc96fde4f8ad9de0a049ca2f08309079c509a"),
    'test_product_v3_official_admission':('9e4445c5097859691c8b4aae9b468dc5148a1232','55114460a5274907ba7a8aefec054e32b68b055daa0969d075380f399265b7a5')}
SCOPE='official v3 dual-role route census and candidate admission; no operation capability'
LIMIT=16*2**20
OPERATIONS=('resolve','adopt','edit','revoke')
FLAGS=('execution_authorized','mutation_authorized','production_authorized','operation_capability',
       'actual_runtime_use_verified','user_identity_authenticated','formal_g0_accepted','formal_gate',
       'freeze','freeze_allowed','redistribution_authorized','dispatched','global_execution_enforcement',
       'distribution_verified','binary_identity_verified','entrypoint_identity_verified')
_ACTIVE_FINDER=None
_JOINT=None


def require(ok,reason):
    if not ok:raise ValueError(reason)


def load_joint():
    path=ROOT/'tools/run_product_v2_joint_admission.py'
    for part in (*reversed(path.parents),path):
        st=part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'joint source link')
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=2**20 and path.resolve()==path,'joint source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,'st_file_attributes',0))
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
    with os.fdopen(os.open(path,flags),'rb') as f:
        opened=os.fstat(f.fileno());require(identity(opened)==identity(before),'joint source changed')
        raw=f.read(2**20+1);after=os.fstat(f.fileno())
        require(identity(opened)==identity(after) and opened.st_ctime_ns==after.st_ctime_ns and len(raw)==before.st_size,'joint source changed')
    final=path.lstat()
    require(identity(final)==identity(before) and before.st_ctime_ns==final.st_ctime_ns,'joint source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==JOINT_PIN,'joint source pin')
    module=types.ModuleType('_fixed_joint_candidate_admission');module.__file__=str(path)
    exec(compile(raw,module.__file__,'exec',dont_inherit=True),module.__dict__)
    require(module.ROOT==ROOT and module.OPERATIONS==OPERATIONS and module.LIMIT==LIMIT,'joint source origin/contract')
    return module


def evaluate(raw,expected):
    finder=_ACTIVE_FINDER;joint=_JOINT
    names=('run_product_v3_official','product_runtime_admission_v2')
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            finder is not None and sys.meta_path[0] is finder and joint is not None and
            joint._ACTIVE_FINDER is finder and set(names)<=finder.sources.keys(),'fixed captured source required')
    require(all(n not in sys.modules or getattr(getattr(sys.modules[n],'__spec__',None),'loader',None) is finder
                for n in names),'shadowed project module')
    official=importlib.import_module(names[0]);r=importlib.import_module(names[1])
    doc=r.pinned_doc(raw,expected,LIMIT)
    require(type(doc) is dict and set(doc)==joint.FIELDS and r.canonical(doc)==raw and
            type(doc['schema']) is int and doc['schema']==1 and doc['scope']==joint.SCOPE and
            doc['offline_required'] is True and type(doc['operation']) is str and doc['operation'] in OPERATIONS,'official route envelope')
    op=doc['operation']
    before=official.audit_for_operation(op)
    require(before['route_policy_match'] is True and before['operation']==op and
            before['fixed_route_source_count']==26 and before['action_admission_required'] is True and
            before['legacy_direct_execution_remains_reachable'] is True and
            all(before[k] is False for k in official._flags()) and before['entrypoint_identity_verified'] is False,'route inventory authority')
    result=joint.evaluate(raw,expected)
    require(result['operation']==op and result['status']=='BLOCKED' and
            all(result[k] is False for k in joint.FLAGS),'joint action authority')
    # The prior Python capture protects executed bytes. The second inventory
    # is an observation, not a global atomic lease on legacy source paths.
    require(official.audit_for_operation(op)==before,'route inventory changed')
    binding=dict(scope=SCOPE,operation=op,envelope_sha256=expected,
        route_inventory_sha256=r.sha(r.canonical(before)),joint_binding_sha256=result['joint_binding_sha256'])
    return dict(result,scope=SCOPE,route_source_inventory_consistent=True,known_route_source_count=26,
        legacy_direct_execution_remains_reachable=True,official_binding=binding,
        official_binding_sha256=r.sha(r.canonical(binding)),**{k:False for k in FLAGS})


def report(raw,expected):
    try:
        checked=evaluate(raw,expected)
        out={k:v for k,v in checked.items() if k not in ('joint_binding','joint_binding_sha256','official_binding','official_binding_sha256')}
        out['message']='公式経路の実行前条件を確認しました。本番操作は許可されていません。'
    except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
        out=dict(status='REJECTED',message='経路または実行前条件が不正です。本番操作は行いません。',**{k:False for k in FLAGS})
    print(json.dumps(out,sort_keys=True,ensure_ascii=True,allow_nan=False));return 2


def main(argv=None):
    global _ACTIVE_FINDER,_JOINT
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    modes=p.add_mutually_exclusive_group(required=True)
    modes.add_argument('--self-test',action='store_true')
    modes.add_argument('--bundle-sha256',action='append',help='read bounded joint metadata from stdin; never dispatch')
    a=p.parse_args(argv)
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'use python -I -B -S')
        require(a.self_test or len(a.bundle_sha256)==1,'duplicate bundle pin')
        joint=load_joint();prev=joint.load_prior();prior=prev.fixed_prior();g=prior.load_guard()
        pins=dict(g.PINS,**g.REVIEW_PINS,**prior.NEW,**prev.NEW)
        pins.update(NEW if a.self_test else {'run_product_v3_official':NEW['run_product_v3_official']})
        finder=g.install(ROOT,pins);_ACTIVE_FINDER=finder;_JOINT=joint;joint._ACTIVE_FINDER=finder
        try:
            if a.self_test:
                tests=unittest.TestSuite()
                for name in ('test_product_v3_official','test_product_v3_official_admission'):
                    tests.addTests(unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name)))
                print(json.dumps(dict(captured_public_python_sources=len(pins),formal_g0_accepted=False)),flush=True)
                return 0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 1
            return report(sys.stdin.buffer.read(LIMIT+1),a.bundle_sha256[0])
        finally:
            joint._ACTIVE_FINDER=None;_ACTIVE_FINDER=None;_JOINT=None;sys.meta_path.remove(finder)
    except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
        print(json.dumps(dict(status='REJECTED',**{k:False for k in FLAGS})));return 2


if __name__=='__main__':sys.exit(main())

