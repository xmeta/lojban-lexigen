"""Bounded PEP 508/440 semantic preflight over pinned public declarations.
Only final numeric releases (+cpu local suffix) and observed marker grammar.
Inactive optional dependencies are not selected; their specifiers are not solved.
No host environment discovery, install, archive or native verification.
"""
import re
import hashlib
import argparse
import json
from pathlib import Path
import sys
import types

BASE="ce756a47d0e564f817d2260f19ae75676c408aa6"
STRUCT_BLOB="722e35f39535da661265cfe0d7d3076df873ccf0"
STRUCT_SHA="d25e1558a23c504f48da5fe6a5ff951fc13a51235a588411c6c969b3cef54347"
PEP_BLOB="74162d93dcf4cbe3db7ae5476053849633708e1a"
PEP_SHA="d200e75ed23c019a9a3ec5248949cb839690b6d17fc53afb016e060f39ef50a0"

def require(ok,why):
    if not ok: raise ValueError(why)

def structural():
    p=Path(__file__).with_name("g0_selected_closure_receipt.py")
    require(p.resolve(strict=True)==p.absolute() and p.is_file(),"structural source path")
    with p.open("rb") as f: raw=f.read(65537)
    require(len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==STRUCT_SHA and
            hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==STRUCT_BLOB,"structural source pin")
    m=types.ModuleType("_fixed_structural")
    m.__file__=str(p)
    exec(compile(raw,str(p),"exec"),m.__dict__)
    return m

def release(s, local=False):
    require(type(s) is str and re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){0,7}"+(r"(?:\+cpu)?" if local else ""),s) is not None,"unsupported version")
    v,_,suffix=s.partition("+")
    return tuple(map(int,v.split("."))),suffix

def padded(a,b):
    n=max(len(a),len(b))
    return a+(0,)*(n-len(a)),b+(0,)*(n-len(b))

def specifier(version,spec):
    v,loc=release(version,True)
    if spec is None or spec.strip()=="":return True
    spec=spec.strip()
    if spec.startswith("(") and spec.endswith(")"):spec=spec[1:-1]
    results=[]
    for token in spec.split(","):
        m=re.fullmatch(r"\s*(~=|==|!=|<=|>=|<|>)\s*([0-9][0-9.]*[0-9]|[0-9])(\.\*)?\s*",token)
        require(m is not None,"unsupported version specifier")
        op,s,wild=m.groups()
        target,_=release(s)
        a,b=padded(v,target)
        if wild:
            require(op in ("==","!="),"unsupported wildcard")
            match=(v+(0,)*len(target))[:len(target)]==target
            ok=match if op=="==" else not match
        elif op=="~=":
            require(len(target)>=2,"unsupported compatible release")
            ok=a>=b and (v+(0,)*len(target))[:len(target)-1]==target[:-1]
        elif op=="==":ok=a==b
        elif op=="!=":ok=a!=b
        elif op==">=":ok=a>=b
        elif op=="<=":ok=a<=b
        elif op=="<":ok=a<b
        else:ok=a>b # > final release excludes same release with local suffix
        results.append(ok)
    return all(results)

VERSION_VARS={"python_version","python_full_version","implementation_version"}
STRING_VARS={"implementation_name","os_name","platform_machine","platform_python_implementation",
             "platform_release","platform_system","platform_version","sys_platform","extra"}
TOKEN=re.compile(r'\s*(?:(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<op>==|!=|<=|>=|<|>)|(?P<literal>"[^"\\\r\n]*"|\'[^\'\\\r\n]*\')|(?P<paren>[()]))')

def marker(expr,env):
    require(type(expr) is str and 0<len(expr)<=2048,"marker length")
    tokens=[];pos=0
    while pos<len(expr):
        if not expr[pos:].strip():break
        m=TOKEN.match(expr,pos)
        require(m is not None,"unsupported marker syntax")
        tokens.append((m.lastgroup,m.group(m.lastgroup)));pos=m.end()
    require(len(tokens)<=256,"marker token limit")
    i=0
    def take(kind=None):
        nonlocal i
        require(i<len(tokens),"incomplete marker")
        k,v=tokens[i];i+=1
        require(kind is None or k==kind,"unsupported marker syntax")
        return v
    def peek(v):return i<len(tokens) and tokens[i][1]==v
    def atom(depth):
        require(depth<=32,"marker nesting")
        if peek("("):
            take();v=disjunction(depth+1)
            require(peek(")"),"marker parentheses");take()
            return v
        name=take("word")
        require(name in VERSION_VARS|STRING_VARS and name in env,"unknown marker variable")
        op=take("op");rhs=take("literal")[1:-1]
        lhs=env[name]
        if name in VERSION_VARS:
            return specifier(lhs,op+rhs)
        require(op in ("==","!="),"unsupported string operator")
        require(type(lhs) is str,"marker environment")
        if name=="extra":
            require(lhs=="","selected extras unsupported")
            lhs,rhs=re.sub(r"[-_.]+","-",lhs).lower(),re.sub(r"[-_.]+","-",rhs).lower()
        return (lhs==rhs) if op=="==" else (lhs!=rhs)
    def conjunction(depth):
        result=atom(depth)
        while peek("and"):
            take();right=atom(depth);result=result and right
        return result
    def disjunction(depth):
        result=conjunction(depth)
        while peek("or"):
            take();right=conjunction(depth);result=result or right
        return result
    value=disjunction(0)
    require(i==len(tokens),"trailing marker syntax")
    return value

def dependency(req,env):
    require(type(req) is str and len(req)<=4096,"requirement length")
    head,sep,expr=req.partition(";")
    m=re.fullmatch(r"\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(.*)",head)
    require(m is not None,"requirement name")
    name=re.sub(r"[-_.]+","-",m[1]).lower()
    spec=m[2].strip()
    active=marker(expr,env) if sep else True
    if active:
        require("@" not in spec and "[" not in spec,"active direct URL/extras unsupported")
    return name,spec,active

def target_contract(t,profiles,b):
    b.obj(t,"schema profile target environment roots extras")
    require(type(t["schema"]) is int and t["schema"]==1 and t["profile"] in profiles
            and t["target"]=="linux-x86_64-cp312","target/profile")
    b.obj(t["environment"]," ".join(b.ENV_KEYS))
    env=t["environment"].copy()
    require(all(type(v) is str and 0<len(v)<=256 for v in env.values()),"environment values")
    require(all(env[k]==v for k,v in {"implementation_name":"cpython","os_name":"posix",
        "platform_machine":"x86_64","platform_python_implementation":"CPython","platform_system":"Linux",
        "python_version":"3.12","sys_platform":"linux"}.items()) and
        re.fullmatch(r"3\.12\.[0-9]{1,8}",env["python_full_version"]) and
        env["implementation_version"]==env["python_full_version"],"target environment")
    require(t["roots"]==profiles[t["profile"]] and t["extras"]=={},"roots/extras")
    env["extra"]=""
    return env

def diagnose(target_bytes,target_sha256):
    """Independent root traversal; output concrete missing/unsupported/incompatible claims."""
    b=structural()
    require(b.digest(target_sha256) and type(target_bytes) is bytes and len(target_bytes)<=b.LIMIT
            and b.sha(target_bytes)==target_sha256,"target pin")
    nodes,meta,profiles=b.load_fixed()
    t=b.parse(target_bytes);env=target_contract(t,profiles,b)
    reached=set();todo=list(t["roots"]);missing_roots=sorted(set(todo)-nodes.keys())
    missing=[];bad=[];unsupported=[];edges=[];python_bad=[]
    while todo:
        parent=todo.pop()
        if parent in reached or parent not in nodes:continue
        reached.add(parent);m=meta[parent]
        try:
            if not specifier(env["python_full_version"],m["requires_python"]):
                python_bad.append(parent)
        except ValueError as err:unsupported.append(dict(parent=parent,index=None,reason=str(err)))
        for i,req in enumerate(m["requires_dist"]):
            try:
                child,spec,active=dependency(req,env)
                edges.append(dict(parent=parent,index=i,child=child,active=active))
                if not active:continue
                if child not in nodes:
                    missing.append(dict(parent=parent,index=i,child=child));continue
                todo.append(child)
                if not specifier(meta[child]["version"],spec):
                    bad.append(dict(parent=parent,index=i,child=child,requirement=req,locked_version=meta[child]["version"]))
            except ValueError as err:unsupported.append(dict(parent=parent,index=i,reason=str(err)))
    return dict(profile=t["profile"],nodes=sorted(reached),edges=sorted(edges,key=lambda x:(x["parent"],x["index"])),
        missing_roots=missing_roots,missing_active_edges=missing,incompatible_versions=bad,
        incompatible_python=python_bad,unsupported=unsupported,
        bounded_semantic_consistent=not any((missing_roots,missing,bad,python_bad,unsupported)),
        selected_closure_verified=False,target_environment_authenticated=False,
        artifact_bytes_verified=False,actual_install_verified=False,native_linkage_verified=False,
        sbom_verified=False,execution_permission=False,redistribution_permission=False,formal_g0_accepted=False)

def validate(*,receipt_bytes,receipt_sha256,target_bytes,target_sha256):
    b=structural()
    result=b.validate(receipt_bytes=receipt_bytes,receipt_sha256=receipt_sha256,
                      target_bytes=target_bytes,target_sha256=target_sha256)
    d=diagnose(target_bytes,target_sha256)
    require(d["bounded_semantic_consistent"],"independent dependency gaps")
    r=b.parse(receipt_bytes)
    require(sorted(n["name"] for n in r["nodes"])==d["nodes"],"independent node mismatch")
    supplied={(e["parent"],e["index"]):(e["child"],e["marker_decision"]=="active") for e in r["decisions"]}
    actual={(e["parent"],e["index"]):(e["child"],e["active"]) for e in d["edges"]}
    require(supplied==actual,"independent marker decision mismatch")
    return dict(result,bounded_marker_version_consistent=True,actual_install_verified=False,
                marker_version_semantics_verified=False)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check-source-pins",action="store_true")
    modes.add_argument("--diagnose",action="store_true")
    modes.add_argument("--validate",action="store_true")
    parser.add_argument("--target",type=Path)
    parser.add_argument("--target-sha256")
    parser.add_argument("--receipt",type=Path)
    parser.add_argument("--receipt-sha256")
    a=parser.parse_args(argv)
    try:
        b=structural()
        if a.check_source_pins:
            require(all(v is None for v in (a.target,a.target_sha256,a.receipt,a.receipt_sha256)),"source-only mode")
            b.load_fixed()
            out=dict(fixed_source_pins_verified=len(b.PINS)+1,formal_g0_accepted=False,
                     selected_closure_verified=False)
            code=0
        else:
            require(a.target is not None and b.digest(a.target_sha256),"target pin required")
            target=b.bounded_read(a.target)
            if a.diagnose:
                require(a.receipt is None and a.receipt_sha256 is None,"diagnosis does not read receipt")
                out=diagnose(target,a.target_sha256)
                code=0 if out["bounded_semantic_consistent"] else 2
            else:
                require(a.receipt is not None and b.digest(a.receipt_sha256)
                        and a.target.resolve()!=a.receipt.resolve(),"distinct receipt pin required")
                out=validate(target_bytes=target,target_sha256=a.target_sha256,
                             receipt_bytes=b.bounded_read(a.receipt),receipt_sha256=a.receipt_sha256)
                code=0
        print(json.dumps(out,sort_keys=True,allow_nan=False))
        return code
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError) as exc:
        print(json.dumps(dict(bounded_semantic_consistent=False,selected_closure_verified=False,
                              formal_g0_accepted=False,error=type(exc).__name__)))
        return 2

if __name__=="__main__":sys.exit(main())

