"""Bounded metadata-only semantic preflight for the fixed G0 declaration set.

Not a PEP 508/440 implementation or dependency solver. The only target is
the existing pinned Linux x86_64 CPython 3.12 target, without requested extras.
Every marker is evaluated; dependency extras and prerelease constraints in
marker-INACTIVE declarations are recorded as dormant, never resolved.
Active extras, direct references, unsupported syntax/version semantics fail
closed. No package import, installation, archive or environment inspection.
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

if __name__=="__main__":
    sys.dont_write_bytecode=True

ROOT=Path(__file__).resolve().parents[1]
FIXED_VALIDATOR=("722e35f39535da661265cfe0d7d3076df873ccf0",
                 "d25e1558a23c504f48da5fe6a5ff951fc13a51235a588411c6c969b3cef54347")
SOURCE_LIMIT=65536
SCOPE="fixed public declaration subset semantic consistency; metadata only"
RELEASE=r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,7}"
NAME=r"[A-Za-z0-9][A-Za-z0-9_.-]*"
SPEC=re.compile(r"(~=|==|!=|<=|>=|<|>)\s*("+RELEASE+r")(?:([.]?\*)|(a[0-9]{1,8}))?",re.ASCII)
TEXT_VARS={"implementation_name","os_name","platform_machine","platform_python_implementation",
           "platform_system","sys_platform","extra"}
VERSION_VARS={"python_version","python_full_version","implementation_version"}
TOKEN=re.compile(r"""\s*(?:(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<op>==|!=|<=|>=|<|>)|(?P<str>'[A-Za-z0-9_.-]*'|"[A-Za-z0-9_.-]*")|(?P<paren>[()]))""",re.ASCII)
def require(ok,why):
    if not ok:raise ValueError(why)


def pinned_source(path,pin):
    """Read only a bounded regular source, never execute to obtain its pin."""
    path=Path(path).absolute()
    for part in (*reversed(path.parents),path):
        info=part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not
                (getattr(info,"st_file_attributes",0)&0x400),"semantic source symlink/reparse")
    before=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode)
            and 0<before.st_size<=SOURCE_LIMIT,"semantic source path/size")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    def identity(info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_size,info.st_mtime_ns,
                getattr(info,"st_file_attributes",0))
    with os.fdopen(os.open(path,flags),"rb") as f:
        opened=os.fstat(f.fileno())
        require(identity(before)==identity(opened),"semantic source changed")
        data=f.read(SOURCE_LIMIT+1)
        after=os.fstat(f.fileno())
        require(identity(opened)==identity(after) and opened.st_ctime_ns==after.st_ctime_ns
                and len(data)==opened.st_size,
                "semantic source changed")
    # Windows lstat and fstat can report different ctime semantics; compare
    # ctime only between observations made with the same API.
    final=path.lstat()
    require(identity(before)==identity(final) and before.st_ctime_ns==final.st_ctime_ns,
            "semantic source changed")
    blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    require((blob,hashlib.sha256(data).hexdigest())==pin,"semantic validator source pin")
    return data


def load_base(root):
    path=root/"tools/g0_selected_closure_receipt.py"
    data=pinned_source(path,FIXED_VALIDATOR)
    # Do not consult sys.modules, import hooks or bytecode caches for the base.
    module=types.ModuleType("_fixed_g0_selected_closure_receipt")
    module.__file__=str(path)
    exec(compile(data,str(path),"exec",dont_inherit=True),module.__dict__)
    require(module.ROOT==root and module.__file__==str(path),"semantic validator source path")
    return module


base=load_base(ROOT)


def source_pin():
    path=ROOT/"tools/g0_selected_closure_receipt.py"
    require(Path(base.__file__)==path and base.ROOT==ROOT,"semantic validator source path")
    pinned_source(path,FIXED_VALIDATOR)


def release(value):
    require(type(value) is str and re.fullmatch(RELEASE,value,re.ASCII) is not None,"unsupported release version")
    return tuple(int(part) for part in value.split("."))


def compare(left,right):
    n=max(len(left),len(right))
    a=left+(0,)*(n-len(left));b=right+(0,)*(n-len(right))
    return (a>b)-(a<b)


def relation(cmp,op):
    return {"==":cmp==0,"!=":cmp!=0,"<":cmp<0,"<=":cmp<=0,">":cmp>0,">=":cmp>=0}[op]


def parse_specs(text):
    """Recognize the bounded declaration grammar, including dormant aN tails."""
    require(type(text) is str and len(text)<=1024,"specifier size")
    text=text.strip()
    if not text:return []
    if text.startswith("("):
        require(text.endswith(")"),"unsupported specifier parentheses")
        text=text[1:-1].strip()
        require(bool(text),"empty specifier group")
    result=[]
    for item in text.split(","):
        m=SPEC.fullmatch(item.strip())
        require(m is not None,"unsupported specifier syntax")
        op,number,wild,alpha=m.groups()
        require(not wild or (wild==".*" and op in ("==","!=")),"unsupported wildcard")
        number=release(number)
        require(op!="~=" or len(number)>=2,"unsupported compatible release")
        result.append((op,number,bool(wild),bool(alpha)))
    require(len(result)<=16,"specifier count")
    return result


def version_parts(value):
    # The only local label in the fixed evidence is torch's +cpu. Do not
    # interpret local-version specifier matching or any pre/post/dev/epoch.
    require(type(value) is str,"unsupported release version")
    if value.endswith("+cpu"):
        return release(value[:-4]),True
    return release(value),False


def matches_version(value,specs):
    version,local=version_parts(value)
    require(not local or not specs,"unsupported constrained local version")
    require(not any(alpha for _,_,_,alpha in specs),"unsupported prerelease semantics")
    results=[]
    for op,want,wild,_ in specs:
        if wild:
            padded=version+(0,)*max(0,len(want)-len(version))
            same=padded[:len(want)]==want
            results.append(same if op=="==" else not same)
        elif op=="~=":
            prefix=want[:-1]
            padded=version+(0,)*max(0,len(prefix)-len(version))
            results.append(compare(version,want)>=0 and padded[:len(prefix)]==prefix)
        else:
            results.append(relation(compare(version,want),op))
    return all(results)


class Marker:
    def __init__(self,text,env):
        require(type(text) is str and 0<len(text)<=2048,"marker size")
        text=text.strip()
        tokens=[];pos=0
        while pos<len(text):
            m=TOKEN.match(text,pos)
            require(m is not None,"unsupported marker syntax")
            tokens.append((m.lastgroup,m.group(m.lastgroup)))
            pos=m.end()
            require(len(tokens)<=128,"marker token count")
        self.tokens=tokens;self.pos=0;self.env=dict(env,extra="")

    def accept(self,kind,value):
        if self.pos<len(self.tokens) and self.tokens[self.pos]==(kind,value):
            self.pos+=1
            return True
        return False

    def take(self,kind):
        require(self.pos<len(self.tokens) and self.tokens[self.pos][0]==kind,"unsupported marker expression")
        value=self.tokens[self.pos][1];self.pos+=1
        return value

    def atom(self,depth):
        require(depth<=16,"marker depth")
        if self.accept("paren","("):
            value=self.disjunction(depth+1)
            require(self.accept("paren",")"),"unclosed marker group")
            return value
        key=self.take("word");op=self.take("op");literal=self.take("str")[1:-1]
        require(key in TEXT_VARS|VERSION_VARS and key in self.env,"unsupported marker variable")
        if key in VERSION_VARS:
            return relation(compare(release(self.env[key]),release(literal)),op)
        require(op in ("==","!="),"unsupported string marker operator")
        if key=="extra":
            require(not literal or re.fullmatch(NAME,literal,re.ASCII) is not None,"unsupported extra literal")
            literal=base.norm(literal) if literal else ""
        # Only non-version string environment values used by this fixed target.
        value=self.env[key]
        require(type(value) is str and (not value or re.fullmatch(r"[A-Za-z0-9_.-]+",value,re.ASCII) is not None)
                and not re.fullmatch(RELEASE,value,re.ASCII),"unsupported string marker value")
        return value==literal if op=="==" else value!=literal

    def conjunction(self,depth):
        value=self.atom(depth)
        while self.accept("word","and"):
            other=self.atom(depth)  # NEVER short-circuit unsupported syntax
            value=value and other
        return value

    def disjunction(self,depth):
        value=self.conjunction(depth)
        while self.accept("word","or"):
            other=self.conjunction(depth)
            value=value or other
        return value

    def evaluate(self):
        value=self.disjunction(0)
        require(self.pos==len(self.tokens),"trailing marker syntax")
        return value


def declaration(text,env):
    require(type(text) is str and 0<len(text)<=4096 and text.count(";")<=1 and "@" not in text,
            "unsupported requirement/direct reference")
    head,sep,marker=text.partition(";")
    match=re.fullmatch(r"\s*("+NAME+r")\s*(?:\[([^\]]+)\]\s*)?(.*?)\s*",head,re.ASCII)
    require(match is not None,"unsupported requirement syntax")
    name,extras,spec=match.groups()
    if extras is not None:
        names=[base.norm(x.strip()) for x in extras.split(",")]
        require(len(names)==len(set(names)) and len(names)<=16,"unsupported extra list")
    specs=parse_specs(spec)
    active=Marker(marker,env).evaluate() if sep else True
    if active:
        require(extras is None,"active dependency extras unsupported")
        require(not any(alpha for _,_,_,alpha in specs),"unsupported prerelease semantics")
    return base.norm(name),active,specs,extras is not None


def validate(*,receipt_bytes,receipt_sha256,target_bytes,target_sha256):
    source_pin()
    result=base.validate(receipt_bytes=receipt_bytes,receipt_sha256=receipt_sha256,
                         target_bytes=target_bytes,target_sha256=target_sha256)
    require(result["structural_metadata_consistent"] is True,"structural preflight required")
    nodes,meta,_=base.load_fixed()
    t=base.parse(target_bytes);r=base.parse(receipt_bytes);env=t["environment"]
    selected={n["name"]:n for n in r["nodes"]}
    python_checks=0;marker_checks=0;version_checks=0;unconstrained=0
    dormant_extras=0;dormant_prerelease=0;inactive=0;python_unconstrained=0
    for name,n in selected.items():
        version_parts(n["version"])
        rp=meta[name]["requires_python"]
        require(rp is None or (type(rp) is str and bool(rp.strip())),"unsupported Requires-Python")
        specs=[] if rp is None else parse_specs(rp)
        require(matches_version(env["python_full_version"],specs),"Requires-Python mismatch:"+name)
        python_checks+=1
        python_unconstrained+=int(rp is None)
    for edge in r["decisions"]:
        parent=edge["parent"];index=edge["index"]
        req=meta[parent]["requires_dist"][index]
        child,active,specs,extras=declaration(req,env)
        require(child==edge["child"],"semantic child mismatch")
        require(edge["marker_decision"]==("active" if active else "inactive"),
                "marker decision mismatch:"+parent+":"+str(index))
        marker_checks+=1
        if active:
            require(child in selected and matches_version(nodes[child]["version"],specs),
                    "version decision mismatch:"+parent+":"+str(index))
            version_checks+=1
            unconstrained+=int(not specs)
        else:
            inactive+=1
            dormant_extras+=int(extras)
            dormant_prerelease+=int(any(alpha for _,_,_,alpha in specs))
    require(python_checks==result["selected_nodes"] and marker_checks==result["declaration_edges"]
            and version_checks==result["active_declaration_edges"],"semantic census mismatch")
    source_pin()
    # Keep the legacy broad semantic/closure gates false; this restricted
    # consistency result cannot be mistaken for general standards compliance.
    return dict(result,scope=SCOPE,bounded_marker_version_consistent=True,
        receipt_sha256=receipt_sha256,target_sha256=target_sha256,
        requires_python_checks=python_checks,requires_python_absent=python_unconstrained,
        marker_checks=marker_checks,active_version_checks=version_checks,
        active_unconstrained=unconstrained,inactive_version_not_evaluated=inactive,
        inactive_dependency_extras_not_evaluated=dormant_extras,
        inactive_prerelease_constraints_not_evaluated=dormant_prerelease,
        general_pep508_pep440_compliance=False,solver_executed=False)


class Once(argparse.Action):
    def __call__(self,parser,namespace,values,option_string=None):
        if getattr(namespace,self.dest,None) is not None:parser.error("duplicate argument")
        setattr(namespace,self.dest,values)


def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    for key in ("receipt","target"):
        p.add_argument("--"+key,type=Path,required=True,action=Once)
        p.add_argument("--"+key+"-sha256",required=True,action=Once)
    args=p.parse_args(argv)
    try:
        result=validate(receipt_bytes=base.bounded_read(args.receipt),receipt_sha256=args.receipt_sha256,
                        target_bytes=base.bounded_read(args.target),target_sha256=args.target_sha256)
    except (ValueError,OSError,TypeError,KeyError,RecursionError,OverflowError):
        print("bounded metadata semantic preflight rejected",file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
