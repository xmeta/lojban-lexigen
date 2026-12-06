"""Small, explicitly synthetic Japanese lexicon and bounded morphology.

No corpus, dictionary payload, model, or external package. Root/rafsi pairs
are the examples in the public src/morph.rs test code; Japanese labels are
new synthetic fixture labels, not dictionary quotations. This is not proof
of morphology against the real dictionary or of formal linguistic quality.
"""
import hashlib
import itertools
import json
import unicodedata

SCOPE='public synthetic lexical workflow v3; no production authority'
ROOTS=(('melbi','mel','美しい'),('nanmu','nau','男性'),('namcu',"na'u",'数'),
       ('logji','loj','論理'),('bangu','bau','言語'),('girzu','gri','集団'),('zbasu','zba','作る'))
# The public Rust test also explicitly exercises ban/bau for bangu.
FORMS={w:(r,w[:4],w) for w,r,_ in ROOTS}
FORMS['bangu']=('ban','bau','bang','bangu')
LABELS={w:label for w,_,label in ROOTS}
EXISTING_LUJVO={'lojbaugri':('論理言語集団',('logji','bangu','girzu'))}
WORDS=dict(LABELS,**{w:v[0] for w,v in EXISTING_LUJVO.items()})
INITIAL=set('bl br cf ck cl cm cn cp cr ct dj dr dz fl fr gl gr jb jd jg jm jv kl kr ml mr pl pr sf sk sl sm sn sp sr st tc tr ts vl vr xl xr zb zd zg zm zv'.split())
V='aeiou';C='bcdfgjklmnprstvxz'
SEPARATORS=('の','と','な','・',' ','、')
MAX_STATES=100000


def require(ok,reason):
    if not ok:raise ValueError(reason)


def canonical(d):return json.dumps(d,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def fixture_digest():return sha(canonical(dict(scope=SCOPE,roots=ROOTS,forms=FORMS,existing_lujvo=EXISTING_LUJVO)))


def text(value,limit=160):
    require(type(value) is str and 0<len(value)<=limit and value.strip()==value
            and unicodedata.normalize('NFC',value)==value and all(c.isprintable() and unicodedata.category(c) not in ('Cc','Cf','Cs','Zl','Zp') for c in value),'fixture text')
    return value


def pair(a,b):
    return a!=b and not (a in 'bdgjvz' and b in 'cfkpstx' or a in 'cfkpstx' and b in 'bdgjvz') and not (a in 'cjsz' and b in 'cjsz') and a+b not in ('xc','xk','cx','kx','mz')


def form(s):
    n=len(s)
    if n==3:
        a,b,d=s
        if a in C and b in V and d in C:return 5
        if a+b in INITIAL and d in V:return 7
        if a in C and b+d in ('ai','au','ei','oi'):return 8
    if n==4:
        a,b,d,e=s
        if a in C and b in V and d=="'" and e in V:return 6
        if a in C and b in V and d in C and e in C and pair(d,e):return 2
        if a+b in INITIAL and d in V and e in C:return 4
    if n==5:
        a,b,d,e,f=s
        if a in C and b in V and d in C and e in C and f in V and pair(d,e):return 1
        if a+b in INITIAL and d in V and e in C and f in V:return 3
    return None


def position(f,last):return f in ((1,3,6,7,8) if last else (2,4,5,6,7,8))


def join(rafsi):
    # Bounded port of the pinned public Rust join_multi rule, no Rust run.
    n=len(rafsi);fs=[form(x) for x in rafsi]
    require(2<=n<=6 and all(position(f,i==n-1) for i,f in enumerate(fs)),'rafsi position')
    h=['']*(n-1)
    for i in range(n-2,-1,-1):
        x,y=rafsi[i][-1],rafsi[i+1][0]
        if i==0 and fs[0] in (6,8) and (n>2 or fs[1]!=7):h[i]='n' if y=='r' else 'r'
        elif fs[i] in (2,4) or x in C and y in C and not pair(x,y):h[i]='y'
    if fs[0]==5:
        for i in range(n-1):
            if fs[i]!=5:break
            if h[i]=='y':
                if i>0:h[0]='y'
                break
            if rafsi[i][-1]+rafsi[i+1][0] not in INITIAL:break
            if i+2==n and fs[i+1]==1:
                if rafsi[i+1][2:4] in INITIAL:h[0]='y'
                break
    word=''.join(x+(h[i] if i<n-1 else '') for i,x in enumerate(rafsi))
    score=1000*len(word)-500*word.count("'")+100*sum(bool(x) for x in h)-10*sum(fs)-sum(c in V for c in word)
    return word,score


def decompose(word,budget=None):
    if type(word) is not str or not 6<=len(word)<=30 or not word.isascii():return []
    remaining=[MAX_STATES] if budget is None else budget;out=[]
    def walk(pos,roots,rafsi):
        remaining[0]-=1;require(remaining[0]>=0,'morphology budget')
        if pos==len(word):
            if len(roots)>=2 and all(position(form(r),i==len(rafsi)-1) for i,r in enumerate(rafsi)) and join(rafsi)[0]==word:
                out.append((tuple(roots),tuple(rafsi)))
            return
        if len(roots)==6:return
        for root,forms in FORMS.items():
            for r in forms:
                if not word.startswith(r,pos):continue
                end=pos+len(r)
                if not position(form(r),end==len(word)):continue
                walk(end,roots+[root],rafsi+[r])
                if end<len(word)-1 and word[end] in 'yrn':walk(end+1,roots+[root],rafsi+[r])
    walk(0,[],[]);return sorted(set(out))


def generate(roots):
    require(type(roots) is list and 2<=len(roots)<=6 and all(type(w) is str and w in FORMS for w in roots),'known fixture roots')
    budget=[MAX_STATES];out={}
    choices=[[r for r in FORMS[w] if position(form(r),i==len(roots)-1)] for i,w in enumerate(roots)]
    for rs in itertools.product(*choices):
        budget[0]-=1;require(budget[0]>=0,'morphology budget')
        word,score=join(rs);ds=decompose(word,budget)
        if ds==[(tuple(roots),rs)]:out[word]=dict(word=word,components=list(roots),rafsi=list(rs),score=score)
    return sorted(out.values(),key=lambda d:(d['score'],d['word']))[:12]


def row(w):
    return dict(source_id='public-synthetic-v3',sense_id='fixture-'+w,word=w,language='ja',kind='gismu' if w in LABELS else 'lujvo',gloss=WORDS[w])


def search(query):
    text(query);exact=[w for w in WORDS if query in (w,WORDS[w])]
    found=[w for w in WORDS if WORDS[w] in query or w in query]
    # Whole-string segmentation, ordered and unambiguous. Unknown residual
    # characters are never dropped to create a seemingly supported compound.
    def walk(s,parts):
        if not s:return [parts]
        if len(parts)>=6:return []
        out=[]
        for w,label in LABELS.items():
            for token in (label,w):
                if not s.startswith(token):continue
                rest=s[len(token):]
                if not rest:out.append(parts+[w]);continue
                for sep in ('',*SEPARATORS):
                    if rest.startswith(sep) and len(rest)>len(sep):out.extend(walk(rest[len(sep):],parts+[w]))
                if len(out)>1:return out[:2]
        return out
    parts=walk(query,[]);roots=parts[0] if len(parts)==1 and 2<=len(parts[0])<=6 else []
    # A known compound with the same fixture components is a nonexact
    # existing candidate, not an automatically correct semantic answer.
    for w,(_,components) in EXISTING_LUJVO.items():
        if tuple(roots)==components and w not in found:found.append(w)
    return dict(scope=SCOPE,fixture_sha256=fixture_digest(),query=query,exact=exact,existing=[row(w) for w in (exact or found)],components=roots)


def validate_candidate(candidate,roots):
    require(type(candidate) is dict and candidate in generate(roots) and candidate['word'] not in WORDS,'candidate not in new generated census')
    require(decompose(candidate['word'])==[(tuple(roots),tuple(candidate['rafsi']))],'candidate reverse decomposition')
    return candidate
