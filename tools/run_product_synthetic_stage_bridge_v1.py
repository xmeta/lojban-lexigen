"""Bounded synthetic display-parity bridge; no internal receipt authentication.

Trusted interpreter and repository, fixed children only. Stage is read-only;
v4 independently recomputes its own receipt and owns disposable transactions.
Bounded adoption/edit/revoke and readback are exposed here, not in the stage.
No recovery, persistent DB or authority. Trusted Python/repository required.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import stat
import subprocess
import sys
import threading
import unicodedata

ROOT=Path(os.path.abspath(__file__)).parents[1]
NAME='run_product_synthetic_stage_bridge_v1.py'
STAGE='run_product_synthetic_readonly_stage_v3.py'
WORK='run_product_synthetic_indexed_workflow_v4.py'
PINS={
    STAGE:('b9ae11c6697a4eea327eefd94351ddbc2520ad68','98801ead5ef02fe0d1b020ec952ce5ef8de5d8bac357674c6979b41414a08876'),
    WORK:('8640911e0cef7b65cdcda4e330a6f294f2fa90fb','1375f4207f42b6630988246393b9a13145f018722df92c06da29dfd9bb7128b8'),
}
COMMON='actual_dictionary_used actual_morphology_verified actual_native_search_verified dictionary_rights_verified execution_authorized formal_g0_accepted formal_gate freeze freeze_allowed global_execution_enforcement historical_v2_receipt_authenticated mutation_authorized production_authorized redistribution_authorized'.split()
EXTRA={STAGE:'actual_model_used adoption_eligible identity_authenticated official_admission_executed'.split(),
       WORK:'actual_runtime_use_verified prior_v3_receipt_authenticated user_identity_authenticated'.split()}
FLAGS={k:False for k in set(COMMON+EXTRA[STAGE]+EXTRA[WORK])}
FLAGS.update(gold_set_count=0,internal_receipt_authenticated=False)
# official_admission_executed is not a bridge claim; v4 performs its denial diagnostic.
MAX_LINE=16384
TIMEOUT=120
LOSS_PIN=('a453f4381404658d2080f771b924a166d07cccfa','e16e2da52d4553f2931cbbe9c2cf9314d28e1869570bfdacebeecd2596bb071c')
# Send verified code bytes through the new child's pipe before user input.
# The executable source is never reread from an unpinned child path. The
# filename/argv retain the existing fixed-entrypoint contract for the child.
BOOTSTRAP=r'''
import hashlib,sys
from pathlib import Path
path,mode,size,blob,pin=sys.argv[1:]
size=int(size)
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
        and 0<size<=2**20):
    raise SystemExit(2)
raw=sys.stdin.buffer.read(size)
if len(raw)!=size or (hashlib.sha1(b'blob '+str(size).encode()+b'\0'+raw).hexdigest(),
                      hashlib.sha256(raw).hexdigest())!=(blob,pin):
    raise SystemExit(2)
sys.argv=[path,mode]
globals()['__file__']=path
exec(compile(raw,path,'exec',dont_inherit=True),globals())
'''

def require(ok):
    if not ok:raise ValueError('bridge denied')

def canonical(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf8')

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d);d[k]=v
    return d

def capture(name,expected=None):
    require(name in PINS or (name=='test_product_synthetic_custodian_loss_v5.py' and expected==LOSS_PIN))
    expected=PINS[name] if name in PINS else expected
    path=ROOT/'tools'/name
    for p in (*reversed(path.parents),path):
        st=p.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400))
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and path.resolve()==path and 0<st.st_size<=2**20)
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        before=os.fstat(f.fileno());raw=f.read(2**20+1);after=os.fstat(f.fileno())
    final=path.lstat()
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,'st_file_attributes',0))
    require(all(s.st_nlink==1 for s in (st,before,after,final)) and identity(st)==identity(before)==identity(after)==identity(final) and st.st_ctime_ns==final.st_ctime_ns and before.st_ctime_ns==after.st_ctime_ns)
    require(len(raw)==st.st_size and (hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==expected)
    return raw

def pin(name):
    capture(name)
    return ROOT/'tools'/name

def line():
    raw=sys.stdin.buffer.readline(4097)
    require(0<len(raw)<=4096 and raw.endswith(b'\n'))
    s=raw.decode('utf8').removesuffix('\n').removesuffix('\r')
    require(0<len(s)<=512 and s.strip()==s and unicodedata.normalize('NFC',s)==s and all(c.isprintable() and unicodedata.category(c) not in ('Cc','Cf','Cs','Zl','Zp') for c in s))
    return s

def emit(state,**fields):
    print(json.dumps(dict(状態=state,**fields,**FLAGS),ensure_ascii=False,allow_nan=False,sort_keys=True),flush=True)

class Child:
    def __init__(self,name,mode):
        require((name,mode) in ((STAGE,'review'),(WORK,'synthetic-demo')))
        self.name=name
        self.q=queue.Queue(maxsize=16)
        self.stop=threading.Event()
        raw=capture(name)
        self.p=subprocess.Popen([sys.executable,'-I','-B','-S','-c',BOOTSTRAP,str(ROOT/'tools'/name),mode,str(len(raw)),*PINS[name]],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.thread=threading.Thread(target=self.read,daemon=True);self.thread.start()
        try:
            self.p.stdin.write(raw);self.p.stdin.flush()
        except BaseException:
            self.__exit__(None,None,None);raise
    def read(self):
        try:
            for _ in range(256):
                raw=self.p.stdout.readline(MAX_LINE+1)
                if not raw:
                    self.q.put(None,timeout=TIMEOUT);return
                if len(raw)>MAX_LINE or not raw.endswith(b'\n'):
                    self.q.put(b'',timeout=TIMEOUT);return
                if self.stop.is_set():return
                self.q.put(raw,timeout=TIMEOUT)
            self.q.put(b'',timeout=TIMEOUT)
        except (OSError,queue.Full):pass
    def event(self,state):
        raw=self.q.get(timeout=TIMEOUT)
        require(raw is not None)
        doc=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('constant')))
        states=(state,) if type(state) is str else state
        require(type(doc) is dict and doc['状態'] in states and all(doc[k] is False for k in COMMON+EXTRA[self.name]) and type(doc['gold_set_count']) is int and doc['gold_set_count']==0)
        return doc
    def send(self,s):
        require(self.p.poll() is None)
        self.p.stdin.write((s+'\n').encode('utf8'));self.p.stdin.flush()
    def finish(self,code):
        self.p.stdin.close()
        require(self.q.get(timeout=TIMEOUT) is None and self.p.wait(timeout=TIMEOUT)==code)
    def __enter__(self):return self
    def __exit__(self,*exc):
        self.stop.set()
        try:self.p.stdin.close()
        except OSError:pass
        if self.p.poll() is None:
            # EOF lets the fixed child unwind its owned temporary resources.
            try:self.p.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                self.p.kill();self.p.wait(timeout=10)
        self.p.stdout.close()

def parity(a,b,keys):
    require(all(k in a and k in b for k in keys))
    require(canonical({k:a[k] for k in keys})==canonical({k:b[k] for k in keys}))

def rows(event,generated=False,allow_empty=False):
    r=event['候補']
    require(type(r) is list and (allow_empty or len(r)>0) and len(r)<=(12 if generated else 8))
    keys={'語','構成語','rafsi','スコア'} if generated else {'候補ID','語','語義','出典','語義ID'}
    require(all(type(x) is dict and set(x)==keys for x in r))
    require(len({x['語'] for x in r})==len(r))
    if generated:
        require(all(type(x['スコア']) is int and type(x['構成語']) is list and type(x['rafsi']) is list and 2<=len(x['構成語'])==len(x['rafsi'])<=6 and all(type(v) is str for v in [x['語'],*x['構成語'],*x['rafsi']]) for x in r))
    else:
        require(all(x['候補ID']=='s'+str(i) and all(type(v) is str for v in x.values()) for i,x in enumerate(r)))
    return r

def operation(w,op,word,old,new,history):
    packet=w.event('同意待ち')
    require(packet['操作']==op and packet['語']==word and packet['旧語義']==old and packet['新語義']==new and type(packet['版']) is int and packet['版']==len(history))
    emit('同意待ち',操作=op,語=word,旧語義=old,新語義=new,版=len(history),案内='承認 または 拒否')
    consent=line();require(consent in ('承認','拒否'));w.send(consent)
    if consent=='拒否':
        refusal=w.event('拒否');require(refusal['合成完了件数']==len(history));w.finish(2);return None
    prepared=w.event('承認準備済み');require(prepared['操作']==op)
    emit('承認準備済み',操作=op,案内='専用合成DBのみ。実行 または 拒否')
    execute=line();require(execute in ('実行','拒否'))
    for name in PINS:pin(name)
    w.send(execute)
    if execute=='拒否':
        refusal=w.event('拒否');require(refusal['合成完了件数']==len(history));w.finish(2);return None
    event=w.event('合成実行指示確認');require(event['操作']==op and event['本番認可']=='拒否')
    done=w.event('合成操作完了')
    rev=len(history)+1
    expected_history=history+[{'版':rev,'操作':{'adopt':'採用','edit':'編集','revoke':'取消'}[op],'語':word,'語義':new}]
    expected_lookup=None if op=='revoke' else {'版':rev,'語':word,'語義':new}
    require(done['操作']==op and type(done['版']) is int and done['版']==rev)
    require(canonical(done['履歴'])==canonical(expected_history) and canonical(done['完全一致'])==canonical(expected_lookup))
    emit('合成操作完了',操作=op,版=rev,完全一致=expected_lookup,履歴=expected_history)
    return expected_history,expected_lookup


def lifecycle(w,word,query):
    op='adopt';old=None;new=query;history=[]
    for step in range(8):
        result=operation(w,op,word,old,new,history)
        if result is None:return 2
        history,current=result
        for _ in range(12):
            w.event('操作選択')
            emit('操作選択',案内='履歴、検索 '+word+'、終了'+('、編集 新語義、取消' if current is not None else ''))
            answer=line()
            if answer=='終了':
                w.send(answer);end=w.event('終了');require(type(end['合成完了件数']) is int and end['合成完了件数']==len(history))
                w.finish(0);emit('終了',合成完了件数=len(history));return 0
            if answer=='履歴':
                w.send(answer);h=w.event('履歴');require(canonical(h['履歴'])==canonical(history));emit('履歴',履歴=history);continue
            if answer=='検索 '+word:
                w.send(answer);f=w.event('完全一致検索');require(canonical(f['結果'])==canonical(current));emit('完全一致検索',結果=current);continue
            require(current is not None and step<7)
            old=current['語義']
            if answer=='取消':op='revoke';new=old
            else:
                require(answer.startswith('編集 ') and answer[3:] and answer[3:].strip()==answer[3:] and answer[3:]!=old)
                op='edit';new=answer[3:]
            w.send(answer);break
        else:raise ValueError('read budget')
    raise ValueError('operation budget')


def offline(event,args):
    if event.startswith(('socket.','sqlite3.','ctypes.')) or event in ('os.system','os.exec','os.posix_spawn','os.fork','os.forkpty'):
        raise PermissionError('bridge offline boundary')


def run():
    require(__name__=='__main__')
    for name in PINS:pin(name)
    sys.addaudithook(offline)
    emit('検索待ち',案内='合成語彙の隔離閲覧から別の専用合成操作へ。既存語を優先し、未知入力を拒否。')
    query=line();require(len(query)<=160)
    with Child(STAGE,'review') as s:
        s.event('検索待ち');s.send(query)
        old=s.event(('既存候補レビュー','既存語優先','未対応'))
        initial=old['状態'];existing=rows(old,allow_empty=initial=='未対応')
        dismissal=None;generated=None;chosen_existing=None
        if initial=='既存候補レビュー':
            emit('既存候補レビュー',候補=existing,案内='既存 s番号、全件「除外 s番号 ...」、拒否')
            dismissal=line()
            if dismissal=='拒否':return 2
            if dismissal.startswith('既存 '):
                selected=[x for x in existing if dismissal=='既存 '+x['候補ID']];require(len(selected)==1)
                s.send(dismissal);chosen_existing=s.event('既存語選択')
                require(chosen_existing['生成'] is False and canonical(chosen_existing['候補'])==canonical(selected))
            else:
                parts=dismissal.split(' ')
                require(parts[0]=='除外' and len(parts[1:])==len(existing) and set(parts[1:])=={x['候補ID'] for x in existing})
                s.send(dismissal);generated=s.event('生成候補閲覧');candidates=rows(generated,True)
        s.finish(2 if initial=='未対応' else 0)
    # Independent fresh v4 execution; no user authorization is forwarded yet.
    with Child(WORK,'synthetic-demo') as w:
        w.event('検索待ち');w.send(query)
        denial=w.event('本番実行前検証')
        require(denial['本番']=='拒否' and type(denial['未受入G0']) is int and denial['未受入G0']==8)
        emit('本番実行前検証',本番='拒否',未受入G0=8,案内='v4の本番候補経路は未受入。合成操作のみ。')
        current=w.event(initial);rows(current,allow_empty=initial=='未対応');parity(old,current,('候補',))
        if initial=='未対応':
            w.finish(2);emit('未対応',候補=existing,生成=False);return 2
        if initial=='既存語優先':
            require(old['生成'] is current['生成'] is False)
            w.finish(0);emit('既存語優先',候補=existing,生成=False);return 0
        w.send(dismissal)
        if chosen_existing is not None:
            selected=w.event('既存語選択');parity(chosen_existing,selected,('候補','生成'))
            w.finish(0);emit('既存語選択',候補=selected['候補'],生成=False);return 0
        fresh=w.event('生成候補レビュー');rows(fresh,True)
        parity(generated,fresh,('候補','構成語義','意味','項構造','構文'))
        require(all(fresh[k]=='未確定' for k in ('意味','項構造','構文')))
        emit('表示一致',候補=candidates,構成語義=fresh['構成語義'],案内='表示一致のみ。v4内部receiptはv4自身が再検証。選択 語 または拒否')
        selection=line()
        if selection=='拒否':return 2
        chosen=[x for x in candidates if selection=='選択 '+x['語']]
        require(len(chosen)==1);word=chosen[0]['語']
        w.send(selection);return lifecycle(w,word,query)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('mode',choices=('review-adopt','recover'));a=p.parse_args()
    try:
        sys.stdout.reconfigure(encoding='utf8',errors='strict')
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==ROOT/'tools'/NAME)
        for part in (*reversed(Path(__file__).absolute().parents),Path(__file__).absolute()):
            st=part.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400))
        st=Path(__file__).lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1)
        if a.mode=='recover':
            emit('復旧拒否',db_opened=False,new_db_created=False,custodian_loss_recovery_verified=False);return 2
        result=run()
        if result:emit('拒否')
        return result
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,queue.Empty,subprocess.TimeoutExpired):
        emit('拒否');return 2

if __name__=='__main__':sys.exit(main())

