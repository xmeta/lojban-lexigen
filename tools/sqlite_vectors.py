"""Local SQLite FP32 exact-vector sidecar; streaming build and incremental reuse.
Only explicit model preparation in bekko_reference.py uses networking.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import struct
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import bekko_reference as ref

DIM=384
MAX_ROWS=1_000_000
MAX_GLOSS_BYTES=262144
MAX_FIELD_BYTES=262144
COLUMNS=("source_id","sense_id","word","language","kind","gloss")
ROWS_SQL="SELECT "+",".join(COLUMNS)+" FROM senses ORDER BY source_id,sense_id"
PROVENANCE_SQL=(
    "SELECT 'source',sha256,manifest,'','' FROM snapshots ORDER BY sha256",
    "SELECT 'member',s.source_id,s.sense_id,m.sha256,'' FROM snapshot_senses m JOIN senses s ON s.id=m.sense_row ORDER BY s.source_id,s.sense_id,m.sha256",
    "SELECT 'approval',s.sense_id,CAST(MAX(h.revision) AS TEXT),e.evidence,'' FROM senses s JOIN approval_evidence e ON e.sense_row=s.id JOIN approval_history h ON h.sense_id=s.sense_id WHERE s.source_id='approved' GROUP BY s.sense_id,e.evidence ORDER BY s.sense_id",
)
VECTOR_SQL="""SELECT source_id,sense_id,row_sha256,gloss_sha256,vector_sha256,vector FROM vectors
WHERE length(CAST(source_id AS BLOB))<=262144 AND length(CAST(sense_id AS BLOB))<=262144
AND length(row_sha256)=64 AND length(gloss_sha256)=64 AND length(vector_sha256)=64 AND length(vector)=1536
ORDER BY source_id,sense_id"""
SCHEMA="""
CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
CREATE TABLE vectors (
    source_id TEXT NOT NULL, sense_id TEXT NOT NULL,
    row_sha256 TEXT NOT NULL, gloss_sha256 TEXT NOT NULL, vector_sha256 TEXT NOT NULL,
    vector BLOB NOT NULL CHECK(length(vector)=1536),
    PRIMARY KEY(source_id,sense_id)
) WITHOUT ROWID;
PRAGMA user_version=1;
"""
def canonical(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode("utf-8")
def sha(data):
    return hashlib.sha256(data).hexdigest()
def frame(h,fields):
    h.update(canonical(list(fields)));h.update(b"\n")
def open_read(path):
    db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA cache_size=-8192")
    db.execute("BEGIN")
    return db
def digest_ok(s):
    return isinstance(s,str) and len(s)==64 and all(c in "0123456789abcdef" for c in s)
def check_vector(blob):
    if not isinstance(blob,bytes) or len(blob)!=DIM*4:
        raise ValueError("invalid vector length")
    vals=struct.unpack("<384f",blob)
    if not all(math.isfinite(v) for v in vals) or abs(sum(v*v for v in vals)-1)>1e-4:
        raise ValueError("invalid vector")
    return vals
def checked_record(row):
    src,sense,rhash,ghash,vhash,blob=row
    if not all(isinstance(s,str) and s and len(s.encode("utf8"))<=MAX_FIELD_BYTES for s in (src,sense)) or not all(digest_ok(s) for s in (rhash,ghash,vhash)):
        raise ValueError("invalid index metadata")
    check_vector(blob)
    if sha(blob)!=vhash:
        raise ValueError("vector checksum mismatch")
def metadata(conn):
    result=conn.execute("SELECT value FROM metadata WHERE id=1 AND length(CAST(value AS BLOB))<=65536").fetchone()
    if not result or conn.execute("PRAGMA user_version").fetchone()[0]!=1:
        raise ValueError("unsupported index schema")
    m=json.loads(result[0])
    if set(m)!={"schema_version","profile","row_count","corpus_sha256","provenance_sha256","index_sha256"} or m["schema_version"]!=1:
        raise ValueError("invalid metadata")
    if type(m["row_count"]) is not int or not 1<=m["row_count"]<=MAX_ROWS or not all(digest_ok(m[k]) for k in ("corpus_sha256","provenance_sha256","index_sha256")):
        raise ValueError("invalid index count/digest")
    return m
def validate_old(conn):
    m=metadata(conn)
    h=hashlib.sha256();count=0
    for row in conn.execute(VECTOR_SQL):
        checked_record(row)
        frame(h,row[:-1]);count+=1
        if count>MAX_ROWS:
            raise ValueError("index too large")
    if count!=m["row_count"] or conn.execute("SELECT COUNT(*) FROM vectors").fetchone()[0]!=count or h.hexdigest()!=m["index_sha256"]:
        raise ValueError("old index coverage/checksum mismatch")
    return m
def provenance(db):
    h=hashlib.sha256()
    for sql in PROVENANCE_SQL:
        for row in db.execute(sql):
            frame(h,row)
    return h.hexdigest()
def profile(model):
    import numpy as np
    import onnxruntime as ort
    import tokenizers
    rev,digest,_=ref.MODELS[model]
    return dict(model=model,model_revision=rev,model_sha256=digest,tokenizer_sha256=ref.TOKENIZER[0],
                input_template="identity (no prefix)",pooling="attention-mask mean then L2 normalization",
                dimensions=DIM,max_length=ref.MAX_LENGTH,batch_size=1,intra_op_threads=2,inter_op_threads=1,
                runtime=dict(onnxruntime=ort.__version__,numpy=np.__version__,tokenizers=tokenizers.__version__,
                             providers=["CPUExecutionProvider"],python=sys.version.split()[0]))
class Encoder:
    def __init__(self,model):
        import numpy as np
        import onnxruntime as ort
        import tokenizers
        self.np=np
        for path,_,digest,size in ref.paths(model):
            ref.verify(path,digest,size)
        mp,tp=[x[0] for x in ref.paths(model)]
        self.tok=tokenizers.Tokenizer.from_file(str(tp))
        pad=self.tok.token_to_id("[PAD]")
        if pad is None:pad=self.tok.token_to_id("<pad>")
        if pad is None:raise ValueError("missing pad token")
        self.tok.enable_truncation(max_length=ref.MAX_LENGTH)
        self.tok.enable_padding(pad_id=pad,pad_token=self.tok.id_to_token(pad))
        opts=ort.SessionOptions();opts.intra_op_num_threads=2;opts.inter_op_num_threads=1
        self.session=ort.InferenceSession(str(mp),sess_options=opts,providers=["CPUExecutionProvider"])
        self.inputs=self.session.get_inputs()
        if not {"input_ids","attention_mask"}<={i.name for i in self.inputs} or not {i.name for i in self.inputs}<={"input_ids","attention_mask","token_type_ids"}:
            raise ValueError("unsupported inputs")
        self.outputs=[o.name for o in self.session.get_outputs() if len(o.shape)==3 and o.shape[-1]==DIM]
        if len(self.outputs)!=1 or self.session.get_providers()!=["CPUExecutionProvider"]:
            raise ValueError("unsupported outputs/providers")
    def embed(self,text):
        np=self.np
        t=time.perf_counter();enc=self.tok.encode_batch([text])
        fields={"input_ids":[e.ids for e in enc],"attention_mask":[e.attention_mask for e in enc],"token_type_ids":[e.type_ids for e in enc]}
        if any(i.type not in ("tensor(int64)","tensor(int32)") for i in self.inputs):
            raise ValueError("unsupported input dtype")
        feed={i.name:np.asarray(fields[i.name],dtype=np.int64 if i.type=="tensor(int64)" else np.int32) for i in self.inputs}
        mask=np.asarray(fields["attention_mask"],dtype=np.float32)
        tokenize=time.perf_counter()-t;t=time.perf_counter()
        hidden=self.session.run(self.outputs,feed)[0];inference=time.perf_counter()-t;t=time.perf_counter()
        blob=ref.pool(hidden,mask)[0].astype("<f4").tobytes()
        pooling=time.perf_counter()-t
        check_vector(blob)
        return blob,(tokenize,inference,pooling)
def destination_identity(db_path,index_path):
    if not index_path.exists():return None
    if not index_path.is_file() or index_path.stat().st_nlink != 1 or os.path.samefile(db_path,index_path):
        raise ValueError("index aliases source or is not a file")
    # A damaged vector can be rebuilt; an unrecognizable DB cannot be
    # overwritten. Use a new path if metadata/schema itself is destroyed.
    before=index_path.stat()
    conn=open_read(index_path)
    try:
        objects=conn.execute("SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()
        if objects!=[("table","metadata"),("table","vectors")]:
            raise ValueError("destination is not an owned vector index")
        for table,columns in [("metadata",["id","value"]),("vectors",["source_id","sense_id","row_sha256","gloss_sha256","vector_sha256","vector"])]:
            if [r[1] for r in conn.execute("PRAGMA table_info("+table+")")]!=columns:
                raise ValueError("destination has unrelated schema")
        m=metadata(conn);p=m["profile"]
        if not isinstance(p,dict) or p.get("model") not in ref.MODELS:
            raise ValueError("unknown index profile")
        rev,digest,_=ref.MODELS[p["model"]]
        if p.get("model_revision")!=rev or p.get("model_sha256")!=digest or p.get("tokenizer_sha256")!=ref.TOKENIZER[0]:
            raise ValueError("unrecognized index provenance")
    finally:
        conn.close()
    after=index_path.stat()
    identity=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)
    if identity(before)!=identity(after):raise ValueError("destination changed during inspection")
    return identity(after)
def publish(temp,db_path,index_path,expected):
    if expected is None:
        # Atomic no-clobber creation on the same volume; fails if a file
        # appeared since the initial destination check.
        os.link(temp,index_path)
    else:
        if destination_identity(db_path,index_path)!=expected:
            raise ValueError("destination changed during construction")
        os.replace(temp,index_path)

def check_lock_file(path,fd):
    opened=os.fstat(fd)
    named=path.lstat()
    if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(named.st_mode)
            or opened.st_nlink!=1 or named.st_nlink!=1
            or not os.path.samestat(opened,named)
            or getattr(named,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0)):
        raise ValueError("unsafe destination lock file")

@contextmanager
def destination_lock(index_path):
    # Stable sidecar inode, never unlink on release: unlinking a locked file
    # permits a different process to lock a newly created inode at that name.
    # Windows uses a byte-range lock (locking past EOF is supported); POSIX
    # uses flock. Both are released by the kernel on process termination.
    path=index_path.with_name(index_path.name+".lock")
    if path.is_symlink():
        raise ValueError("unsafe destination lock file")
    if path.exists():
        before=path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
                or getattr(before,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0)):
            raise ValueError("unsafe destination lock file")
    flags=os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0)
    fd=os.open(path,flags,0o600)
    locked=False
    try:
        check_lock_file(path,fd)
        if os.name=="nt":
            import msvcrt
            os.lseek(fd,0,os.SEEK_SET)
            msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        locked=True
        check_lock_file(path,fd)
        # No data is written to the lock. Reject pre-existing unrelated files.
        if os.fstat(fd).st_size!=0:
            raise ValueError("nonempty destination lock file")
        yield lambda:check_lock_file(path,fd)
    finally:
        try:
            if locked:
                if os.name=="nt":
                    os.lseek(fd,0,os.SEEK_SET)
                    msvcrt.locking(fd,msvcrt.LK_UNLCK,1)
                else:
                    fcntl.flock(fd,fcntl.LOCK_UN)
        finally:
            os.close(fd)

def build(db_path,index_path,model,rebuild=False):
    db_path=ref.local_path(db_path);index_path=ref.local_path(index_path)
    if not db_path.is_file() or db_path==index_path or not index_path.name.endswith(".vectors.sqlite"):
        raise ValueError("invalid source or index destination")
    index_path.parent.mkdir(parents=True,exist_ok=True)
    with destination_lock(index_path) as check_lock:
        return build_locked(db_path,index_path,model,rebuild,check_lock)

def build_locked(db_path,index_path,model,rebuild,check_lock):
    import psutil
    start=time.perf_counter()
    prof=profile(model)
    expected=destination_identity(db_path,index_path)
    old=None
    # Never overwrite a non-index path accidentally. Rebuild only uses the
    # explicit .vectors.sqlite name and a fresh temporary database.
    if expected is not None and not rebuild:
        old=open_read(index_path)
        try:
            old_meta=validate_old(old)
            if old_meta["profile"]!=prof:
                raise ValueError("old profile mismatch; explicit rebuild required")
        except Exception:
            old.close();raise
    fd,name=tempfile.mkstemp(prefix=".vector-build-",suffix=".sqlite",dir=index_path.parent)
    os.close(fd);temp=Path(name)
    src=None;dst=None
    try:
        src=open_read(db_path)
        dst=sqlite3.connect(temp)
        # 16 KiB pages keep the 1536-byte vector plus identity metadata on
        # page in WITHOUT ROWID tables, avoiding 4 KiB overflow-page overhead.
        dst.execute("PRAGMA page_size=16384")
        dst.execute("PRAGMA cache_size=-8192")
        dst.execute("PRAGMA journal_mode=DELETE")
        dst.executescript(SCHEMA)
        h=hashlib.sha256();h.update(b"[");ih=hashlib.sha256()
        count=reused=encoded=0
        encoder=None
        stages=[0.,0.,0.];load_s=0.;sample_times=[]
        with ref.RssSampler(psutil.Process()) as rss:
            for row in src.execute(ROWS_SQL):
                if any(not isinstance(x,str) or not x or len(x.encode("utf-8"))>MAX_FIELD_BYTES for x in row) or len(row[-1].encode("utf-8"))>MAX_GLOSS_BYTES:
                    raise ValueError("invalid or oversized source row")
                srcid,sense,_,_,_,gloss=row
                row_bytes=canonical(dict(zip(COLUMNS,row)))
                if count:h.update(b",")
                h.update(row_bytes);count+=1
                if count>MAX_ROWS:raise ValueError("explicit corpus row budget exceeded")
                rhash=sha(row_bytes);ghash=sha(gloss.encode("utf-8"))
                prev=old.execute("SELECT source_id,sense_id,row_sha256,gloss_sha256,vector_sha256,vector FROM vectors WHERE source_id=? AND sense_id=?",(srcid,sense)).fetchone() if old else None
                if prev is not None and prev[3]==ghash:
                    blob=prev[-1];reused+=1
                else:
                    if encoder is None:
                        t=time.perf_counter();encoder=Encoder(model);load_s=time.perf_counter()-t
                    blob,times=encoder.embed(gloss)
                    stages=[a+b for a,b in zip(stages,times)]
                    if len(sample_times)<100000:sample_times.append(sum(times))
                    encoded+=1
                record=(srcid,sense,rhash,ghash,sha(blob),blob)
                frame(ih,record[:-1])
                dst.execute("INSERT INTO vectors VALUES(?,?,?,?,?,?)",record)
            if not count:raise ValueError("empty corpus")
            h.update(b"]")
            m=dict(schema_version=1,profile=prof,row_count=count,corpus_sha256=h.hexdigest(),provenance_sha256=provenance(src),index_sha256=ih.hexdigest())
            dst.execute("INSERT INTO metadata VALUES(1,?)",(canonical(m).decode("utf-8"),))
            dst.commit()
            validate_old(dst)
        dst.close();dst=None
        if old:old.close();old=None
        # Source read transaction is held until the complete validated
        # sidecar is ready. Subsequent source changes invalidate at read.
        src.close();src=None
        check_lock()
        publish(temp,db_path,index_path,expected)
        timings=sorted(sample_times)
        quantile=lambda p:timings[math.ceil(p*len(timings))-1] if timings else None
        result={"metadata":m,"reused":reused,"encoded":encoded,"load_s":load_s,
                "tokenize_s":stages[0],"inference_s":stages[1],"pooling_s":stages[2],
                "encoded_stage_p50_s":quantile(.5),"encoded_stage_p95_s":quantile(.95),
                "encoded_stage_sample_n":len(timings),"rss_sampled_peak_bytes":max(rss.samples),
                "rss_sample_count":len(rss.samples),"index_bytes":index_path.stat().st_size,
                "elapsed_s":time.perf_counter()-start,"rss_scope":"sampled 20ms process RSS, not true peak"}
        return result
    finally:
        if src:src.close()
        if dst:dst.close()
        if old:old.close()
        temp.unlink(missing_ok=True)
def self_test():
    class Tests(unittest.TestCase):
        def test_cross_process_lock(self):
            with tempfile.TemporaryDirectory() as tmp:
                target=Path(tmp)/"test.vectors.sqlite"
                target.write_bytes(b"sentinel")
                script=("import sys; from pathlib import Path; "
                        "sys.path.insert(0,sys.argv[1]); "
                        "from sqlite_vectors import destination_lock; "
                        "with_lock=destination_lock(Path(sys.argv[2])); "
                        "with_lock.__enter__(); print('ready',flush=True); "
                        "sys.stdin.read()")
                cmd=[sys.executable,"-B","-c",script,str(Path(__file__).resolve().parent),str(target)]
                with destination_lock(target):
                    result=subprocess.run(cmd,input="",capture_output=True,text=True,timeout=10)
                    self.assertNotEqual(result.returncode,0)
                    self.assertNotIn("ready",result.stdout)
                child=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    # A bounded readiness check, without sleep-based assumptions.
                    import queue
                    import threading
                    ready=queue.Queue()
                    threading.Thread(target=lambda:ready.put(child.stdout.readline()),daemon=True).start()
                    self.assertEqual(ready.get(timeout=10).strip(),"ready")
                    with self.assertRaises(OSError):
                        with destination_lock(target):pass
                    child.kill()
                    child.wait(timeout=10)
                    with destination_lock(target):pass
                    self.assertEqual(target.read_bytes(),b"sentinel")
                finally:
                    if child.poll() is None:child.kill()
                    child.communicate(timeout=10)
        def test_unsafe_lock_alias(self):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);target=root/"test.vectors.sqlite"
                source=root/"source.sqlite";source.write_bytes(b"sentinel")
                lock=target.with_name(target.name+".lock")
                os.link(source,lock)
                with self.assertRaises(ValueError):
                    with destination_lock(target):pass
                self.assertEqual(source.read_bytes(),b"sentinel")
                lock.unlink();lock.write_bytes(b"unrelated")
                with self.assertRaises(ValueError):
                    with destination_lock(target):pass
                self.assertEqual(lock.read_bytes(),b"unrelated")
                lock.unlink();lock.mkdir()
                with self.assertRaises(ValueError):
                    with destination_lock(target):pass
                lock.rmdir()
                try:
                    lock.symlink_to(source)
                except OSError:
                    return # Windows may forbid symlink creation.
                with self.assertRaises(ValueError):
                    with destination_lock(target):pass
                self.assertEqual(source.read_bytes(),b"sentinel")
        def test_vector(self):
            v=struct.pack("<384f",1,*([0]*383))
            self.assertEqual(check_vector(v)[0],1)
            for b in (b"",b"\0"*1536,struct.pack("<384f",float("nan"),*([0]*383))):
                with self.assertRaises(ValueError):check_vector(b)
        def test_corrupt(self):
            db=sqlite3.connect(":memory:");db.executescript(SCHEMA)
            v=struct.pack("<384f",1,*([0]*383))
            row=("s","1","a"*64,"b"*64,sha(v),v)
            h=hashlib.sha256();frame(h,row[:-1])
            m=dict(schema_version=1,profile={},row_count=1,corpus_sha256="c"*64,provenance_sha256="d"*64,index_sha256=h.hexdigest())
            db.execute("INSERT INTO metadata VALUES(1,?)",(canonical(m).decode(),))
            db.execute("INSERT INTO vectors VALUES(?,?,?,?,?,?)",row)
            self.assertEqual(validate_old(db),m)
            db.execute("UPDATE vectors SET vector=?",(struct.pack("<384f",0,1,*([0]*382)),))
            with self.assertRaises(ValueError):validate_old(db)
            db.close()
        def test_rebuild_destination_guard(self):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);source=root/"source.sqlite";target=root/"other.vectors.sqlite"
                source.write_bytes(b"source sentinel")
                conn=sqlite3.connect(target);conn.execute("CREATE TABLE unrelated(value TEXT)");conn.commit();conn.close()
                original=target.read_bytes()
                with self.assertRaises(ValueError):destination_identity(source,target)
                self.assertEqual(target.read_bytes(),original)
                target.unlink();os.link(source,target)
                with self.assertRaises(ValueError):destination_identity(source,target)
                self.assertEqual(source.read_bytes(),b"source sentinel")
                target.unlink();conn=sqlite3.connect(target);conn.executescript(SCHEMA)
                rev,digest,_=ref.MODELS["a8m"]
                m=dict(schema_version=1,profile=dict(model="a8m",model_revision=rev,model_sha256=digest,tokenizer_sha256=ref.TOKENIZER[0]),row_count=1,corpus_sha256="a"*64,provenance_sha256="b"*64,index_sha256="c"*64)
                conn.execute("INSERT INTO metadata VALUES(1,?)",(canonical(m).decode(),));conn.commit();conn.close()
                self.assertIsNotNone(destination_identity(source,target)) # damaged payload remains rebuildable
                fresh=root/"new.vectors.sqlite";temp=root/"temp.sqlite";temp.write_bytes(b"new")
                fresh.write_bytes(b"unrelated")
                with self.assertRaises(FileExistsError):publish(temp,source,fresh,None)
                self.assertEqual(fresh.read_bytes(),b"unrelated")
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--db");p.add_argument("--index");p.add_argument("--model",choices=ref.MODELS)
    p.add_argument("--rebuild",action="store_true")
    a=p.parse_args()
    if a.self_test:return self_test()
    if not all((a.db,a.index,a.model)):p.error("db/index/model required")
    try:
        print(json.dumps(build(a.db,a.index,a.model,a.rebuild),sort_keys=True),flush=True)
        return 0
    except (ValueError,OSError,sqlite3.Error,RuntimeError,ImportError) as e:
        print("local vector operation failed: "+type(e).__name__,file=sys.stderr)
        return 1
if __name__=="__main__":
    sys.exit(main())
