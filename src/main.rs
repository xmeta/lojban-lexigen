use lexigen::{
    eval, model_retrieval,
    morph::Lexicon,
    semantic, sqlite_vectors,
    store::{Proposal, Store},
};
use serde_json::{json, Value};
use std::{
    error::Error,
    io::{self, BufRead, Write},
    path::Path,
};
type ErrBox = Box<dyn Error + Send + Sync>;

// JSONL v1: one UTF-8 object {"id":u64,"query":string} per LF-terminated
// frame; one compact response, with the same ID, flushed before reading the
// next request. Invalid complete frames get id:null and may be followed by a
// valid request. An oversized or unterminated frame ends the session after an
// error, without draining unlimited input. EOF between frames is clean.
const MAX_FRAME: usize = 8192;
const MAX_QUERY: usize = 1024;
const MAX_RESPONSE: usize = 4 * 1024 * 1024;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LookupRequest {
    id: u64,
    query: String,
}

enum Frame {
    Eof,
    Complete(Vec<u8>),
    Fatal(&'static str),
}

fn read_frame(input: &mut impl BufRead) -> io::Result<Frame> {
    let mut frame = Vec::new();
    loop {
        let bytes = input.fill_buf()?;
        if bytes.is_empty() {
            return Ok(if frame.is_empty() {
                Frame::Eof
            } else {
                Frame::Fatal("unterminated_frame")
            });
        }
        let end = bytes.iter().position(|b| *b == b'\n');
        let len = end.unwrap_or(bytes.len());
        if len > MAX_FRAME - frame.len() {
            return Ok(Frame::Fatal("frame_too_large"));
        }
        frame.extend_from_slice(&bytes[..len]);
        input.consume(len + if end.is_some() { 1 } else { 0 });
        if end.is_some() {
            return Ok(Frame::Complete(frame));
        }
    }
}

fn request_error(id: Option<u64>, code: &str) -> Value {
    json!({"id":id,"error":{"code":code}})
}

// Limit serialized bytes before writing anything to stdout. This is a wire
// limit, not a cap on SQLite's working set or the already-built lookup value.
struct BoundedResponse(Vec<u8>);
impl Write for BoundedResponse {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RESPONSE - self.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response exceeds limit",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn send_response(output: &mut impl Write, response: &Value, id: Option<u64>) -> Result<(), ErrBox> {
    let mut bytes = BoundedResponse(Vec::new());
    if serde_json::to_writer(&mut bytes, response).is_err() {
        bytes.0.clear();
        serde_json::to_writer(&mut bytes, &request_error(id, "response_too_large"))?;
    }
    output.write_all(&bytes.0)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn resident_lookup(
    db: &Store,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), ErrBox> {
    loop {
        let frame = match read_frame(&mut input)? {
            Frame::Eof => return Ok(()),
            Frame::Fatal(code) => {
                send_response(&mut output, &request_error(None, code), None)?;
                return Err(code.into());
            }
            Frame::Complete(bytes) => bytes,
        };
        // Serde structs can also accept positional arrays; JSONL v1 requires
        // an object. Deserialize the original bytes to reject duplicate keys.
        if frame.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            send_response(&mut output, &request_error(None, "invalid_request"), None)?;
            continue;
        }
        let request: LookupRequest = match serde_json::from_slice(&frame) {
            Ok(request) => request,
            Err(_) => {
                send_response(&mut output, &request_error(None, "invalid_request"), None)?;
                continue;
            }
        };
        let id = Some(request.id);
        let response = if request.query.len() > MAX_QUERY
            || request.query.trim().is_empty()
            || request.query.contains('\0')
        {
            request_error(id, "invalid_query")
        } else {
            match db.lookup(&request.query) {
                Ok(result) => json!({"id":request.id,"result":result}),
                Err(_) => request_error(id, "lookup_failed"),
            }
        };
        send_response(&mut output, &response, id)?;
    }
}

fn execute(a: &[String]) -> Result<Value, ErrBox> {
    match a.first().map(String::as_str){
 Some("import") if a.len()==4=>{
 let mut db=Store::open(&a[1])?;let count=db.import(&a[2],&a[3])?;
 Ok(json!({"imported":count,"sources":db.manifests()?}))
 }
 Some("lookup"|"propose") if a.len()==3=>{
 Store::open_lookup_readonly(&a[1])?.lookup(&a[2])
 }
 Some("concept") if a.len()>=5=>{
 let db=Store::open_lookup_readonly(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let roots=a[5..].iter().map(String::as_str).collect::<Vec<_>>();
 lexigen::concept::propose(&db,&lex,&a[4],&roots)
 }
 Some("context-candidates") if a.len()==4=>{
 if !Path::new(&a[1]).is_file(){return Err("dictionary not found".into())}
 lexigen::context_search::compare(&Store::open_lookup_readonly(&a[1])?,&a[2],&a[3])
 }
 Some("dev-retrieve") if a.len()==3=>{
 if !Path::new(&a[1]).is_file(){return Err("dictionary not found".into())}
 lexigen::dev_retrieval::run(&Store::open_evaluation_readonly(&a[1])?,Path::new(&a[2]))
 }
 Some("compose") if a.len()==7=>{
 let db=Store::open_lookup_readonly(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let existing=db.search(&a[4],20)?;
 if !existing.is_empty(){return Ok(json!({"outcome":"ambiguous","candidates":existing,"semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown","approval_status":"unapproved","reason":"existing candidates take priority; review before composing"}))}
 let mut choices=Vec::new();
 for c in lex.generate(&a[5],&a[6])?{
 if !db.search(&c.word,20)?.iter().any(|r|r.word==c.word){choices.push(c)}
 }
 Ok(json!({"outcome":if choices.is_empty(){"abstain"}else{"proposed"},"query":a[4],"candidates":choices,"source":"LLG-G/LLG-R pinned SHA256","morphology_scope":lexigen::morph::MULTI_MORPHOLOGY_SCOPE,"semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown","approval_status":"unapproved","reason":"components supplied by user; snapshot coverage incomplete"}))
 }
 Some("decompose") if a.len()==4=>{
 let lex=Lexicon::open(Path::new(&a[1]),Path::new(&a[2]))?;let choices=lex.decompose(&a[3]);
 Ok(json!({"candidates":choices,"status":if choices.len()==1{"unique_in_supported_scope"}else{"unknown_or_ambiguous"}}))
 }
 Some("approve") if a.len()==10 && a[9]=="--approve"=>{
 let mut db=Store::open_existing(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let p=Proposal{word:a[4].clone(),definition:a[5].clone(),source_id:"approved".into(),sense_id:a[6].clone()};
 db.approve_validated(&p,&lex,[&a[7],&a[8]])?;
 Ok(json!({"approval_status":"approved_local_only","semantic_status":"unknown","place_status":"unknown","word":p.word,"sense_id":p.sense_id,"evidence":db.approval_evidence(&p.sense_id)?}))
 }
 Some("compose-multi") if (7..=11).contains(&a.len())=>{
 let db=Store::open_lookup_readonly(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let roots=a[5..].iter().map(String::as_str).collect::<Vec<_>>();
 let existing=db.search(&a[4],20)?;
 if !existing.is_empty(){return Ok(json!({"outcome":"ambiguous","candidates":existing,"semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown","approval_status":"unapproved","reason":"existing candidates take priority; review before composing"}))}
 let mut choices=Vec::new();
 for c in lex.generate_multi(&roots)? {
 if !db.search(&c.word,20)?.iter().any(|r|r.word==c.word){choices.push(c)}
 }
 Ok(json!({"outcome":if choices.is_empty(){"abstain"}else{"proposed"},"query":a[4],"candidates":choices,"source":"LLG-G/LLG-R pinned SHA256","morphology_scope":lexigen::morph::MULTI_MORPHOLOGY_SCOPE,"semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown","approval_status":"unapproved","reason":"components supplied by user; snapshot coverage incomplete"}))
 }
 Some("decompose-multi") if a.len()==4=>{
 let lex=Lexicon::open(Path::new(&a[1]),Path::new(&a[2]))?;let choices=lex.decompose_multi(&a[3])?;
 Ok(json!({"candidates":choices,"scope":lexigen::morph::MULTI_MORPHOLOGY_SCOPE,"status":if choices.len()==1{"unique_in_supported_scope"}else{"unknown_or_ambiguous"}}))
 }
 Some("approve-multi") if (10..=14).contains(&a.len()) && a.last().is_some_and(|s|s=="--approve")=>{
 let mut db=Store::open_existing(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let p=Proposal{word:a[4].clone(),definition:a[5].clone(),source_id:"approved".into(),sense_id:a[6].clone()};
 let roots=a[7..a.len()-1].iter().map(String::as_str).collect::<Vec<_>>();
 db.approve_multi_validated(&p,&lex,&roots)?;
 Ok(json!({"approval_status":"approved_local_only","semantic_status":"unknown","place_status":"unknown","word":p.word,"sense_id":p.sense_id,"evidence":db.approval_evidence(&p.sense_id)?}))
 }
 Some("validate-eval") if a.len()==4=>{
 let cases=eval::load(Path::new(&a[1]),Path::new(&a[2]),Path::new(&a[3]))?;
 Ok(json!({"contract":"validated","case_count":cases.len(),"quality_status":"unmeasured"}))
 }
 Some("validate-eval-db") if a.len()==5=>{
 let db=Store::open_evaluation_readonly(&a[1])?;
 let count=eval::validate_live(&db,Path::new(&a[2]),Path::new(&a[3]),Path::new(&a[4]))?;
 Ok(json!({"contract":"live_corpus_validated","case_count":count,"human_gate":false,"gates_pass":false}))
 }
 Some("analyze") if a.len()>=6=>{
 let db=Store::open_lookup_readonly(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let decision=if a[5]=="--baseline"{None}else{Some(Path::new(&a[5]))};
 let request=semantic::prepare(&db,&a[4],&a[6..])?;
 semantic::analyze(&db,&lex,request,decision)
 }
 Some("analyze-index") if a.len()>=8=>{
 let db=Store::open_lookup_readonly(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let decision=if a[7]=="--baseline"{None}else{Some(Path::new(&a[7]))};
 let (request,status)=match sqlite_vectors::hybrid(&db,&a[4],Path::new(&a[5]),Path::new(&a[6])){
  Ok(rank)=>{
   let existing=rank["candidates"].as_array().ok_or("invalid rank result")?.iter().map(|v|serde_json::from_value::<lexigen::store::Row>(v["row"].clone())).collect::<Result<Vec<_>,_>>()?;
   let components=rank["components"].as_array().ok_or("invalid component ranks")?.iter().map(|v|serde_json::from_value::<lexigen::store::Row>(v["row"].clone())).collect::<Result<Vec<_>,_>>()?;
   let request=semantic::prepare_with_ranked(&db,&a[4],&a[8..],Some(semantic::RankedInput{
    corpus_sha256:rank["metadata"]["corpus_sha256"].as_str().ok_or("missing corpus digest")?,
    provenance_sha256:rank["metadata"]["provenance_sha256"].as_str().ok_or("missing provenance digest")?,
    existing:&existing,components:&components}))?;
   (request,"validated_index")
  }
  Err(_)=>(semantic::prepare(&db,&a[4],&a[8..])?,"index_unavailable_invalid_or_stale_lexical_fallback")
 };
 let mut result=semantic::analyze(&db,&lex,request,decision)?;
 result["index_status"]=json!(status);
 Ok(result)
 }
 Some("history") if a.len()==3=>Ok(json!({"history":Store::open_lookup_readonly(&a[1])?.approval_history(&a[2])?})),
 Some("edit-approved") if a.len()==6 && a[5]=="--approve"=>{
 let mut db=Store::open_existing(&a[1])?;
 let revision=db.edit_approved(&a[2],a[3].parse()?,&a[4])?;
 Ok(json!({"revision":revision,"sense_id":a[2],"semantic_status":"unknown","place_status":"unknown"}))
 }
 Some("revoke-approved") if a.len()==5 && a[4]=="--revoke"=>{
 let mut db=Store::open_existing(&a[1])?;
 let revision=db.revoke_approved(&a[2],a[3].parse()?)?;
 Ok(json!({"revision":revision,"sense_id":a[2],"approval_status":"revoked"}))
 }
 Some("export-approved") if a.len()==3 && a[2]=="--local-export"=>Ok(json!({"scope":"local_approved_only","entries":Store::open_lookup_readonly(&a[1])?.export_approved()?})),
 Some("index-input") if a.len()==2=>Ok(json!(model_retrieval::index_input(&Store::open_lookup_readonly(&a[1])?)?)),
 Some("build-index") if a.len()==3=>Ok(json!(model_retrieval::build_index(&Store::open_lookup_readonly(&a[1])?,Path::new(&a[2]))?)),
 Some("hybrid") if a.len()==5=>model_retrieval::hybrid(&Store::open_lookup_readonly(&a[1])?,&a[2],Path::new(&a[3]),Path::new(&a[4])),
 Some("hybrid-sqlite") if a.len()==5=>sqlite_vectors::hybrid(&Store::open_lookup_readonly(&a[1])?,&a[2],Path::new(&a[3]),Path::new(&a[4])),
 _=>Err("usage: import DB MANIFEST ROWS | lookup/propose DB QUERY | concept DB GISMU RAFSI QUERY [ROOT...] | lookup-resident DB (JSONL stdin/stdout) | context-candidates DB QUERY CONTEXT | compose[-multi] DB GISMU RAFSI QUERY ROOT... | decompose[-multi] GISMU RAFSI WORD | approve[-multi] DB GISMU RAFSI WORD DEFINITION ID ROOT... --approve | history DB ID | edit-approved DB ID REVISION DEFINITION --approve | revoke-approved DB ID REVISION --revoke | export-approved DB --local-export | validate-eval MANIFEST CASES CORPUS | validate-eval-db DB MANIFEST CASES EXPOSURES | analyze DB GISMU RAFSI QUERY --baseline|DECISION_JSON [HINT...] | analyze-index DB GISMU RAFSI QUERY INDEX QUERY_EMBEDDING --baseline|DECISION_JSON [HINT...] | index-input DB | build-index DB EMBEDDINGS | hybrid/hybrid-sqlite DB QUERY INDEX QUERY_EMBEDDING".into())
 }
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 2 && args[0] == "lookup-resident" {
        let result = Store::open_lookup_readonly(&args[1])
            .and_then(|db| resident_lookup(&db, io::stdin().lock(), io::stdout().lock()));
        if let Err(e) = result {
            eprintln!("{}", json!({"error":e.to_string()}));
            std::process::exit(1);
        }
        return;
    }
    match execute(&args) {
        Ok(v) => println!("{}", serde_json::to_string_pretty(&v).expect("JSON")),
        Err(e) => {
            eprintln!("{}", json!({"error":e.to_string()}));
            std::process::exit(1)
        }
    }
}
