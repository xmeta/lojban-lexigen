use lexigen::{
    eval, model_retrieval,
    morph::Lexicon,
    store::{Proposal, Store},
};
use serde_json::{json, Value};
use std::{error::Error, path::Path};
type ErrBox = Box<dyn Error + Send + Sync>;
fn execute(a: &[String]) -> Result<Value, ErrBox> {
    match a.first().map(String::as_str){
 Some("import") if a.len()==4=>{
 let mut db=Store::open(&a[1])?;let count=db.import(&a[2],&a[3])?;
 Ok(json!({"imported":count,"sources":db.manifests()?}))
 }
 Some("lookup"|"propose") if a.len()==3=>{
 let db=Store::open(&a[1])?;let hits=db.search(&a[2],20)?;
 let outcome=if hits.is_empty(){"abstain"}else{"ambiguous"};
 let mut provenance=Vec::new();
 for row in &hits {provenance.push(json!({"source_id":row.source_id,"sense_id":row.sense_id,"manifests":db.sense_manifests(&row.source_id,&row.sense_id)?,"approval":if row.source_id=="approved"{db.approval_evidence(&row.sense_id)?}else{None}}));}
 Ok(json!({"outcome":outcome,"query":a[2],"candidates":hits,"provenance":provenance,"sources":db.manifests()?,"retrieval":"lexical_only","semantic_status":"unknown","place_status":"unknown","reason":"retrieval is not semantic equivalence; snapshot absence is not language absence"}))
 }
 Some("compose") if a.len()==7=>{
 let db=Store::open(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let existing=db.search(&a[4],20)?;
 if !existing.is_empty(){return Ok(json!({"outcome":"ambiguous","candidates":existing,"reason":"existing candidates take priority; review before composing"}))}
 let mut choices=Vec::new();
 for c in lex.generate(&a[5],&a[6])?{
 if !db.search(&c.word,20)?.iter().any(|r|r.word==c.word){choices.push(c)}
 }
 Ok(json!({"outcome":if choices.is_empty(){"abstain"}else{"proposed"},"query":a[4],"candidates":choices,"source":"LLG-G/LLG-R pinned SHA256","morphology_scope":"two gismu only; independent verification pending","semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown","approval_status":"unapproved","reason":"components supplied by user; snapshot coverage incomplete"}))
 }
 Some("decompose") if a.len()==4=>{
 let lex=Lexicon::open(Path::new(&a[1]),Path::new(&a[2]))?;let choices=lex.decompose(&a[3]);
 Ok(json!({"candidates":choices,"status":if choices.len()==1{"unique_in_supported_scope"}else{"unknown_or_ambiguous"}}))
 }
 Some("approve") if a.len()==10 && a[9]=="--approve"=>{
 let mut db=Store::open(&a[1])?;
 let lex=Lexicon::open(Path::new(&a[2]),Path::new(&a[3]))?;
 let p=Proposal{word:a[4].clone(),definition:a[5].clone(),source_id:"approved".into(),sense_id:a[6].clone()};
 db.approve_validated(&p,&lex,[&a[7],&a[8]])?;
 Ok(json!({"approval_status":"approved_local_only","semantic_status":"unknown","place_status":"unknown","word":p.word,"sense_id":p.sense_id,"evidence":db.approval_evidence(&p.sense_id)?}))
 }
 Some("validate-eval") if a.len()==4=>{
 let cases=eval::load(Path::new(&a[1]),Path::new(&a[2]),Path::new(&a[3]))?;
 Ok(json!({"contract":"validated","case_count":cases.len(),"quality_status":"unmeasured"}))
 }
 Some("index-input") if a.len()==2=>Ok(json!(model_retrieval::index_input(&Store::open(&a[1])?)?)),
 Some("build-index") if a.len()==3=>Ok(json!(model_retrieval::build_index(&Store::open(&a[1])?,Path::new(&a[2]))?)),
 Some("hybrid") if a.len()==5=>model_retrieval::hybrid(&Store::open(&a[1])?,&a[2],Path::new(&a[3]),Path::new(&a[4])),
 _=>Err("usage: import DB MANIFEST ROWS | lookup/propose DB QUERY | compose DB GISMU RAFSI QUERY ROOT1 ROOT2 | decompose GISMU RAFSI WORD | approve DB GISMU RAFSI WORD DEFINITION ID ROOT1 ROOT2 --approve | validate-eval MANIFEST CASES CORPUS | index-input DB | build-index DB EMBEDDINGS | hybrid DB QUERY INDEX QUERY_EMBEDDING".into())
 }
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match execute(&args) {
        Ok(v) => println!("{}", serde_json::to_string_pretty(&v).expect("JSON")),
        Err(e) => {
            eprintln!("{}", json!({"error":e.to_string()}));
            std::process::exit(1)
        }
    }
}
