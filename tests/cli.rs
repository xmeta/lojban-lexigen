use sha2::{Digest, Sha256};
use std::{fs, process::Command};
#[test]
fn offline_cli_import_lookup_and_fail_closed() {
    let dir = std::env::temp_dir().join(format!(
        "lexigen-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let db = dir.join("dict.sqlite");
    let rows = dir.join("rows.json");
    let manifest = dir.join("manifest.json");
    let data=br#"[{"source_id":"fixture","sense_id":"one","word":"bajra","language":"ja","kind":"gismu","gloss":"run"}]"#;
    fs::write(&rows, data).unwrap();
    fs::write(&manifest,serde_json::to_vec(&serde_json::json!({"schema_version":1,"sha256":format!("{:x}",Sha256::digest(data)),"row_count":1,"source_id":"fixture","language":"ja","canonical_url":"https://example.invalid/fixture","revision":"synthetic-1","license_status":"local_use_permitted"})).unwrap()).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_lexigen"))
            .args(args)
            .output()
            .unwrap()
    };
    let (d, m, r) = (
        db.to_str().unwrap(),
        manifest.to_str().unwrap(),
        rows.to_str().unwrap(),
    );
    assert!(run(&["import", d, m, r]).status.success());
    let result = run(&["lookup", d, "run"]);
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["outcome"], "ambiguous");
    assert_eq!(value["candidates"][0]["word"], "bajra");
    let result = run(&["propose", d, "未知概念"]);
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["outcome"], "abstain");
    // Synthetic vectors exercise the full CLI contract, not model quality.
    let ep = dir.join("embedding.json");
    let idx = dir.join("index.json");
    let mut unit = vec![0.0_f32; 384];
    unit[0] = 1.0;
    let artifact = |texts: &[&str]| serde_json::json!({"model":"a8m","model_revision":"c721113d59a1d91b447450324f51c4b3332c924a","model_sha256":"96d8cc6199e96357b21b2fb12f6d7ffd2d4abc7b182fe94b5468fbd6dc819af7","tokenizer_sha256":"8bd47075711f75a143d1b78e01a41cc65c1c591b00d3cfeffc23db07adce1392","input_template":"identity (no prefix)","pooling":"attention-mask mean then L2 normalization","dimensions":384,"max_length":512,"batch_size":1,"intra_op_threads":2,"inter_op_threads":1,"runtime":{"providers":["CPUExecutionProvider"],"onnxruntime":"fixture","numpy":"fixture","tokenizers":"fixture","python":"fixture"},"ordered_text_sha256":format!("{:x}",Sha256::digest(serde_json::to_vec(texts).unwrap())),"sample_count":texts.len(),"vectors":vec![unit.clone();texts.len()]});
    let e = ep.to_str().unwrap();
    let i = idx.to_str().unwrap();
    let result = run(&["index-input", d]);
    assert!(result.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap(),
        serde_json::json!(["run"])
    );
    fs::write(&ep, serde_json::to_vec(&artifact(&["run"])).unwrap()).unwrap();
    let result = run(&["build-index", d, e]);
    assert!(result.status.success());
    fs::write(&idx, result.stdout).unwrap();
    let result = run(&["hybrid", d, "run", i, e]);
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["outcome"], "ambiguous");
    assert_eq!(value["candidates"][0]["row"]["word"], "bajra");
    assert!(!run(&["hybrid", d, "different query", i, e])
        .status
        .success());
    let data=br#"[{"source_id":"fixture","sense_id":"two","word":"melbi","language":"ja","kind":"gismu","gloss":"beautiful"}]"#;
    fs::write(&rows, data).unwrap();
    fs::write(&manifest,serde_json::to_vec(&serde_json::json!({"schema_version":1,"sha256":format!("{:x}",Sha256::digest(data)),"row_count":1,"source_id":"fixture","language":"ja","canonical_url":"https://example.invalid/fixture","revision":"synthetic-2","license_status":"local_use_permitted"})).unwrap()).unwrap();
    assert!(run(&["import", d, m, r]).status.success());
    assert!(!run(&["hybrid", d, "run", i, e]).status.success());
    assert!(!run(&[
        "approve",
        d,
        "missing",
        "missing",
        "fake",
        "definition",
        "id",
        "melbi",
        "nanmu"
    ])
    .status
    .success());
    assert!(!run(&[
        "approve",
        d,
        "missing",
        "missing",
        "fake",
        "definition",
        "id",
        "melbi",
        "nanmu",
        "--approve"
    ])
    .status
    .success());
    fs::remove_dir_all(dir).unwrap();
}
