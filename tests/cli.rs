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
