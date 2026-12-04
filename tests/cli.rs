use sha2::{Digest, Sha256};
use std::{fs, process::Command};

fn immutable_file_uri(path: &std::path::Path) -> String {
    let canonical = path
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let canonical = if let Some(rest) = canonical.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = canonical.strip_prefix("//?/") {
        rest.to_owned()
    } else {
        canonical
    };
    let normalized = if canonical.starts_with("//") {
        canonical.trim_start_matches('/').to_owned()
    } else if canonical.as_bytes().get(1) == Some(&b':') {
        format!("/{canonical}")
    } else {
        canonical
    };
    let mut encoded = String::new();
    for byte in normalized.bytes() {
        if byte.is_ascii_alphanumeric() || b"/:-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("file://{encoded}?mode=ro&immutable=1")
}

#[test]
fn offline_cli_import_lookup_and_fail_closed() {
    let dir = std::env::temp_dir().join(format!(
        "lexigen-cli-{}-{} #uri%test",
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
    let uri = immutable_file_uri(&db);
    assert!(uri.contains("%20"));
    assert!(uri.contains("%23"));
    assert!(uri.contains("%25"));
    let before_uri = fs::read(&db).unwrap();
    let uri_lookup = run(&["lookup", uri.as_str(), "run"]);
    assert!(
        uri_lookup.status.success(),
        "{}",
        String::from_utf8_lossy(&uri_lookup.stderr)
    );
    let uri_lookup_value: serde_json::Value = serde_json::from_slice(&uri_lookup.stdout).unwrap();
    assert_eq!(uri_lookup_value, value);
    let plain_history = run(&["history", d, "missing"]);
    let uri_history = run(&["history", uri.as_str(), "missing"]);
    assert!(plain_history.status.success() && uri_history.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&uri_history.stdout).unwrap(),
        serde_json::from_slice::<serde_json::Value>(&plain_history.stdout).unwrap()
    );
    let plain_export = run(&["export-approved", d, "--local-export"]);
    let uri_export = run(&["export-approved", uri.as_str(), "--local-export"]);
    assert!(plain_export.status.success() && uri_export.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&uri_export.stdout).unwrap(),
        serde_json::from_slice::<serde_json::Value>(&plain_export.stdout).unwrap()
    );
    assert_eq!(fs::read(&db).unwrap(), before_uri);
    let result = run(&["context-candidates", d, "run", "run"]);
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["outcome"], "ambiguous");
    assert_eq!(value["candidates"][0]["context_rank"], 1);
    assert_eq!(value["semantic_status"], "unknown");
    assert_eq!(value["selected_existing"], serde_json::json!([]));
    assert!(!run(&["context-candidates", d, "run", ""]).status.success());
    let fixture_db = lexigen::store::Store::open_evaluation_readonly(d).unwrap();
    let groups = (1..=6)
        .flat_map(|s| {
            (0..16).map(move |n| {
                serde_json::json!({
        "case_id":format!("c{s}-{n}"),"group_id":format!("g{s}-{n}"),"primary_stratum":s,
        "split":"dev","query":"run","context":"run"})
            })
        })
        .collect::<Vec<_>>();
    let mut batch = serde_json::json!({"scope":"exposed_development_retrieval_v1",
        "corpus_sha256":fixture_db.corpus_sha256().unwrap(),"provenance_sha256":fixture_db.provenance_sha256().unwrap(),"cases":groups});
    drop(fixture_db);
    let batch_path = dir.join("dev.json");
    fs::write(&batch_path, serde_json::to_vec(&batch).unwrap()).unwrap();
    let b = batch_path.to_str().unwrap();
    let before = fs::read(&db).unwrap();
    let result = run(&["dev-retrieve", d, b]);
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["observations"].as_array().unwrap().len(), 96);
    assert_eq!(
        value["observations"][0]["contextual"][0],
        serde_json::json!(["fixture", "one"])
    );
    assert_eq!(value["human_gate"], false);
    let uri_eval = run(&["dev-retrieve", uri.as_str(), b]);
    assert!(uri_eval.status.success(), "{}", String::from_utf8_lossy(&uri_eval.stderr));
    let uri_value: serde_json::Value = serde_json::from_slice(&uri_eval.stdout).unwrap();
    assert_eq!(uri_value, value);
    assert_eq!(fs::read(&db).unwrap(), before);
    batch["cases"][0]["split"] = serde_json::json!("test");
    fs::write(&batch_path, serde_json::to_vec(&batch).unwrap()).unwrap();
    assert!(!run(&["dev-retrieve", d, b]).status.success());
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
    let sql_idx = dir.join("index.vectors.sqlite");
    let si = sql_idx.to_str().unwrap();
    let store = lexigen::store::Store::open(d).unwrap();
    let row = store.all_rows().unwrap().remove(0);
    let hash = |b: &[u8]| format!("{:x}", Sha256::digest(b));
    let blob: Vec<u8> = unit.iter().flat_map(|x| x.to_le_bytes()).collect();
    let rh = hash(&serde_json::to_vec(&row).unwrap());
    let gh = hash(row.gloss.as_bytes());
    let vh = hash(&blob);
    let mut frame = serde_json::to_vec(&[&row.source_id, &row.sense_id, &rh, &gh, &vh]).unwrap();
    frame.push(b'\n');
    let mut profile = artifact(&["run"]);
    for key in ["ordered_text_sha256", "sample_count", "vectors"] {
        profile.as_object_mut().unwrap().remove(key);
    }
    let metadata = serde_json::json!({"schema_version":1,"profile":profile,"row_count":1,"corpus_sha256":store.corpus_sha256().unwrap(),"provenance_sha256":store.provenance_sha256().unwrap(),"index_sha256":hash(&frame)});
    drop(store);
    let conn = rusqlite::Connection::open(si).unwrap();
    conn.execute_batch("CREATE TABLE metadata(id INTEGER PRIMARY KEY,value TEXT); CREATE TABLE vectors(source_id TEXT,sense_id TEXT,row_sha256 TEXT,gloss_sha256 TEXT,vector_sha256 TEXT,vector BLOB,PRIMARY KEY(source_id,sense_id)); PRAGMA user_version=1;").unwrap();
    conn.execute("INSERT INTO metadata VALUES(1,?)", [metadata.to_string()])
        .unwrap();
    conn.execute(
        "INSERT INTO vectors VALUES(?,?,?,?,?,?)",
        rusqlite::params![row.source_id, row.sense_id, rh, gh, vh, blob],
    )
    .unwrap();
    let result = run(&["hybrid-sqlite", d, "run", si, e]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result["candidates"][0]["row"]["word"], "bajra");
    conn.execute("UPDATE vectors SET vector=zeroblob(1536)", [])
        .unwrap();
    assert!(!run(&["hybrid-sqlite", d, "run", si, e]).status.success());
    conn.execute("UPDATE vectors SET vector=?", [blob]).unwrap();
    drop(conn);
    let data=br#"[{"source_id":"fixture","sense_id":"two","word":"melbi","language":"ja","kind":"gismu","gloss":"beautiful"}]"#;
    fs::write(&rows, data).unwrap();
    fs::write(&manifest,serde_json::to_vec(&serde_json::json!({"schema_version":1,"sha256":format!("{:x}",Sha256::digest(data)),"row_count":1,"source_id":"fixture","language":"ja","canonical_url":"https://example.invalid/fixture","revision":"synthetic-2","license_status":"local_use_permitted"})).unwrap()).unwrap();
    assert!(run(&["import", d, m, r]).status.success());
    assert!(!run(&["hybrid", d, "run", i, e]).status.success());
    assert!(!run(&["hybrid-sqlite", d, "run", si, e]).status.success());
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

#[test]
fn non_import_cli_commands_never_create_missing_stores() {
    let dir = std::env::temp_dir().join(format!(
        "lexigen-missing-store-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let cases: &[(&str, &[&str])] = &[
        ("lookup", &["query"]),
        ("propose", &["query"]),
        ("lookup-resident", &[]),
        ("context-candidates", &["query", "context"]),
        ("compose", &["g", "r", "query", "melbi", "nanmu"]),
        ("compose-multi", &["g", "r", "query", "melbi", "nanmu"]),
        (
            "approve",
            &[
                "g",
                "r",
                "melnau",
                "definition",
                "sense",
                "melbi",
                "nanmu",
                "--approve",
            ],
        ),
        (
            "approve-multi",
            &[
                "g",
                "r",
                "melnau",
                "definition",
                "sense",
                "melbi",
                "nanmu",
                "--approve",
            ],
        ),
        ("validate-eval-db", &["manifest", "cases", "exposures"]),
        ("dev-retrieve", &["batch"]),
        ("analyze", &["g", "r", "query", "--baseline"]),
        (
            "analyze-index",
            &["g", "r", "query", "index", "embedding", "--baseline"],
        ),
        ("history", &["sense"]),
        ("edit-approved", &["sense", "1", "definition", "--approve"]),
        ("revoke-approved", &["sense", "1", "--revoke"]),
        ("export-approved", &["--local-export"]),
        ("index-input", &[]),
        ("build-index", &["embeddings"]),
        ("hybrid", &["query", "bundle", "embedding"]),
        ("hybrid-sqlite", &["query", "index", "embedding"]),
    ];
    for (name, tail) in cases {
        let db = dir.join(format!("{name}.sqlite"));
        let mut args = vec![(*name).to_owned(), db.to_string_lossy().into_owned()];
        args.extend(tail.iter().map(|s| (*s).to_owned()));
        let output = Command::new(env!("CARGO_BIN_EXE_lexigen"))
            .args(&args)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "{name} unexpectedly accepted a missing dictionary: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(!db.exists(), "{name} created {}", db.display());
    }

    let uninitialized = dir.join("uninitialized.sqlite");
    drop(rusqlite::Connection::open(&uninitialized).unwrap());
    let before = fs::read(&uninitialized).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_lexigen"))
        .args(["lookup", uninitialized.to_str().unwrap(), "query"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read(&uninitialized).unwrap(), before);
    fs::remove_dir_all(&dir).unwrap();
}
