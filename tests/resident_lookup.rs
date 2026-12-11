// canary
//! Synthetic integration tests only. No local corpus or model inputs.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-resident-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("dict.sqlite")
    }
    fn import(&self, rows: Value) {
        let data = serde_json::to_vec(&rows).unwrap();
        let manifest = self.0.join("manifest.json");
        let file = self.0.join("rows.json");
        fs::write(&file, &data).unwrap();
        fs::write(&manifest, serde_json::to_vec(&json!({"schema_version":1,"sha256":format!("{:x}",Sha256::digest(&data)),
            "row_count":rows.as_array().unwrap().len(),"source_id":"fixture","language":"ja",
            "canonical_url":"https://example.invalid/resident","revision":"synthetic","license_status":"local_use_permitted"})).unwrap()).unwrap();
        let result = command()
            .arg("import")
            .arg(self.db())
            .arg(manifest)
            .arg(file)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lexigen"))
}
fn row(id: &str, word: &str, gloss: &str) -> Value {
    json!({"source_id":"fixture","sense_id":id,"word":word,"language":"ja","kind":"gismu","gloss":gloss})
}
fn single(db: &Path, query: &str) -> Value {
    let out = command().arg("lookup").arg(db).arg(query).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn exchange(input: &mut impl Write, output: &mut impl BufRead, bytes: &[u8]) -> Value {
    input.write_all(bytes).unwrap();
    input.flush().unwrap();
    let mut line = String::new();
    assert!(output.read_line(&mut line).unwrap() > 0);
    assert!(line.ends_with('\n'));
    serde_json::from_str(&line).unwrap()
}
fn batch(db: &Path, bytes: &[u8]) -> Output {
    let mut child = command()
        .arg("lookup-resident")
        .arg(db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn resident_reuses_process_and_matches_full_lookup_after_errors_and_commits() {
    let fixture = Fixture::new();
    fixture.import(json!([
        row("one", "bajra", "run"),
        row("two", "melbi", "美しい")
    ]));
    let db = fixture.db();
    let before = fs::read(&db).unwrap();
    let expected_run = single(&db, "run");
    let expected_ja = single(&db, "美しい");
    let expected_missing = single(&db, "unmatchedzz");
    let mut child = command()
        .arg("lookup-resident")
        .arg(&db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    assert_eq!(
        exchange(&mut input, &mut output, b"{\"id\":1,\"query\":\"run\"}\n"),
        json!({"id":1,"result":expected_run})
    );
    for invalid in [
        b"{\n".as_slice(),
        b"[1,\"run\"]\n",
        b"{\"id\":1,\"id\":2,\"query\":\"run\"}\n",
        b"{\"id\":1,\"query\":\"run\",\"write\":true}\n",
        b"{\"id\":-1,\"query\":\"run\"}\n",
        b"\xff\n",
    ] {
        assert_eq!(
            exchange(&mut input, &mut output, invalid),
            json!({"id":null,"error":{"code":"invalid_request"}})
        );
    }
    for query in [" ".to_string(), "x\0y".to_string(), "界".repeat(342)] {
        let mut frame = serde_json::to_vec(&json!({"id":2,"query":query})).unwrap();
        frame.push(b'\n');
        assert_eq!(
            exchange(&mut input, &mut output, &frame),
            json!({"id":2,"error":{"code":"invalid_query"}})
        );
    }
    let mut frame = serde_json::to_vec(&json!({"id":3,"query":"美しい"})).unwrap();
    frame.push(b'\n');
    assert_eq!(
        exchange(&mut input, &mut output, &frame),
        json!({"id":3,"result":expected_ja})
    );
    assert_eq!(
        exchange(
            &mut input,
            &mut output,
            b"{\"id\":4,\"query\":\"unmatchedzz\"}\n"
        ),
        json!({"id":4,"result":expected_missing})
    );
    assert_eq!(
        exchange(&mut input, &mut output, b"{\"id\":1,\"query\":\"run\"}\n"),
        json!({"id":1,"result":expected_run})
    );
    assert_eq!(fs::read(&db).unwrap(), before);
    // A separate committed writer is visible to the next request, proving
    // there is no session-wide snapshot or cached prior result.
    fixture.import(json!([row("three", "cadzu", "run")]));
    let next = single(&db, "run");
    assert_ne!(next, expected_run);
    assert_eq!(
        exchange(&mut input, &mut output, b"{\"id\":1,\"query\":\"run\"}\n"),
        json!({"id":1,"result":next})
    );
    // Corrupt and restore only the synthetic fixture's provenance. A failed
    // lookup must not leave an open transaction or poison the next request.
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TEMP TABLE saved AS SELECT * FROM snapshot_senses; DELETE FROM snapshot_senses;",
    )
    .unwrap();
    assert_eq!(
        exchange(&mut input, &mut output, b"{\"id\":5,\"query\":\"run\"}\n"),
        json!({"id":5,"error":{"code":"lookup_failed"}})
    );
    conn.execute_batch("INSERT INTO snapshot_senses SELECT * FROM saved;")
        .unwrap();
    drop(conn);
    assert_eq!(
        exchange(&mut input, &mut output, b"{\"id\":6,\"query\":\"run\"}\n"),
        json!({"id":6,"result":next})
    );
    let after = fs::read(&db).unwrap();
    drop(input);
    let mut tail = String::new();
    assert_eq!(output.read_line(&mut tail).unwrap(), 0);
    let finished = child.wait_with_output().unwrap();
    assert!(finished.status.success());
    assert!(finished.stderr.is_empty());
    assert_eq!(fs::read(&db).unwrap(), after);
}

#[test]
fn resident_bounded_framing_and_readonly_startup() {
    let fixture = Fixture::new();
    let db = fixture.db();
    let missing = batch(&db, b"");
    assert!(!missing.status.success());
    assert!(missing.stdout.is_empty());
    assert!(!db.exists());
    // Existing empty/version-0 database is not migrated by resident startup.
    drop(rusqlite::Connection::open(&db).unwrap());
    let before = fs::read(&db).unwrap();
    assert!(!batch(&db, b"").status.success());
    assert_eq!(fs::read(&db).unwrap(), before);
    fixture.import(json!([row("one", "bajra", "run")]));
    assert!(batch(&db, b"").status.success());
    let mut frame = vec![b' '; 8192];
    frame.push(b'\n');
    frame.extend_from_slice(b"{\"id\":7,\"query\":\"run\"}\n");
    let out = batch(&db, &frame);
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!({"id":null,"error":{"code":"invalid_request"}}),
            json!({"id":7,"result":single(&db,"run")})
        ]
    );
    for (bytes, code) in [
        (vec![b'x'; 8193], "frame_too_large"),
        (
            b"{\"id\":7,\"query\":\"run\"}".to_vec(),
            "unterminated_frame",
        ),
    ] {
        let out = batch(&db, &bytes);
        assert!(!out.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            json!({"id":null,"error":{"code":code}})
        );
    }
}

#[test]
fn resident_preserves_local_approval_evidence() {
    let fixture = Fixture::new();
    fixture.import(json!([row("one", "bajra", "run")]));
    let db = fixture.db();
    // A deliberately synthetic overlay in an isolated test database. The
    // morphology evidence is a fixture, not a claim of language correctness.
    let evidence = json!({"candidate":{"word":"melnau","components":["melbi","nanmu"],"rafsi":["mel","nau"],"score":0},
        "gismu_sha256":"synthetic","rafsi_sha256":"synthetic","morphology_scope":"synthetic",
        "semantic_status":"unknown","place_status":"unknown"});
    let mut conn = rusqlite::Connection::open(&db).unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute("INSERT INTO senses(source_id,sense_id,word,language,kind,gloss,approved) VALUES('approved','synthetic','melnau','und','lujvo','fixture approval',1)",[]).unwrap();
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO approval_evidence VALUES(?1,?2)",
        rusqlite::params![id, evidence.to_string()],
    )
    .unwrap();
    tx.execute("INSERT INTO approval_history VALUES('synthetic',1,'approved','melnau','fixture approval',?1)",[evidence.to_string()]).unwrap();
    tx.execute(
        "INSERT INTO search_fts(rowid,tokens) VALUES(?1,'melnau fixture approval')",
        [id],
    )
    .unwrap();
    tx.commit().unwrap();
    drop(conn);
    let expected = single(&db, "melnau");
    assert_eq!(expected["candidates"][0]["source_id"], "approved");
    assert_eq!(expected["provenance"][0]["approval"], evidence);
    let before = fs::read(&db).unwrap();
    let out = batch(
        &db,
        b"{\"id\":1,\"query\":\"melnau\"}\n{\"id\":2,\"query\":\"melnau\"}\n",
    );
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!({"id":1,"result":expected}),
            json!({"id":2,"result":expected})
        ]
    );
    assert_eq!(fs::read(&db).unwrap(), before);
}

#[test]
fn resident_oversized_response_is_one_error_and_next_frame_is_processed() {
    let fixture = Fixture::new();
    fixture.import(json!([row("one", "bajra", "run")]));
    let db = fixture.db();
    // Enlarge only synthetic manifest metadata. It appears in both source
    // and candidate provenance arrays, crossing the 4 MiB wire limit.
    let conn = rusqlite::Connection::open(&db).unwrap();
    let raw: String = conn
        .query_row("SELECT manifest FROM snapshots", [], |r| r.get(0))
        .unwrap();
    let mut manifest: Value = serde_json::from_str(&raw).unwrap();
    manifest["revision"] = json!("x".repeat(2 * 1024 * 1024));
    conn.execute("UPDATE snapshots SET manifest=?1", [manifest.to_string()])
        .unwrap();
    drop(conn);
    let out = batch(
        &db,
        b"{\"id\":10,\"query\":\"run\"}\n{\"id\":11,\"query\":\" \"}\n",
    );
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!({"id":10,"error":{"code":"response_too_large"}}),
            json!({"id":11,"error":{"code":"invalid_query"}})
        ]
    );
}
