# Bekko 実モデル参照・オフライン検索スライス B (#5/#8/#9)

**部分実装・単回の実測基準線。品質評価・採用ADRではない。**

## 構成・再現契約
- [a8m](https://huggingface.co/hotchpotch/bekko-embedding-v1-a8m) revision c721113d59a1d91b447450324f51c4b3332c924a
- [a25m](https://huggingface.co/hotchpotch/bekko-embedding-v1-a25m) revision 44f0b8af0f487acd0ccf1a7cb7ae7a29a6dfc09c
- upstream model card declares MIT; bundled/transitive notices and redistribution remain unaudited. Model weights, tokenizer, dictionary rows, local DB/index and evaluation data are excluded from the repository.
- `tools/bekko_reference.py prepare` is the only network step of the adapter. Pinned revision, byte size and SHA-256 verified before accepting artifacts, verified again before inference. No remote code loading.
- Python 3.13.12 / ONNX Runtime 1.24.3 CPUExecutionProvider / numpy 2.3.5 / tokenizers 0.22.2 / psutil 7.2.2; top-level license declarations only. 384 dimensions, max length 512, batch 1, intra-op 2 / inter-op 1; identity input with no prefix, attention-mask mean pooling then L2.
- Rust CLI exports ordered gloss texts (source_id/sense_id order). It binds the reference output to the exact ordered UTF-8 JSON text hash, model profile, full row digest, unique key coverage, finite normalized vectors. `build-index` produces a JSON sidecar; `hybrid` checks current DB state, query text and profile, then uses exact dot products and RRF (k=60, top20 each). Results carry lexical/dense ranks and per-sense provenance; no auto-adoption, meaning/place unknown. The read transaction gives a consistent DB view. Artifacts are local trusted inputs: metadata/hash checks do not prove vector origin cryptographically.
- Store changes invalidate affected index; full rebuild required. JSON sidecar is intentionally transparent, not optimized binary storage or incremental index.
- Japanese against English-only LLG-G can have zero lexical hits; this is not Japanese dictionary support or evidence of absence.

## Reproduction (Windows or POSIX, dependency preparation may use network)
After normalizing the pinned LLG-G as documented in IMPLEMENTATION_STATUS.md, create a fresh local DB and build CLI:
```
python -m pip install numpy==2.3.5 onnxruntime==1.24.3 tokenizers==0.22.2 psutil==7.2.2
python tools/bekko_reference.py self-test
python tools/bekko_reference.py prepare --model a8m
python tools/bekko_reference.py prepare --model a25m
cargo build --locked --offline
```
In a Python shell from the project root, use subprocess bytes to avoid PowerShell redirection encoding changes:
```python
import json, pathlib, subprocess, sys, os
p = pathlib.Path(".local-hybrid-demo")
p.mkdir(exist_ok=False)
exe = str(pathlib.Path("target/debug/lexigen" + (".exe" if os.name == "nt" else "")).resolve())
db = p / "store.sqlite"
def cli(*args):
    return subprocess.check_output([exe, *map(str, args)])
cli("import", db, ".local-llg-normalized/manifest.json", ".local-llg-normalized/rows.json")
texts = p / "texts.json"
texts.write_bytes(cli("index-input", db))
query = "\u7f8e\u3057\u3044\u7537\u6027"
query_input = p / "query.json"
query_input.write_text(json.dumps([query], ensure_ascii=False), encoding="utf-8")
for model in ("a8m", "a25m"):
    corpus = p / (model + "-corpus.json")
    qv = p / (model + "-query.json")
    idx = p / (model + "-index.json")
    for inp, out in ((texts, corpus), (query_input, qv)):
        subprocess.run([sys.executable, "tools/bekko_reference.py", "embed", "--model", model,
                        "--input", str(inp), "--output", str(out)], check=True)
    idx.write_bytes(cli("build-index", db, corpus))
    result = json.loads(cli("hybrid", db, query, idx, qv))
    print(model, result["outcome"], [r["row"]["word"] for r in result["candidates"][:5]])
```
After dependency/model/source preparation, the code path uses local files and CPU; physically disconnected/firewall-isolated acceptance has not been run.

## Observations 2026-12-04 JST
Actual Windows machine Ryzen 7 3700X, RTX 2070 SUPER 8 GiB, physical RAM 34,282,315,776 bytes. CPU reference only; GPU VRAM not measured. LLG-G 1,342 unique rows, normalized rows SHA256 8ed9bb118efc9a632acfa9428614f57e1e53f17818b325ccf16638559f4eadb9. Same ordered gloss input SHA256 d63b9085cae97f4c0e708c88108ed4cd88e370a676d5d3a4a36fbeebcc69fac9. Each model one fresh process, no controlled OS-cache eviction; remaining 1,341 samples nearest-rank percentiles after first sample, variable input lengths. Times include tokenization/inference/pooling per sample but not load or serialization. RSS sampled every 20 ms during embedding before output serialization (not true peak). Index and hybrid timings are separate single debug-build process observations, including file IO/parse and process startup, not warm single-query benchmarks.

| Metric | a8m | a25m |
|---|---:|---:|
| model ONNX bytes | 130099079 | 199300251 |
| tokenizer bytes (each) | 34363442 | 34363442 |
| model/tokenizer load s | 1.496 | 2.263 |
| first sample ms | 5.826 | 22.502 |
| remaining p50 ms | 6.627 | 20.636 |
| remaining p95 ms | 8.798 | 27.673 |
| full corpus encode before write s | 10.627 | 30.533 |
| inference-only total s | 8.327 | 27.380 |
| sampled RSS bytes | 302178304 | 379277312 |
| RSS observations | 465 | 1404 |
| reference output JSON bytes | 11618286 | 11618679 |
| Rust JSON index bytes | 16712281 | 16716490 |
| build-index process s | 1.093 | 1.128 |
| hybrid Japanese process s (precomputed query) | 0.612 | 0.611 |

Japanese smoke "美しい男性": lexical count 0, dense nonempty both; a8m top5 nanmu/nakni/remna/melbi/pluka, a25m melbi/nakni/nanmu/misno/nanla. English smoke "beautiful man": both lexical 4/dense 20; 3 fused candidates present in both ranked lists each. Both outcome ambiguous, no meaning truth claim. Mismatched query artifact rejected. Fixture tests additionally reject stale DB after import and malformed vector/identity. No fixed gold labels used. All 1,342 vectors per model checked finite and unit norm.

## Remaining
- Full Japanese/community dictionaries and their license/snapshot contracts.
- OpenVINO, release-build repeated end-to-end cold/warm including query embedding, index update/rebuild, peak RAM/VRAM, actual gold-based retrieval metrics and preregistered selection rule. No quality/Pareto claim from one run.
- 0.6B/1–2B/4B local generation model, semantic/argument/example validation, full CLL, dictionary editing and expert-qualified human evaluation.
- No external LLM calls in this reference path. Not the final v0.1 zero-cost/offline acceptance.
