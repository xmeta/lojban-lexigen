"""Collect bounded public Hugging Face tree metadata only (never resolve files)."""
import hashlib
import http.client
import json
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
PRIOR = "docs/evidence/g0-runtime-configuration-20261206.json"
PRIOR_PIN = "7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8"
OUTPUT = ROOT / "docs/evidence/g0-model-artifact-metadata-20261206.json"
MAX = 512 * 1024

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def fetch(repo, revision):
    # API tree metadata, NOT model file endpoints. Do not redirect.
    path = f"/api/models/{repo}/tree/{revision}?recursive=true"
    conn = http.client.HTTPSConnection("huggingface.co", timeout=12)
    try:
        conn.request("GET", path, headers={"Accept": "application/json", "Accept-Encoding": "identity"})
        response = conn.getresponse()
        require(response.status == 200 and response.getheader("Link") is None, "metadata response incomplete")
        require("application/json" in response.getheader("Content-Type", ""), "metadata MIME")
        raw = response.read(MAX + 1)
        require(len(raw) <= MAX, "metadata size cap")
    finally:
        conn.close()
    items = json.loads(raw)
    require(type(items) is list and len(items) <= 200, "tree metadata census")
    projected = []
    for x in items:
        row = {k: x[k] for k in ("path", "type", "oid", "size")}
        if "lfs" in x:
            row["lfs"] = {k: x["lfs"][k] for k in ("oid", "size", "pointerSize")}
        projected.append(row)
    require(len({x["path"] for x in projected}) == len(projected), "duplicate tree path")
    return {"url": "https://huggingface.co" + path, "http_status": 200,
            "response_bytes": len(raw), "response_sha256": sha(raw),
            "pagination_link_present": False, "entries": sorted(projected, key=lambda x: x["path"])}

def main():
    prior_raw = (ROOT / PRIOR).read_bytes().replace(b"\r\n", b"\n")
    require(sha(prior_raw) == PRIOR_PIN, "prior runtime evidence pin")
    prior = json.loads(prior_raw)["runtime_selection"]
    profiles = []
    for kind, group in (("qwen", prior["qwen_generation"]), ("bekko", prior["bekko_embedding"])):
        for candidate in group["candidates"]:
            row = fetch(candidate["repository"], candidate["revision"])
            if kind == "qwen":
                expected = {k: v for k,v in group["common_tokenizer_and_license_files"].items() if k != "LICENSE"}
                expected.update(candidate["files"])
                expected["LICENSE"] = group["common_tokenizer_and_license_files"]["LICENSE"]
            else:
                expected = {"onnx/model.onnx": {"sha256": candidate["model_sha256"], "bytes": candidate["model_bytes"]},
                            "tokenizer.json": group["tokenizer"]}
            indexed = {x["path"]: x for x in row["entries"]}
            selected = []
            for path, pin in sorted(expected.items()):
                item = indexed[path]
                require(item["type"] == "file" and item["size"] == pin["bytes"], f"size mismatch {kind}/{candidate['key']}/{path}")
                if "git_blob_sha1" in pin:
                    require(item["oid"] == pin["git_blob_sha1"], "blob mismatch")
                if "sha256" in pin and path != "LICENSE":
                    require(item.get("lfs", {}).get("oid") == pin["sha256"], "LFS metadata digest mismatch")
                selected.append(path)
            row.update(kind=kind, profile=candidate["key"], repository=candidate["repository"],
                       revision=candidate["revision"], runtime_expected_paths=selected,
                       actual_local_payload_verified=False, execution_authorized=False,
                       redistribution_authorized=False)
            profiles.append(row)
    evidence = {"schema": 1, "observed_at_utc": datetime.now(timezone.utc).isoformat(),
                "scope": "Public repository tree metadata only; no model, tokenizer, conversion, quantized or other file payload retrieved.",
                "prior": {"path": PRIOR, "sha256": PRIOR_PIN},
                "profiles": profiles,
                "formal": {"actual_payload_verified": False, "selected_release_profile_frozen": False,
                           "conversion_lineage_verified": False, "training_data_rights_verified": False,
                           "execution_authorized": False, "redistribution_authorized": False,
                           "formal_g0_accepted": False},
                "limitations": ["Git tree metadata and publisher LFS object IDs do not independently verify actual local file bytes or rights.",
                                "Alternative ONNX/OpenVINO/quantized file names are repository metadata, not verified contents or selected runtime components.",
                                "No payload, tokenizer contents, weight conversion, quantization implementation, training data, consumed base checkpoint or execution was inspected.",
                                "All external admission gates remain unchanged."]}
    raw = (json.dumps(evidence, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode()
    with OUTPUT.open("xb") as f:
        f.write(raw)
    print(json.dumps({"profiles": [(p["kind"],p["profile"],len(p["entries"]),len(p["runtime_expected_paths"])) for p in profiles],
                      "raw_sha256": sha(raw), "canonical_sha256": sha(json.dumps(evidence,sort_keys=True,separators=(",",":"),allow_nan=False).encode()),
                      "blob": hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(), "bytes":len(raw)}))

if __name__ == "__main__":
    main()
