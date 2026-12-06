"""Offline verification of fixed public Torch RC metadata, not wheel provenance."""
import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = "docs/evidence/g0-torch-rc-public-metadata-20261206.json"
RAW = "19f357b2d69ad18de1b48bcf533dee96394f12b490a750fc917a327336e96425"
CANONICAL = "6e8e524ec8ff0577a707cfa5ee4b289e981dfafdf01bd31c24d78b66a2419d1f"
LOCK = "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
DIGEST = "f82e2ae20c1545bb03997d1cc3143d94e14b800038669ee1aca45808a9acc338"
SIZE = 190312281
REV = "70d99e998b4955e0049d13a98d77ae1b14db1f45"
NAME = "torch-2.11.0+cpu-cp312-cp312-manylinux_2_28_x86_64.whl"
PROJECTION = "docs/evidence/g0-fixed-wheel-lock-projection.json"
PROJECTION_PIN = "861c570fa84bfe2fd6100f8aeb376472ccc391f963c4df2403c629245484bf48"
PRIOR = "docs/evidence/g0-source-rights-supplement-20261206.json"
PRIOR_PIN = "db5c4755f4e791353ecb9c8f3dc6bb572096e209c18d13ca6dd74897e5f0eccf"
RUN_ID = 23370825618
JOBS = (("build", 67994097893), ("test", 67996596057), ("upload", 67997208933))
PINS = (
    (".github/workflows/generated-linux-binary-manywheel-nightly.yml", 189377,
     "08e238832f4747a33804715f0309c09aabec4448",
     "a46736e31273fc874b2da22997eee317938d0529aab44c81c1d447c07e6047ce"),
    (".github/workflows/_binary-upload.yml", 5273,
     "ce6c61e93062079379da40c216e61ec1f5321353",
     "288799613753c51a3b8d06f331413901f5a9f5270ad4646d39809bad72856f11"),
    (".circleci/scripts/binary_upload.sh", 2224,
     "d48077e112455f42276f2309aa63988f206271c7",
     "854a8e2eaf9d02933f04f247ac357342b7c1c0c51c5aaa7cb4e3164b19aee3ed"),
)

def require(ok, message):
    if not ok:
        raise ValueError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def reject_constant(value):
    raise ValueError("non-finite JSON constant: " + value)

def parse(raw):
    require(type(raw) is bytes and len(raw) <= 512 * 1024, "bounded evidence bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=reject_constant)

def canonical(doc):
    return json.dumps(doc, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")

def strict_equal(a, b):
    return canonical(a) == canonical(b)

def timestamp(value):
    require(type(value) is str and value.endswith("Z"), "UTC timestamp")
    return datetime.fromisoformat(value[:-1] + "+00:00")

def http_time(value):
    dt = parsedate_to_datetime(value)
    require(dt.tzinfo is not None, "HTTP date timezone")
    return dt.astimezone(timezone.utc)

def semantic(doc, projection, prior):
    require(type(doc["schema_version"]) is int and doc["schema_version"] == 1,
            "evidence schema version")
    require(strict_equal(doc["lock"], {
        "projection_path": PROJECTION, "projection_lf_sha256": PROJECTION_PIN,
        "lock_sha256": LOCK, "name": "torch", "version": "2.11.0+cpu",
        "filename": NAME, "sha256": DIGEST, "bytes": SIZE
    }), "fixed lock evidence identity")
    require(projection["lock_sha256"] == LOCK and type(projection["wheel_count"]) is int
            and projection["wheel_count"] == len(projection["rows"]) == 35,
            "lock projection census")
    rows = [x for x in projection["rows"] if x["name"] == "torch"]
    require(len(rows) == 1 and strict_equal(rows[0], {
        "name": "torch", "version": "2.11.0+cpu", "filename": NAME,
        "lock_sha256": DIGEST, "lock_size_bytes": SIZE, "attestation_expected": False
    }), "lock projection Torch identity")
    require(strict_equal(doc["prior"], {"path": PRIOR, "lf_sha256": PRIOR_PIN,
                                       "candidate_source_revision": REV}),
            "prior reference")
    torch = prior["native_build_boundaries"]["torch"]
    require(torch["filename"] == NAME and torch["locked_sha256"] == DIGEST
            and torch["candidate_source_revision"] == REV
            and torch["external_cpu_index_artifact_source_verified"] is False,
            "prior source candidate and boundary")
    pub = doc["publisher"]
    require(pub["repository"] == "pytorch/pytorch" and pub["candidate_source_revision"] == REV
            and pub["source_tree"] == torch["source_tree"]
            and pub["release_tag"] == "v2.11.0", "publisher identity")
    run = doc["rc_run"]
    require(type(run["id"]) is int and run["id"] == RUN_ID
            and type(run["attempt"]) is int and run["attempt"] == 1
            and run["head_branch"] == "v2.11.0-rc6"
            and run["head_sha"] == REV and run["event"] == "push"
            and run["workflow_name"] == "linux-binary-manywheel"
            and run["workflow_path"] == PINS[0][0]
            and run["status"] == "completed" and run["conclusion"] == "success"
            and run["all_job_pages_verified"] is False
            and type(run["jobs_api_total_count"]) is int and run["jobs_api_total_count"] == 169
            and type(run["observed_first_page_count"]) is int and run["observed_first_page_count"] == 100,
            "RC run metadata")
    selected = run["selected_jobs"]
    require(type(selected) is list and len(selected) == len(JOBS), "selected job census")
    last = timestamp(run["created_at"])
    for row, (stage, job_id) in zip(selected, JOBS):
        require(type(row["id"]) is int and row["id"] == job_id and row["stage"] == stage
                and row["name"] == f"manywheel-py3_12-cpu-{stage} / {stage}"
                and type(row["run_id"]) is int and row["run_id"] == RUN_ID
                and row["head_sha"] == REV and row["status"] == "completed"
                and row["conclusion"] == "success"
                and type(row["returned_step_count"]) is int and row["returned_step_count"] == 0,
                "selected job identity/outcome/step scope")
        start, end = timestamp(row["started_at"]), timestamp(row["completed_at"])
        require(last <= start <= end, "job chronology")
        last = end
    require(len(doc["source_pins"]) == len(PINS), "source pin census")
    for row, pin in zip(doc["source_pins"], PINS):
        require(type(row["bytes"]) is int
                and (row["path"], row["bytes"], row["git_blob_sha1"], row["sha256"]) == pin,
                "recipe source pin")
    names = (
        ("distribution_r2", "https://download-r2.pytorch.org/whl/cpu/", None),
        ("rc_test_s3", "https://pytorch.s3.amazonaws.com/whl/test/cpu/", DIGEST),
        ("distribution_s3", "https://pytorch.s3.amazonaws.com/whl/cpu/", DIGEST),
    )
    observations = doc["head_observations"]
    require(type(observations) is list and len(observations) == len(names), "HEAD observation census")
    for row, (role, prefix, checksum) in zip(observations, names):
        require(row["role"] == role and row["url"] == prefix + NAME.replace("+", "%2B")
                and row["method"] == "HEAD" and type(row["http_status"]) is int
                and row["http_status"] == 200 and type(row["content_length"]) is int
                and row["content_length"] == SIZE and row["redirect_followed"] is False
                and row["body_read"] is False, "HEAD-only exact artifact metadata")
        require(row["publisher_checksum_sha256"] == checksum
                and row["checksum_header"] == (None if checksum is None else "x-amz-meta-checksum-sha256"),
                "publisher checksum association")
        require(http_time(row["last_modified"]) <= http_time(row["date"])
                <= timestamp(doc["observed_at_utc"]), "HEAD chronology")
    upload = selected[-1]
    rc_time = http_time(observations[1]["last_modified"])
    require(timestamp(upload["started_at"]) <= rc_time <= timestamp(upload["completed_at"]),
            "RC metadata timestamp outside candidate upload job")
    require(observations[0]["etag"] == observations[2]["etag"], "distribution ETag comparison")
    require(strict_equal(doc["observed_association"], {
        "rc_test_s3_checksum_matches_lock": True, "distribution_s3_checksum_matches_lock": True,
        "all_three_content_lengths_match_lock": True, "rc_last_modified_within_upload_job": True,
        "r2_and_distribution_s3_etags_match": True, "etag_is_sha256_proof": False,
        "r2_checksum_header_present": False, "rc_upload_step_success_verified": False,
        "authenticated_build_source_to_artifact_verified": False,
        "actual_payload_digest_verified": False,
    }), "association scope or provenance escalation")
    require(strict_equal(doc["access_boundary"], {
        "public_metadata_and_recipe_text_only": True, "wheel_payload_downloaded": False,
        "wheel_payload_opened": False, "artifact_downloaded": False, "dependency_downloaded": False,
        "execution_performed": False, "rights_holder_contacted": False,
    }), "access boundary")
    require(strict_equal(doc["formal"], {
        "actual_build_source_verified": False, "actual_archive_notice_verified": False,
        "formal_independent_crypto_verified": False, "execution_authorized": False,
        "redistribution_authorized": False, "formal_g0_accepted": False,
    }), "formal gate escalation")
    require(digest(canonical(doc)) == CANONICAL, "complete semantic evidence pin")
    return {"rc_run": RUN_ID, "candidate_jobs": 3, "publisher_checksum_matches": 2,
            "content_length_matches": 3, "actual_build_source_verified": False,
            "actual_payload_digest_verified": False, "formal_g0_accepted": False}

def read_pinned(root, path, pin, lf=False):
    raw = (root / path).read_bytes()
    if lf:
        raw = raw.replace(b"\r\n", b"\n")
    require(digest(raw) == pin, "fixed raw evidence pin: " + path)
    return parse(raw)

def verify(root=ROOT):
    doc = read_pinned(root, EVIDENCE, RAW)
    require(digest(canonical(doc)) == CANONICAL, "fixed canonical evidence pin")
    projection = read_pinned(root, PROJECTION, PROJECTION_PIN, lf=True)
    prior = read_pinned(root, PRIOR, PRIOR_PIN, lf=True)
    return semantic(doc, projection, prior)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.parse_args()
    print(json.dumps(verify(), sort_keys=True))
