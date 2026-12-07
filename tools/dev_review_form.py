"""Generate a local offline review form for the existing exposed dev96 only.
No evaluation, real dictionary access, or test144 input. Not a release.
"""
import argparse
import hashlib
import json
from pathlib import Path

INTAKE_SHA = "283e266d35276507d25024f3a67ce53195dbb0324ac6a547cd71a2cbae697e3d"
EXPOSURE_SHA = "2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791"
HERE = Path(__file__).resolve().parent
def sha(b):
    return hashlib.sha256(b).hexdigest()
def prepare(raw, exposure_raw):
    if sha(raw)!=INTAKE_SHA or sha(exposure_raw)!=EXPOSURE_SHA:
        raise ValueError("Only the existing pinned exposed development intake and v6 exposure registry are supported")
    d=json.loads(raw)
    if d["schema"]!="dev_curation_intake_v1_not_formal" or len(d["cases"])!=96:
        raise ValueError("Not the existing development packet")
    # Only reviewer-facing prompts/notes are copied; no real dictionary rows or labels.
    cases=[dict(case_id=c["case_id"],group_id=c["group_id"],
                primary_stratum=c["primary_stratum"],query=c["query"],
                note=d["curator_notes_by_group"][c["group_id"]]) for c in d["cases"]]
    if any(c["split"]!="dev" for c in d["cases"]):
        raise ValueError("Not development-only")
    return dict(intake_sha256=sha(raw),exposures_sha256=sha(exposure_raw),
                corpus_sha256=d["provisional_corpus_sha256"],
                provenance_sha256=d["provisional_provenance_sha256"],cases=cases)
def render(data,script):
    payload=json.dumps(data,ensure_ascii=False,separators=(",",":")).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
    return """<!doctype html>
<html lang="ja"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>lexigen dev96 独立レビュー記入票</title>
<style>
body{font:16px/1.6 system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1.2rem;color:#172032;background:#fafafa}
h1,h2{line-height:1.3}section{background:white;border:1px solid #c8d0d9;border-radius:8px;padding:1rem;margin:1rem 0}
label{display:block;margin:.7rem 0;font-weight:600}input,select,textarea{display:block;width:100%;box-sizing:border-box;font:inherit;padding:.5rem;border:1px solid #8b97a3;border-radius:4px}
button{font:inherit;padding:.55rem .9rem;border:1px solid #566777;border-radius:5px;background:#edf1f5;color:#172032;cursor:pointer}
button:disabled{opacity:.4;cursor:default}fieldset{border:1px solid #c8d0d9;margin:1rem 0;padding:1rem}legend{font-weight:600}
nav{display:flex;gap:.5rem;align-items:center}nav select{flex:1}small{color:#3c4a5b}#message{color:#8c3400;white-space:pre-wrap}textarea{resize:vertical}
</style>
<h1>lexigen dev96 独立レビュー記入票</h1>
<p>既存の開発用96概念群（6層×16）の未裁定入力です。正式gold・test144・モデル出力は含みません。辞書原本・出典は独立管理者から別途許諾済み資料を受領してください。実在する評価者が自分の判断を入力します。</p>
<p>草稿は端末内でのみ保存し、別評価者の提出を見ずに記入してください。正式評価の語彙選択・語用論・候補単位の評価は既存評価契約の別工程で必要です。</p>
<section><h2>評価者情報</h2><div id="reviewer"></div></section>
<section><h2>ケースの記入</h2><p id="progress"></p><nav><button id="prev">前へ</button><select id="case-select" aria-label="ケース"></select><button id="next">次へ</button></nav>
<h2 id="case-title"></h2><small id="case-meta"></small><p id="note"></p><div id="case-fields"></div></section>
<section><h2>ローカル保存・提出</h2>
<p>空欄は未判定です。理由と状態を明示したケースだけ提出JSONに含めます。JSONの語義・出典の実在性は既存のcuration_workflowによる照合と独立裁定が必要です。提出JSONを作っても評価ゲートは成立しません。</p>
<button id="save">草稿を保存</button><button id="export">提出JSONを生成</button>
<label>保存済み草稿を再開<input id="load" type="file" accept=".json,application/json"></label><p role="status" id="message"></p></section>
<script id="review-data" type="application/json">"""+payload+"""</script>
<script>"""+script+"""</script></html>
"""
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--intake",type=Path,required=True)
    p.add_argument("--exposures",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    data=prepare(a.intake.read_bytes(),a.exposures.read_bytes())
    script=(HERE/"dev_review_form.js").read_text(encoding="utf8")
    result=render(data,script).encode("utf8")
    with a.output.open("xb") as f:f.write(result)
    print(json.dumps(dict(groups=len(data["cases"]),bytes=len(result),sha256=sha(result),formal_gold=0,submitted=0)))
if __name__=="__main__":
    main()
