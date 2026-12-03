"""Prepare development-only concept review packets. Never freeze these as test.
No expert gold, semantic independence, or expected novelty is asserted.
"""
import argparse,hashlib,json,unicodedata
from pathlib import Path
import bekko_reference as ref
from dev_retrieval_pilot import PILOT

# Only draft strata. A human curator must adjudicate target senses, contrast
# relationships, corpus coverage and independence before assigning formal strata.
GROUPS={
  1:[(q,"provisional existing gismu: "+w) for q,w in PILOT],
  2:[(q,"confirm English-source sense and Japanese coverage") for q in [
      "月食","蒸発","結晶化","相続","発酵","触媒","寄生","移植",
      "磁気浮上","分光","粘度","表面張力","浸透圧","重力波","化石化","遺伝子組換え"]],
  3:[
      ("はし","橋を渡る文脈／箸で食べる文脈／端の文脈"),
      ("かみ","紙・神・髪の文脈"),("あめ","降水・菓子の文脈"),
      ("はな","植物・顔の器官の文脈"),("くも","空の雲・生物の文脈"),
      ("あし","身体の部位・家具の脚の文脈"),("きる","衣服・切断の文脈"),
      ("かける","電話・椅子・掛け算の文脈"),("とる","撮影・取得・除去の文脈"),
      ("つく","到着・付着・点灯の文脈"),("さす","指示・刺突・傘の文脈"),
      ("あう","面会・適合の文脈"),("なおす","修復・訂正の文脈"),
      ("あける","開口・時間を空ける文脈"),("ひく","牽引・演奏・減算の文脈"),
      ("つめる","充填・距離短縮の文脈")],
  4:[
      ("貸す","借りるとの項方向"),("売る","買うとの項方向"),
      ("教える","教わるとの項方向"),("贈る","受け取るとの項方向"),
      ("勝つ","負けるとの対照"),("増える","増やすとの自他"),
      ("落ちる","落とすとの自他"),("壊れる","壊すとの自他"),
      ("閉じる","開くとの対照"),("許可する","禁止するとの対照"),
      ("原因となる","結果となるとの項方向"),("親である","子であるとの項方向"),
      ("前方にある","後方にあるとの対照"),("重い","軽いとの対照"),
      ("乾燥している","湿っているとの対照"),("同一である","類似しているとの対照")],
  5:[(q,"check existing senses first; only then consider compositional candidates") for q in [
      "音を吸収する壁材","日射を追尾する鏡","熱によって色が変わるインク","水中で充電できる電池",
      "自分の損傷を検知する橋","果実の熟度を検出するセンサー","温度を保つ配送箱","地図の誤りを訂正する装置",
      "雨水を再利用する庭","時間制限付きの共有権限","光で開閉する弁","音の方向を示す腕輪",
      "風向きに応じて傾く屋根","乾燥時だけ開く通気口","充電量を知らせる杖","濁度で色を変える容器"]],
  6:[
      ("それをやる","referent and action unspecified"),("適当に","standard or intention missing"),
      ("いい感じ","criteria missing"),("あれみたいな","comparison referent missing"),
      ("例のやつ","referent missing"),("いつもの","context missing"),
      ("なんとなく","intention or manner unclear"),("少しだけ","quantity and domain missing"),
      ("普通に","norm unspecified"),("ちゃんと","success criterion missing"),
      ("すごい","evaluation dimension missing"),("微妙","evaluation dimension missing"),
      ("とりあえず","action missing"),("なるべく","target and constraints missing"),
      ("そのうち","time reference missing"),("どうにか","action and desired state missing")]
}
def normalized(s):
    return "".join(c for c in unicodedata.normalize("NFKC",s).casefold() if not c.isspace() and not unicodedata.category(c).startswith("P"))
def draft():
    if sorted(GROUPS)!=list(range(1,7)) or any(len(v)!=16 for v in GROUPS.values()):raise ValueError("draft group count")
    rows=[]; seen=set()
    for stratum,items in GROUPS.items():
        for i,(query,context) in enumerate(items):
            n=normalized(query)
            if not n or n in seen:raise ValueError("draft query duplication")
            seen.add(n)
            rows.append(dict(group_id=f"draft-dev-{stratum}-{i+1:02}",split="dev",draft_primary_stratum=stratum,
                query=query,review_context=context,language="ja",gold_sense_ids=None,hard_negative_sense_ids=None,
                independence_status="unreviewed",adjudication_status="needs_human_curator",
                development_visible=True,exclude_from_fixed_test=True))
    return rows
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output");p.add_argument("--exposures-output");p.add_argument("--self-test",action="store_true")
    a=p.parse_args();rows=draft()
    if a.self_test:
        assert len(rows)==96 and all(r["gold_sense_ids"] is None and r["exclude_from_fixed_test"] for r in rows)
        print("96 draft development groups; no gold or test");return
    if not a.output and not a.exposures_output:p.error("output or exposures-output required")
    if a.output:
        path=ref.local_path(a.output)
        payload=json.dumps({"status":"draft_not_frozen","groups":rows,"fixed_test_groups_created":0},ensure_ascii=False,indent=2).encode("utf8")
        with path.open("xb") as f:f.write(payload)
        print(json.dumps({"draft_groups":len(rows),"sha256":hashlib.sha256(payload).hexdigest(),"human_gold":0,"fixed_test_groups":0}))
    if a.exposures_output:
        path=ref.local_path(a.exposures_output)
        payload=json.dumps([r["query"] for r in rows],ensure_ascii=False).encode("utf8")
        with path.open("xb") as f:f.write(payload)
        print(json.dumps({"development_exposures":len(rows),"sha256":hashlib.sha256(payload).hexdigest(),"scope":"draft queries only; append other exposures before freeze"}))
if __name__=="__main__":main()
