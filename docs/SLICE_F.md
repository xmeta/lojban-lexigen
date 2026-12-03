# スライスF：対応runtime・統計・開発露出・障害回帰

状態: 部分実装と探索的検証。正式評価データ、専門家評価、許諾、性能受入、通信遮断、リリースを完了したとは主張しない。

## 1. 独立形態比較（#2/#4）

固定LLG-G原本 SHA-256 `f2fc4cff4f265ad02717d56733b4627ffa78c616db78dcaa44caab694e1dd5b7`、既存normalize結果 SHA-256 `8ed9bb118efc9a632acfa9428614f57e1e53f17818b325ccf16638559f4eadb9` の1342 gismuについて、独立parser `lojban@2.0.48` で単一token・種別・表面一致を確認。旧除外95行（headerと非5文字）はこの正例比較の対象外。npm lock SHA `2f9ec75c83c28787e75fcd7db2ab63329052fa58d2a77c22ec8c47402c475766`。

| runtime | 正例一致 | 合成非正規表記/種別負例の一致 | unknown |
|---|---:|---:|---:|
| Node v24.19.0（engine要求未達） | 1342/1342 | 11/12 | 0 |
| Node v26.14.0（engine要求>=25を満たす） | 1342/1342 | 11/12 | 0 |

負例1件は大文字 `KLAMA` のgismu受理。辞書の小文字正規表記契約とは不一致だが、一般ロジバン形態の誤受理と断定しない。負例は合成の表面契約であり、独立専門家goldではない。`romoi_lahi_cmaxes` は語形/token比較であり文章構文の証明ではない。`ilmentufa_off('da melbi de')` は実機で fliba、必要モジュール欠落を観測。構文unknownを維持。

Node v26.14.0のWindows x64 standalone binaryをプロジェクト内に取得した。グローバルインストール、PATH変更なし。公式公開リリース https://nodejs.org/en/blog/release/v26.14.0 の掲載SHAと https://nodejs.org/dist/v26.14.0/win-x64/node.exe の実SHA `14c768f33959dd5678c37be4d8c31784f6821dedd3b7fe49831858d6d1345623` が一致。PGP署名独立検証は未実施。実行バイナリ・npm資産は非公開、配布許諾未確定。lock照合はインストール済みpackage全体の真正性証明ではない。

対応Node v26.14.0でcommunity全15004対象の監査も新規出力先に再実行し、旧取込一致14343、回収502、非正規除外156、不一致3、unknown0を再現。JA監査SHA `7cf0257ca3f24b06974545c2981f700fe86f0d5289501c6ca92ccd543df5c116`、EN監査SHA `723c352655907b683bec533a8e26920e841ec24acc3053e7f24002e342343c6b` はNode24観測と完全一致。旧DB・索引・snapshotを上書きしていない。正式形態/ライセンスの裁定は別途必要。

```
python tools/audit_llg_morphology.py --self-test
python tools/audit_llg_morphology.py --parser .local-slice-d/parser --node .local-slice-f/node-26.14.0/node.exe --output .local-slice-f/llg-morphology-node26-new.json
python tools/audit_dictionary.py --parser .local-slice-d/parser --node .local-slice-f/node-26.14.0/node.exe --output .local-slice-f/dictionary-audit-node26-new
```

## 2. 既存pilotの統計再集計（#5/#8）

入力はスライスEの保存済み16開発概念×5構成、SHA-256 `d3b4e98a862a7ccba670b84c5cc47f02bb46ad80a9053a542ac6e628db77fb41`。新しい推論・固定test・専門家goldなし。特定LLG-G語義ID Hit@5の95% Wilson区間：lexical 0/16 [0,0.193608]、a8m dense/hybrid 15/16 [0.716713,0.988881]、a25m dense/hybrid 14/16 [0.639772,0.965023]。語形Hit@5はlexical 14/16、他16/16（区間[0.806392,1]）。独立groupを等重みとしてseed 20261204、10000反復のpaired bootstrap。a8m dense−a25m dense ID差0.0625、区間[0,0.1875]、各hybrid−denseのID Hit@5差0、同区間[0,0]。MRR等は別指標。標本は開発者作成で代表性未確定、正式Recallや優越性/採用判断ではない。欠測群あり・分母不足・不一致case集合の場合は全標本の点推定/区間を出さない。

```
python tools/eval_group_statistics.py --self-test
python tools/eval_group_statistics.py --pilot .local-slice-e/dev-pilot.json --output .local-slice-f/dev-pilot-statistics-new.json
```

## 3. 開発露出監査（#8）

96開発草案および既知の14追加開発記録（計15入力）から、222延べ入力、99固有文字列/正規化群、123重複出現、97反復群、異なる原文字列の正規化衝突0。NFKC+casefold+Unicode空白/句読点除去、Unicode版、原本SHA、locatorsを記録。出力は既存validate-eval-dbが読める文字列配列と別の詳細監査。固定test作成0。全露出の網羅性は不明、文字列照合だけでは意味的漏洩を検出できない。bare list/requestの入力来歴は担当者の確認が必要であり、固定test未アクセスをスクリプトのラベルで証明しない。Rust側の簡易正規化とNFKCの統一は未完。許諾確定と人間の独立裁定前のfreeze禁止。

実出力（ローカル限定）`.local-slice-f/exposures-v2.json` SHA `7e49ed8db3c38535f0952e11a5a70929454b38be20142b153c9061b7040b6834`、`.local-slice-f/exposure-audit-v2.json` SHA `8d211caaff42e906a6c505c081b4205d0d4b38a8fe7d84453994fc03a19cbacb`。監査原本のsources一覧から明示的な同一開発入力を指定して再現可能（個別入力は公開しない）。

```
python tools/eval_exposure_audit.py --self-test
python tools/eval_exposure_audit.py --draft .local-slice-e/dev-draft96.json --input list .local-slice-e/dev-exposures.json --input pilot .local-slice-e/dev-pilot.json --output .local-slice-f/exposures-example.json --audit-output .local-slice-f/exposure-audit-example.json
```

上記の短縮再現コマンドは3入力の例であり、15入力の実測集計とは異なる。出力は新規パス必須。

## 4. 意味CLI障害時回帰（#6/#9）

`local_semantic.py` にworker envelope/decision/schema/digestとRustの実際の検証状態の確認を追加。破損JSON、欠落、timeout、Rust exit 0の決定拒否でも古いbaselineを採用せず最新baselineを取得。索引が不正/欠落/staleでRustがlexical fallbackを返す場合にも非LLMへ戻す。明示候補選択では元の検索が検証できず、ID/digest/判定が一致しない場合を拒否する。候補選択は登録・承認ではない。実0.6B/1.7Bは再推論せず、既存結果を保持。

Windows実辞書15685語義で保存済み明示選択の再現: request SHA同一、existing_candidate、untrusted_decision_validated、explicit_candidate_selection_not_approval、semantic_status unknown。非存在索引を指定した実CLI: retrieval_failed_non_llm_fallback、index_or_embedding_failed_lexical_fallback、ambiguous、索引新規作成なし。生候補/入力は非公開。

Rust fmt/clippy/17+1 test、release build成功。Python local_semantic 11、LLG監査2、統計3、露出監査4、community監査6分類成功。CIに軽量自己試験を追加。実辞書・モデルなしで回帰可能。正式な全障害/セキュリティ境界/OS通信遮断を保証しない。

## 残件

比較用16187語義snapshotは正式採用しない。159除外裁定、再配布許諾、独立負例拡充、構文parserの実行可能な固定資産と許諾、実LLM compose、項構造専門家評価、正式240群と独立test144、全評価field/事前登録、OpenVINO/1.7B低資源/4B、完全通信遮断・正式リリースは未完。
