# スライスG：実測backend比較・開発裁定・文脈検索・限定通信隔離

状態: 部分実装・探索的検証。正式240群、専門家妥当性、配布許諾、完全オフライン受入、リリースは未達。旧辞書・索引・保存済み評価は変更しない。

## 1. Bekko CPU FP32 backend比較 (#5/#8/#9)

固定ONNX/IRとtokenizerをSHA/容量で検査し、同じ3 smoke入力（SHA-256 3144249238cd37a99dfb5ad261ca853aa9bf2ee7eb0c22e12a8732d8c8046baf）を初回1 pass、warm 3 pass、batch 1、最大512 token、2 thread、384次元masked mean/L2で比較。ORT 1.24.3、OpenVINO 2026.5.0、Python 3.13.12、numpy 2.3.5、tokenizers 0.22.2。CPUのみ、同一プロセス内でORT→OV。独立cold起動20回ではない。Windows実機、32GiB級RAM、RTX 2070 SUPER 8GiB（GPU推論なし）。CPU負荷と空きRAMは変動。3GiB以上の空きRAMかつCPU使用率50%以下を保守的開始条件とし、ORT後にも確認する。ハード上限ではない。

当初両構成を資源不足で拒否（a8m 820559872 bytes/59.2%、a25m 734302208 bytes/57.6%）。欠測原本は保持。条件改善後の再試行で両モデル実推論成功。開始時空きRAM a8m 5819510784 bytes、a25m 6396223488 bytes、CPU24.7%/22.4%。ORT/OVのraw FP32・shape・有限値、L2正規化を確認した範囲で比較。GPU使用率はシステム観測であり、GPUピークの測定ではない。

| 指標 | a8m ORT | a8m OV | a25m ORT | a25m OV |
|---|---:|---:|---:|---:|
| warm n | 9 | 9 | 9 | 9 |
| tokenize p50/p95 ms | .141/.275 | .140/.274 | .151/.167 | .150/.306 |
| inference p50/p95 ms | 2.631/3.261 | 3.693/4.899 | 8.210/8.410 | 10.403/11.241 |
| pooling p50/p95 ms | .127/.222 | .160/.192 | .144/.261 | .174/.238 |
| total p50/p95 ms | 2.967/3.737 | 3.991/5.328 | 8.552/8.906 | 10.742/11.793 |
| initial load s | 2.053 | 6.003 | 2.654 | 2.493 |
| first query ms | 17.182 | 21.330 | 10.936 | 22.584 |
| sampled RSS bytes | 292593664 | 255111168 | 369451008 | 414707712 |
| model bytes | 130099079 | 130013028+176731 | 199300251 | 199050084+489025 |

tokenizer共通34363442 bytes。各modelの既存索引73437184 bytes、15685行。両索引の論理hash/全行検証・現行file SHAと保存pilotのcorpus/provenance/profile/容量を照合。歴史的pilotには索引digest記録がないため過去の完全同一byteまでは証明しない。モデル配布許諾は未確定。RSSは20ms程度の観測値でOVはORT後の同一プロセス、真のピーク/独立測定ではない。warmは検索・融合を含まないembedding単体。formal性能ゲートやruntime採用判断ではない。

| 数値一致（12入力出力対） | a8m | a25m |
|---|---:|---:|
| cosine min | .9999999999994782 | .9999999999993814 |
| max abs error | 1.341104507446289e-7 | 2.514570951461792e-7 |

保存済み16概念5armの品質指標は別実験として保持し、OV索引全件構築やOV検索品質を測定したとは主張しない。

実測ローカル原本 SHA-256: a8m-comparison-g2.json c920a3294429ccc61d9ae9b98dbf07a241885b46a2dad66987f04515da4410d6、a25m-comparison-g2.json a07fb21c75c2e83c0b0708e7b34e41fa331a93311e17d000fbf61928d805f34d。実測は公開不可。再現（安全条件が合わなければ終了2、欠測保存）:

```
python tools/openvino_reference.py self-test
.local-slice-g/ov-env/Scripts/python.exe tools/openvino_reference.py compare --model a8m --input .local-models/smoke-ja-en.json --output .local-slice-g/a8m-new.json --pilot .local-slice-e/dev-pilot.json --index .local-slice-d/full-a8m.vectors.sqlite
```

同様にa25mと対応indexを指定。prepareは固定revision・artifact検査を伴う明示通信のみ。推論経路は既取得資産を使用する。

## 2. 開発裁定 (#7/#8)

既存dev96草案から17フィールドの裁定入力を生成、6層16群。固定testは一切生成しない。旧15685語義DBをread-onlyで照合しcanonical corpus/provenance SHAとsource membershipを検査。現時点の人間提出0件、暫定裁定0、全96未解決。実state SHA c7ec296683797abb399cc074af72879008fb53964043158cefa5e2a466ecba9d。空欄のreviewer template SHA 94ca6a27b5f5eb66f852b7f9c4b0eb2168980c572fd45cda2e97b45affe85519。テンプレートは提出ではない。

人間担当者は非公開でtemplateを別名コピーし、自分のid、能力根拠参照、独立性・盲検の申告、対象caseのedits、5軸labels、理由、submitted/deferを記入。sense IDはcanonical compact JSON配列の文字列（例 `["fixture","a"]`）、evidence_source_idsは対応snapshot SHA。component setsはcomponents（gismu ID 2〜6）/relation、place rubricはindex/role/reason/component_sense_id/component_place。未知はnull、確定空集合と区別。辞書には書き込まない。別レビューを同じid/caseで重複登録不可。未裁定なら人間ゲートfalse。

```
python tools/curation_workflow.py --self-test
python tools/curation_workflow.py --intake .local-slice-g/dev-curation-intake.json --draft .local-slice-e/dev-draft96.json --pilot .local-slice-e/dev-pilot.json --exposures .local-slice-g/exposures-v3.json --db .local-slice-c-dictionary/store.sqlite --template --output .local-slice-g/reviewer-new.json
```

提出集計は --template を外し --submission PATH を人数分追加、新しい --output へ。裁定入力（schema dev-adjudication-v1、intake_sha256、exposures_sha256、adjudicator、records）を --adjudication PATH で追加可能。recordsはcase_id、review_record_sha256（出力stateの該当case全review digest）、edits、status（provisional_resolution/defer）、reason。暫定解決には別idの提出2件以上、別idの裁定者、全ラベル字段と出典を要求。これは人間の身元・専門能力・実際の盲検の認証ではなく構造検証。評価対象出力への候補単位の意味/項評価は別途必要。開発側にtest144を渡さない。独立管理担当が権利確認済み固定snapshot、6層24群、開発との意味重複/露出監査、独立評価者2名、事前登録、固定seedと速度閾値を確認するまでfreeze禁止。本CLIはfreezeを許可しない。

## 3. 文脈再順位付けと露出 (#5/#6/#8)

Rust CLI `context-candidates DB QUERY CONTEXT` はquery上位20内のみをcontext上位100の同一source/sense key順位によるRRFで再順位付け（完全一致優先）。同一wordの別senseは別候補、context-only候補の自動追加・造語・採用・辞書承認なし。意味/項/構文unknown、根拠とsource manifestsを表示。旧analyze/request契約は保持。実辞書6文脈ケース、120候補、context重複16、順位変化71、首位変化5。正解goldなし、精度改善ではない。ローカル結果 SHA 472cdc0bbbd6aab498de25ceff394ab15de57e5dae98d4fd81decf86c3a12717。context露出15入力、旧15原本を含む16原本を再集計し237延べ、111固有、重複126、正規化群111。registry SHA fbd1ccd733c793a7bfbedfa352473a38d7c8d50a63249ea5b38c136278f3dbec、audit SHA 7c0be339d1ffd61c2430d3d14304c96d9e8f13fce999e44af5c36cb82ff12e05。完全性/意味的漏洩未確認。

```
python tools/context_pilot.py --output .local-slice-g/context-new.json --exposures-output .local-slice-g/context-exposures-new.json
```

## 4. 形態裁定 (#2/#4)

Node26比較原本（15004対象、固定summary/JA/EN監査/raw SHAを照合）から未裁定159件（非正規156、不一致3）のsource/sense/word/kind/比較根拠をローカル裁定packetへ。人間裁定欄null、構文/形態unknown、配布未確認。辞書変更なし。packet SHA d94497462d9f40c321061ac3eacbe206c769d2fa07ff4e51bfa88964b7636d94。構文パーサ依存欠落の旧観測は未解決、再実行していない。

```
python tools/morphology_curation.py --self-test
python tools/morphology_curation.py --output .local-slice-g/morphology-curation-new.json
```

## 5. 資源・通信隔離 (#6/#9)

LLM preflight実行: 1.7B固定ファイル10/10容量一致（再hashなし）、4B 0/11、空き4808425472 bytes、CPU29.1%、システムGPU4273/8192MiB。既存FP32開始条件は1.7B/4Bとも不足。llama.cpp Python/CLI/serverは現在の実行環境/PATHで未発見。固定GGUF/互換性未確認のため新規DL/変換/起動しない。240s timeoutは成功でない。低資源推論は未実証。preflight原本 SHA 3b7974d13ff04b1efdcc08cc8924056d2a243c76dbfc0dd2d2b4767af5db38cc。

WSL UbuntuのLinux network namespace `unshare -Urn` で実裁定CLIを実行。親nsと異なるnetns、interface loのみ、IPv4 route 0、96群/15685語義、Windows通常実行とstate SHA完全一致。隔離証跡 SHA 384bb484359f7adc010272cadbcf45dfb65bfb148e89b9fec3a85569ecfa3bab。Linux Pythonの限定実証でありWindows interop、Rust/LLM/全機能オフライン受入ではない。OS全体の設定変更なし。再現: Linux workspaceで親namespaceを取得し `unshare -Urn -- python3 -B tools/offline_namespace_smoke.py --parent-net "$(readlink /proc/self/ns/net)" --output .local-slice-g/offline-new.json`。

## 6. 回帰と残件

Rust fmt/clippy/18+1試験、release build成功。Python dev intake2、curation4、形態裁定4、LLM preflight1、Bekko4、OV5合成試験、補助script compile。CIにfixture検証を追加、モデル・raw辞書・評価個票は含めない。正式品質閾値不変更、全Issue open。外部の専門家・許諾権者の判断、test144独立作成と事前登録、正式24×6 testの評価、独立cold/全warm資源試験、低資源LLM、全構文・項合成、完全オフラインCLI/モデル、正式リリースは残存。
