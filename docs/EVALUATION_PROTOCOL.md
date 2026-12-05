# 評価契約案 r1（#8 / #5 / #6 / #7）

**状態:** 事前登録に向けた提案段階であり、実データ・ハッシュ値・モデル revision・実測値・専門家査読はいずれも未完了である。固定テストデータ（test）を参照したうえで選定規則を変更してはならない。

## 評価単位と層化設計

評価データには **240 の独立した概念グループ**を目標とし（既存の「最低 200 語義」という目標を維持する）、6 層 × 各 40 グループ、dev 各 16 ／ test 各 24（合計 dev 96 ／ test 144）に分割する。同一語義に紐づく同義語・表記揺れ・翻訳・反義／項方向のペアは同じ `group_id` に割り当て、複数の query が存在する場合でもグループを跨がないようにする。主たる層（`primary_stratum`）は 1 つに絞り、副次的な属性（`tags`）は複数付与を可とする。

1. **明確な既存語（日本語定義あり）**
2. **既存語（英語定義を対象にした日英検索）**
3. **多義性・文脈不足／文脈付きのペア**
4. **近義・反義・自他・項方向の hard negative ペア（正解あり）**
5. **辞書 snapshot には十分な一致語がないが、妥当な lujvo 構成が可能なケース**
6. **辞書不足・概念不明確・複数語表現が適切であり、保留や言い換えが必要なケース**

既存語の有無は、固定された snapshot と人手判定のみに基づいて判断する。網羅性が不十分な snapshot をもって「その言語に存在しない語」とラベル付けしてはならない。欠落している言語や辞書層は明示し、条件付きの判定結果として扱う。また、#2 の取得条件が確定するまでは固定 test データの freeze を行わない。評価用入力は独自辞書と分離して管理し、承認済み語の再検索試験は専用の overlay fixture を用いて実施する。

## データ契約と漏洩対策

* **保存すべきフィールド**
各評価ケースでは、`case_id`、`group_id`、`split`、`primary_stratum`、`tags`、`query`、`language`、`optional_context`、`corpus_snapshot_id`、`gold_sense_ids`、`acceptable_alternatives`、`gold_component_sets`、`hard_negative_sense_ids`、`expected_outcomes`、`place_rubric`、`evidence_source_ids`、`adjudication_status` を記録する。
* **正解定義の粒度の区別**
既存語検索の評価対象は sense ID、構成要素（gismu）検索の評価対象は個々の概念成分ごとの正解集合とする。多義語については、文脈なしの候補集合と文脈で絞り込んだ集合を区別する。造語（lujvo）の正解は単一の文字列ではなく、許容される構成・意味関係・項対応・形態の適格性・根拠によって評価する。
* **出典管理とデータ漏洩の防止**
出典および再配布許諾を記録し、個人入力や非公開由来のログを GitHub 上へ公開してはならない。固定 test データの正解ラベル（gold）を開発エージェントの prompt や辞書データに混入させてはならない。データ管理担当者が概念グループの重複や、正規化文字列・別言語同義語・ペアのグループ越境を確認したうえで freeze を行う。なお、辞書中に正解語が含まれること自体は検索の前提条件であり、テストラベルを入力側へ混ぜ込むこと（漏洩）とは明確に区別する。
* **人手評価と査読の手続き**
人手評価は、ロジバンに関する能力や経験を事前に記録した 2 名以上が独立して行う。評価者が規定数に満たない場合は「暫定評価」と明記し、専門家妥当性ゲートを満たしたとはみなさない。評価はモデル名を隠した盲検条件下で実施し、各評価者の判定、一致率、可能であれば Cohen の κ、および裁定理由を記録する。未裁定の項目は「不明」として分母と件数を報告する。
* **評価軸の分離と保留の扱い**
形態・出典・意味・項構造・例文構文はそれぞれ別々のラベルで評価する。項構造については、項の対応関係・順序・役割・固定または省略の理由・不要な項の追加を検査する。また、曖昧性に基づく適切な保留を誤りと同一視してはならない。

## 比較構成と実験条件

| ID | 構成概要 |
| --- | --- |
| **L** | 完全一致検索 ＋ 日本語向け tokenization ／ BM25 |
| **E5** | `multilingual-e5-small` |
| **B8** | `hotchpotch/bekko-embedding-v1-a8m` |
| **B25** | `hotchpotch/bekko-embedding-v1-a25m` |
| **G** | Granite 97M multilingual R2 候補 |
| **H** | Harrier OSS v1 270M 候補 |

各構成の具体的なモデル ID・revision・ファイルハッシュ・利用許諾・runtime は freeze 前に確認し、候補から除外する場合はその理由を事前に保存する。B25 の初期基準は 384 次元 FP32 正規化済みベクトルとし、モデルカードに従い query と document で同一の encode（prefix 不要）を適用する。他のモデルに対しても同一の入力 prefix を一律に強制せず、各モデルの公式仕様に従う。

各 dense モデルについて、dense 単独構成と構成 L との RRF 等によるハイブリッド構成を、同一の文書集合および gold で比較する。融合パラメータ、検索上位件数 `k`、および採用判定の閾値は dev データ上で固定する。検索構成ごとの生成 LLM は同一条件に固定したうえで、別実験として「ルールのみ」「0.6B 級」「1–2B 級」「4B 級」を比較する。なお、検索スコアそのものを意味的同値の判定基準としてはならない。

実験に先立ち、モデルの同定と互換性確認を行う。OpenVINO と ONNX Runtime の比較では、同一モデル・同一入力とし、FP32 等の数値精度条件を揃える。いずれの runtime にも対応しない場合は、非対応であることを示す証拠を残す。Python によるリファレンス検証は許容するが、本番向け Rust adapter の性能計測とは分けて扱う。圧縮・量子化・ANN・SIMD などの最適化は、基準線での検証により必要性が確認された場合に限って追加比較する。

## 指標と合格規則（暫定 PM 目標の維持）

* **検索精度指標（`k = 1, 5, 20`）**
* **Retrieval Recall@k:** 正解（gold）が存在する query における `|top-k ∩ gold| / |gold|` の平均値。
* **Hit@k:** 1 件以上の gold を取得できた query の割合。
* **MRR:** 初回正解の逆順位（未取得の場合は 0）。
既存語検索・成分検索・日英／日日の各ケースで別々に集計し、gold が欠落しているケースには Recall を算出しない。


* **既存語誤採用率**
`誤った existing 判定数 / existing 採用数` として算出する。採用件数が 0 件の場合は未定義（undefined）であり、0% として合格扱いにはしない。あわせて、既存語なし層での誤採用率、hard negative との混同率、反義・項方向ごとの失敗も報告する。
* **正解可能ケースの適切回答率**
`適切な非保留回答を得た件数 / 正解可能件数` として算出する。全件保留による品質の見せかけ（偽装）を防ぐため、coverage・保留率・保留の妥当性もそれぞれ報告する。
* **形態の適格性と人手評価指標**
提示された候補における不正語形や未知 rafsi の件数を分母と併記して報告する。非空の造語候補に対しては 0 件を要求し、これとは別に既知の負例・独立した golden データ・property test による検査を行う。意味妥当性および項構造の妥当性は人手で評価し、未判定ケースを除外して成功率を水増ししてはならない。
* **目標値とゲート判定の原則**
既存語 Recall@5 ≥ 95%、既存語誤採用率 ≤ 5%、適切回答率 ≥ 80%、造語意味妥当性 ≥ 90%、項構造妥当性 ≥ 95%、不正語形・未知 rafsi 0 件、承認済み語の完全一致再検索 100% を目標とし、固定 test データの参照前に確定する。採用 0 件、評価の欠測、または必須層の欠落がある場合はゲート未確認とする。また、統計的不確実性を必ず明示する。
* **不確実性の算出と検証の手順**
件数・分母・欠測数を公開可能な形で記録する。二値比率については 95% Wilson 信頼区間を参考値とし、同一グループ内に複数 query が含まれる場合は、グループ単位の再標本化（固定 seed、10,000 回）に基づく 95% 区間を主として報告する。モデル間の差分には同一グループを用いた paired bootstrap を適用する。小標本における信頼区間を無視した優位性の主張は禁止する。ゲート判定は事前に定義した点推定値と完全性に基づき行い、信頼区間は不確実性の報告として扱い、保証と解釈してはならない。

選定フローとしては、dev データで暫定候補と閾値を選定し、固定 test データの参照前に構成・選定規則・データハッシュを freeze する。test データの評価は独立した担当者が実行し、事前登録した全構成の結果を報告する。test 結果を受けて構成を選び直したり閾値を変更したりした場合は、未使用の新しい test データで確認するものとし、既存データに基づく結果は探索的であると明記する。

## 計算資源と実行条件

実機環境において、CPU 型番、搭載 RAM、GPU／VRAM、OS、runtime・依存ライブラリ・バージョン、スレッド数、dtype／量子化方式、入力長分布、バッチサイズ、辞書件数および snapshot を固定する。query のバッチサイズ 1 については、新規プロセス起動やモデルロードを含む **cold** と、事前ウォームアップ済みの **warm** を区別する。cold は最低 20 回の独立起動、warm は全 test query を固定順（seed 固定）で 3 反復し、p50／p95 レイテンシとサンプル数を計測する。tokenization・embedding・検索・融合・全体の各処理時間は個別に測定し、モデルの準備やダウンロードにかかる時間は別枠で計測する。

索引の作成時間と容量、モデルの配布容量、プロセスのピーク RAM／VRAM、およびバッチスループットも別途記録する。生成 LLM を併用した際の資源競合については #9 で評価する。処理速度の数値目標は、ベースラインの dev 計測を完了したのち、test 評価の前に登録する。

品質ゲートを満たす候補のみを対象として、精度の最大化と、p95 遅延・RAM・索引容量の最小化という観点から Pareto 比較を行う。基準未達の場合は無理に採用せず、失敗の分類と改善案を提示する。

## 成果物と公開範囲

corpus manifest、model manifest、run manifest、gold 凍結ハッシュ、実行コマンド、機械可読な raw 評価結果、集計結果、欠測・失敗の記録、および採用判断の ADR を保存する。機密情報や未許諾データは公開せず、公開用の結果には許諾済みデータのみを含める。ローカル環境での再現性と独立査読を必須とする。CI では決定論的な小型 fixture と指標計算の負例を対象とし、重いモデル比較は固定条件の手動実行または信頼済み環境で実施する。実行時間のみを CI の合否基準としてはならない。

## 戦略Cの追加比較arm（#53 #56 #57 #59、2026-12-05）
F2LLM-v2 80M/160M/330M/0.6B（GGUF Q4_K_M候補）を既存armに追加検討し、各モデルのID/revision/hash/権利/入力形式/量子化/実行条件を事前登録する。同一語義集合・同一goldでモデル効果と文書形式効果を分離し、jbotci native設定は別arm。既存候補の黙示削除禁止。#53の共通形態正負例は独立規範/裁定と照合し、jbotciをgoldにしない。#57の高速化は順位・整合性・資源実測を対にする。#59のGGUF生成比較は検索armと混同しない。既存dev96/test144、専門家条件、閾値、cold20/warm3反復、freeze/漏洩防止、正式欠測条件は不変。新規armの採用をtest観測後に決めない。実行不可は根拠と欠測を報告し、合成試験・過去測定を正式分母へ入れない。

## Additional G0 artifact provenance acceptance rules (2026-12-05)

Evaluate these as separate evidence layers for every locked distribution:

1. Lock identity: exact filename, version, target tags, SHA256, size, and source URL.
2. Index identity: release-specific index metadata filename/digest/size comparison. Project-level license fields must not replace per-wheel PEP 658 metadata.
3. Publisher identity: record the exact attestation subject, publisher repository/workflow, workflow commit/ref, run ID/attempt, certificate, signature and transparency material.
4. Source/build identity: record the actual source repository checkout commit separately from the publisher workflow commit. A PyPI Publish Attestation is not SLSA Build Provenance. Mutable branch refs and workflow_dispatch input refs are not source pins unless the exact resolved input/checkout SHA is independently bound to the artifact.
5. Archive composition: actual wheel members, RECORD, NOTICE/license files, linked native libraries and SBOM require authorized inspection of the exact archive. Index metadata, build templates, sidecars, fixtures and attestations are not archive-content proof.
6. Rights: local execution and redistribution permissions are separate per-artifact decisions with a traceable owner approval. A public license string, publisher identity, or successful upload does not grant the project's permission to use or redistribute the artifact.

Do not download, open, unpack, install, or execute wheel payloads without the required permission. Record absent attestations as absent only from the queried index endpoint, not as proof that no attestation exists elsewhere. Record independent cryptographic verification as not performed unless the signature, certificate trust chain, transparency proof, and subject digest are actually verified. Preserve actual archive audit, execution authorization, redistribution authorization, and formal G0 acceptance as separate counters.

The repository CI NumPy wheel installation/reference-test step is disabled fail-closed while the per-wheel execution-rights gate is unsatisfied. A skipped CI step is not a passing runtime test. Re-enable only after a traceable approval for the exact artifact and explicit operator authorization for that attempt; record the resulting test evidence separately from G0 archive/rights acceptance.

The existing native_runtime_wheelhouse.py --self-test exercises the validator with temporary fake wheel bytes; it is a unit/self-test only and MUST NOT be counted as any of the 35 actual archive, RECORD, NOTICE, native-component, rights, or runtime checks.
