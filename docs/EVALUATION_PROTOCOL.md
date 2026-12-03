# 評価契約案 r1（#8 / #5 / #6 / #7）
状態: 事前登録に向けた提案。実データ、ハッシュ、モデルrevision、実測、専門家査読は未完。固定testを見て選定規則を変更しない。

## 評価単位・層化
240の独立概念グループを目標（最低200語義という既存目標を維持）。同一語義の同義語・表記揺れ・翻訳・反義/項方向の対を同じgroup_idへ割当。6層×40group、dev各16/test各24（合計dev96/test144）。複数queryがあってもグループを跨がない。primary層は一つ、副属性は複数可。
1. 明確な既存語（日本語定義あり）
2. 既存語（英語定義を対象にした日英検索）
3. 多義・文脈不足/文脈付きの対
4. 近義・反義・自他・項方向のhard negative対（正解あり）
5. 辞書snapshotに十分一致する語がないが妥当なlujvo構成が可能
6. 辞書不足/概念不明確/複数語表現が適切で保留・言い換えが必要

既存語の有無は固定snapshotと人手判定に限る。網羅性不足のsnapshotでは「言語に存在しない」とラベルしない。欠落した言語/辞書層を明示し、条件付きの結果とする。#2の取得条件が確定するまで固定testのfreezeをしない。評価用入力は独自辞書と別管理し、承認済み語の再検索試験は別のoverlay fixtureで行う。

## データ契約・漏洩対策
- case_id, group_id, split, primary_stratum, tags, query, language, optional_context, corpus_snapshot_id, gold_sense_ids, acceptable_alternatives, gold_component_sets, hard_negative_sense_ids, expected_outcomes, place_rubric, evidence_source_ids, adjudication_status を保存。
- 既存語検索はsense ID、構成gismu検索は個々の概念成分ごとの正解集合を対象。多義語は候補集合と文脈で絞った集合を区別。造語のgoldは単一文字列ではなく、許容構成・意味関係・項対応・形態合格・根拠で評価。
- 出典と再配布許可を記録し、個人入力や非公開由来のログをGitHubへ公開しない。固定test goldは開発エージェントのpromptや辞書に混入させない。データ管理担当が概念groupの重複、正規化文字列・別言語同義・対の越境をチェックしてfreeze。辞書に正解語が含まれることは検索の前提であり、テストラベルを入力に混ぜることは漏洩。
- 人手評価はロジバン能力/経験を事前記録した2名以上が独立に判定。評価者が揃わない場合は暫定評価と明記し、専門家妥当性ゲートを満たしたとしない。盲検でモデル名を隠す。各判定、一致率、可能ならCohenのκ、裁定理由を記録。未裁定は不明として分母と件数を報告。
- 形態・出典・意味・項構造・例文構文を別ラベル化。項の対応、順序、役割、固定/省略理由、不要な追加を評価する。曖昧性の適切な保留を誤りと同一視しない。

## 比較構成
| ID | 構成 |
|---|---|
| L | 完全一致＋日本語向けtokenization/BM25 |
| E5 | multilingual-e5-small |
| B8 | hotchpotch/bekko-embedding-v1-a8m |
| B25 | hotchpotch/bekko-embedding-v1-a25m |
| G | Granite 97M multilingual R2候補 |
| H | Harrier OSS v1 270M候補 |

具体ID/revision/ファイルhash/利用許諾/runtimeをfreeze前に確認。候補除外は事前理由を保存。B25の初期基準は384次元FP32正規化、モデルカードの同一encode/prefix不要に従う。他モデルに同じ入力prefixを強制せず公式仕様を適用。各denseモデルのdense-only / LとのRRF等hybridを同じ文書・goldで比較。融合パラメータ、検索k、採用判定閾値はdevで固定。検索構成ごとの生成LLMは同条件固定し、別実験でルールのみ/0.6B級/1–2B級/4B級を比較する。検索スコアそのものを語義同値の判定にしない。
モデルの同定・互換性確認を先行。OpenVINO/ONNX Runtimeの比較は同一モデルと入力、FP32等の精度条件を揃える。両方対応しない場合は非対応の証拠を残す。Pythonでのreference検証は可、本番Rust adapterの計測は別。圧縮・量子化・ANN・SIMDは基準線で必要性が確認された場合のみ追加比較。

## 指標・合格規則（暫定PM目標を維持）
- Retrieval Recall@k = goldありqueryの平均 |top-k∩gold|/|gold|。Hit@k（1件以上のgoldを得た割合）とMRR（初回正解逆順位、未取得0）も別報告。k=1/5/20。既存語検索・成分検索・日英/日日を別集計し、欠落ケースにRecallを計算しない。
- 既存語誤採用率 = 誤ったexisting判定数 / existing採用数。採用0件はundefinedであり0%合格ではない。既存語なし層の誤採用率、hard negative混同率、反義・項方向別失敗も報告。
- 正解可能ケースの適切回答率 = 適切な非保留回答を得た件数 / 正解可能件数。coverageと保留率、保留の妥当性を別報告し、全保留による品質偽装を防ぐ。
- 形態不正/未知rafsi = 公開された候補に対する各件数（分母を併記）。非空の造語候補に対する0件を要求し、別途既知負例・独立golden・property testで検査。意味妥当性/項構造は人手で評価し、未判定数を除外して成功率を水増ししない。
- 目標: 既存Recall@5≥95%、既存語誤採用率≤5%、適切回答率≥80%、造語意味妥当性≥90%、項構造妥当性≥95%、不正語形/未知rafsi 0件、承認済語の完全一致再検索100%。目標は固定test前に確定。採用0・評価欠測・必要層欠落はゲート未確認。統計的不確実性を明示する。
- 件数/分母/欠測を公開可能な形で記録。二値率は95% Wilson区間を参考にし、複数queryを含む場合はgroup単位の再標本化（固定seed、10000回）を用いた95%区間を主に報告。モデル差は同じgroupのpaired bootstrap。小標本の区間を無視した優位性主張は禁止。ゲート判定は事前定義した点推定と完全性に基づき、CIは不確実性を報告する（保証と解釈しない）。
- devで暫定候補・閾値を選定し、固定test前に構成・選定規則・データhashをfreeze。testは独立担当が実行し、全事前登録構成の結果を報告。test結果で構成を選び直したり閾値変更した場合は新しい未使用testで確認する。既存結果は探索的と明記する。

## 資源・実行条件
実機でCPU型番、RAM、GPU/VRAM、OS、runtime/依存/版、thread数、dtype/量子化、入力長分布、batch、辞書件数・snapshotを固定。query batch=1のcold（新プロセス/model load含む）とwarm（事前warmup）を区別。coldは最低20独立起動、warmは全test queryを固定順seedで3反復、p50/p95とサンプル数。tokenization、embedding、検索、融合、全体時間を別に測定。モデル準備/ダウンロードは別計測。索引作成時間・容量、モデル配布容量、プロセスピークRAM/VRAM、バッチthroughputも別記録。生成LLM併用時の資源競合を#9で評価。速度目標はbaselineのdev計測後、test前に登録。
品質ゲートを満たす候補のみ精度（最大化）・p95遅延/RAM/索引容量（最小化）でPareto比較。未達の場合は無理に採用せず、失敗の分類と改善案を出す。

## 成果物と公開範囲
corpus/model/run manifest、gold凍結hash、実行コマンド、機械可読なraw結果、評価集計、欠測・失敗、採用ADRを保存。秘密や未許諾データを公開しない。公開用結果は許諾済みデータのみ。ローカル再現と独立査読を要求。CIは決定論的な小型fixtureと指標計算の負例を対象とし、重いモデル比較は固定条件の手動/信頼済み環境で実行。時間だけをCI合否にしない。
