# スライスE — 辞書品質・詳細候補・排他・評価準備
2026-12-04 JST。基点 ff37b08e3daa736e8b8aafa2b289feecdb41258b。PROJECT_GOAL と正式品質閾値は不変。全Issue未完了。

## 1. 実装と根拠の境界
- semantic_detail.rs: 固定辞書本文の x1, x_1, x_{1} 等の文字列を位置付きで抽出。連続・順序一意の場合のみ項対応の仮説を作る。既存語・多義候補ごとの出典と本文、造語は最終成分をheadとした暫定仮説、da/de例文テンプレート。記号の出現は意味/項の正当性を証明しない。曖昧なmarkerの場合は空、構文・意味・項はunknown。自由生成の提案は既存の厳格schemaを維持。
- local_semantic.py: choice-detail は既存の有限状態候補選択にcompose時の関係分類M/P/S/A/U（modifier/purpose/subtype/association/unknown）を追加。候補IDと順序を制約し、関係は仮説。--embedding-model a8m/a25m は外部APIなしにローカル埋込作成、失敗時lexical fallback。--select-existing ID --request-sha256 HASH --model none により明示的候補選択、承認ではない。モデル失敗時は新鮮なbaseline再取得。承認は別CLI操作のまま。
- SQLite索引構築は stable lock sidecar、非ブロック OS lock、宛先検査から公開・cleanupまで排他。Windows msvcrt、POSIX flock、クラッシュ時OS解放。異常lock・hardlink拒否。競合と強制終了回復の実プロセス回帰。悪意ある外部操作・非対応FSは対象外。lockファイルは削除しない。
- validate-eval-db: schema2 manifestでcanonical corpus/provenance、cases、development exposure registryのSHAを束縛。ラベルはJSON配列 [source_id,sense_id] のコンパクト文字列、実DB存在検査。承認overlay禁止。既存240群の検査と開発露出queryの正規化一致を拒否。意味的重複/人間の独立性は別途判定。
- 新規テスト: 出典付き項仮説、合成の候補選択→形態→明示承認→編集→取消、存在しない語義ID/露出漏洩拒否、出力制約、辞書監査・再構成、排他。正式評価に合成fixtureを算入しない。

## 2. 形態監査・比較用snapshot
固定原本 LS-JA / LL-EN の全対象gismu/lujvo/fu'ivlaをローカル npm lojban@2.0.48 の romoi_lahi_cmaxes で比較。単一AST token・宣言種別・内部rafsi分節hyphenを除いた**原表記との完全一致**を要求。新規回収は小文字ASCII単語、5文字以上・末尾母音、旧制限の初頭子音のみ緩和（独立パーサ合意が必要）。元文字列を変換しない。既存データの無断上書きなし。判定不一致は疑義、真の誤受理/誤除外と断定しない。

| source/kind | 旧取込一致 | 回収 | 非正規除外 | 不一致除外 |
|---|---:|---:|---:|---:|
| JA gismu |1338|0|0|0|
| JA lujvo |182|0|0|0|
| JA fu'ivla |28|3|0|0|
| EN gismu |1342|0|0|0|
| EN lujvo |8017|11|0|1|
| EN fu'ivla |3436|488|156|2|
| 合計 |14343|502|156|3|

全15004語義、未知0、旧取込との不一致0（単一比較実装の観測のみ）。元のLLG-G 1342を含む別ローカルDBへ加算し16187語義。raw SHAはSOURCES/SLICE_C固定値。監査JSON SHA JA 7cf0257ca3f24b06974545c2981f700fe86f0d5289501c6ca92ccd543df5c116 / EN 723c352655907b683bec533a8e26920e841ec24acc3053e7f24002e342343c6b。新rows SHA JA ade8bca145f64f68414ebc85f8bc1c6cce99cf95b258dff1517409124d34bfd7 (1551) / EN 1cd2a5dbd0bf9bc23c9afe326d73e120992ade96fc003b60827d3971569e9ec0 (13294)。npm lock SHA 2f9ec75c83c28787e75fcd7db2ab63329052fa58d2a77c22ec8c47402c475766。Node24.19.0はパッケージ要求>=25未達。lock hashは実行ファイル真正性の証明ではない。比較用snapshotであり旧基準を正式に置換しない。LLG-G独立全件照合、別parser/専門家の負例、配布許諾、現行ソースの最新性、未知/不一致159件の裁定は残る。

## 3. 増分索引の実機測定
Ryzen7 3700X、RAM34282315776 bytes、RTX2070 SUPER8192MiB（観測時3862MiB使用）、Windows/Python3.13.12、ORT1.24.3 CPU2 threads batch1。旧索引のコピー、新DBへ502語義追加、元の辞書/索引を変更しない。両モデル実更新後にRust hybrid-sqliteで全件検証・検索成功。
| model | reused | encoded | 秒 | bytes | sampled RSS bytes |
|---|---:|---:|---:|---:|---:|
|a8m|15685|502|11.8704|32063488|313036800|
|a25m|15685|502|16.4735|32063488|392003584|
corpus SHA 5116fe51adad1b7807dfefc272fc76224ec4af45080c02bb921e0abbdd898e3d、provenance SHA a9b61c90043aa137675cdc32391b8f5ada48f9e0b6ae4c3254b1459c4bfb4bfc。index SHA a8m 286de6efd29bb177a85f56f472a7cebb4526240642418ff74fe041d751b435e9 / a25m cee2996f80893a4fd92bf9e8d1734306c51c981adbd2a91b1073ce7cfa3ad8b0。20ms RSS観測、他プロセスあり。正式資源比較ではない。

## 4. 実辞書・意味経路の観測
- 同一探索query/旧15685辞書、a8m自動埋込、baselineは4.287s埋込サブプロセス、validated_index/ambiguous。
- Qwen3-0.6B choice-detail: 同一入力、2111 input/3 output、load26.1733s/tokenize0.0659s/generate19.7561s/worker total49.7990s、RSS5248598016 bytes、CPU backend VRAM0。ambiguous、1既存語義選択、構成語なし。後続修正で保存済み選択を同一request hashで再生し詳細1、項/例文0（本文のmarkerが曖昧/なし）。実LLM再推論ではない。
- 別の日本語概念「走る」に対する開発者の明示選択シミュレーション: validated candidate、項仮説4、例文テンプレート2、意味/項/構文unknown、unapproved、stale hash拒否。ユーザー承認ではない。
- Qwen3-1.7B revision 70d244cc86ccca08cf5af4e1e306ecf908b1ad5e、固定10ファイル照合成功、weight合計4063515592 bytes、LICENSE SHA 832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e。240秒制限でworker timeout、観測242.2855s、baseline fallback。成功推論・推論レイテンシとして計上しない。4B未取得/未実行。FP32 admission 3×weight bytes+1.5GiBの推定必要量と空きRAMを比較、不足時baseline。観測時空き約3.2GiB、他処理との競合。これは実行時ハード上限ではない。OpenVINO未導入/未測定。外部推論API未使用、OS通信遮断未検証。

## 5. 開発探索評価
tools/dev_retrieval_pilot.py、実辞書15685、16開発可視概念、各1 query、LLG-Gの特定語義IDを暫定単一targetとした（日本語辞書の同語形は語義ID一致としない）。比較用raw SHA d3b4e98a862a7ccba670b84c5cc47f02bb46ad80a9053a542ac6e628db77fb41。各arm16/16完了。
| arm | ID hits@1/5/20 | 語形hits@1/5/20 | MRR | 観測p50/p95 ms |
|---|---|---|---:|---:|
| BM25 |0/0/0|12/14/15|0|46.61/167.26|
| a8m dense |12/15/16|14/16/16|0.8365|235.30/3163.68|
| a8m hybrid |2/15/15|14/16/16|0.4531|348.30/3721.99|
| a25m dense |11/14/15|13/16/16|0.7656|218.49/2574.80|
| a25m hybrid |0/14/15|11/16/16|0.3601|318.90/3089.75|
dense時間はhybrid内のvalidated scan+embedding、hybridはfresh CLI+embedding（model load/artifact write別）、warmupあり、各16回、他処理併走。正式cold20/warm×3、RAM/VRAM、confidence interval、gold、採用Paretoではない。融合の語義ID順位悪化を調査対象にする。品質ゲート未評価。
tools/dev_draft.py で6層候補×16=96開発草案（SHA ac3fc31c45878bad8456585793fe21e63632c9531861eacc45801044ced784aa）、語義gold/negative未付与、独立性未裁定。固定test0/144。exposure list 96 SHA 5f4b00315a365cb71083844a2e530538665e20d4efce53666aca4f749b535343、過去の他の開発queryも凍結前に追記。テストは開発から分離した人間の担当者が作成し、専門能力確認済み2名以上で独立盲検評価。AI代替禁止。

## 6. 再現
準備済み許諾ローカル辞書・固定モデル・npm環境を利用。出力は未存在 .local-* 内パス。元DBのSQLite backupと元索引のcopyは操作前に別パスを用意する。新しい比較DBに JA/EN manifest/rows を import し、両コピー索引を sqlite_vectors.py で増分更新する。
```
python tools/audit_dictionary.py --parser .local-slice-d/parser --output .local-slice-e/dictionary-audit
python tools/derive_audited_snapshot.py --source ja --audit .local-slice-e/dictionary-audit --output .local-slice-e/ja-comparison --confirm-local-use
python tools/derive_audited_snapshot.py --source en --audit .local-slice-e/dictionary-audit --output .local-slice-e/en-comparison --confirm-local-use
python tools/dev_retrieval_pilot.py --db .local-slice-c-dictionary/store.sqlite --a8m-index .local-slice-d/full-a8m.vectors.sqlite --a25m-index .local-slice-d/full-a25m.vectors.sqlite --output .local-slice-e/dev-pilot.json
python tools/dev_draft.py --output .local-slice-e/dev-draft96.json --exposures-output .local-slice-e/dev-exposures.json
python tools/local_semantic.py run --release --model none --db .local-slice-c-dictionary/store.sqlite --query "走る" --index .local-slice-d/full-a8m.vectors.sqlite --embedding-model a8m
```
明示候補選択は同じ引数に --select-existing ID --request-sha256 HASH を追加（前回JSONから取得）。--model 0.6b で候補選択、--format choice-detail が既定。1.7bは取得済みだがメモリ不足/timeoutならfallback。cargo test --locked --offline、cargo clippy --locked --offline --all-targets -- -D warnings、Python self-test群。新規評価入口 validate-eval-db DB MANIFEST CASES EXPOSURES はschema2、manifest fields: schema_version, cases_sha256, corpus_sha256, provenance_sha256, exposures_sha256, case_count。構造検証のみ。固定testデータは含めない。許諾未確定原本・辞書DB・モデル・raw個別結果・承認語の公開は禁止。正式品質/性能・人間評価・独立形態/構文・ライセンス・通信遮断再現・v0.1リリース未達。
