# Current-Q 利用者入力・非LLM分析（固定評価とは別経路）

W/X は既露出1要求の真正推論・決定再生・採用を対象とする。任意の利用者入力を固定評価資産と混同せず、現行Qの一般入力に接続するため、独立した `tools/product_user_query.py` / `.sh` を追加する。Q16と本番形態pin、旧W/X・導入・評価証拠を変更しない。

## 利用範囲・安全条件

独立した資源回復確認と適用されるローカル利用許諾を得た後にのみ実行する。Windows host→専用bash→Linux unshare -Urn、loのみ、外部routeなし、CPU/RAM/GPU/disk admission、固定R build receiptとQ16、固定辞書・形態ファイルSHA、排他的attempt、DB sidecar拒否、各stage前後原本再照合、bounded raw captureを要求。現時点のRAM拒否1406349312 Bを維持し、実行・再probeしない。

1. 利用者が開発側の非公開testではない自分の概念・文脈を、UTF-8 canonical JSON（Python json.dumps(sort_keys=True, allow_nan=False)の既定ASCII escape＋LF）で `.local-user-query/request-vN.json` に提出する。query、hints（最大6）、retrieval（lexical/hybrid）、index_sha256、embedding_sha256 の5項目。lexicalは後二者null。hybridは `input-vN/index.sqlite` と `input-vN/embedding.json` に別途用意した既存索引・当該queryの単一embeddingの外部SHAを指定する。取得・モデル起動・新規埋め込み生成は行わない。利用者由来の真正性と埋め込み生成の真正性はプログラムでは認定しない。
2. `python -B -S tools/product_user_query.py --inspect --attempt N --request-sha256 REQUEST --r-build-sha256 BUILD` は、現行Q `analyze` / `analyze-index` のread-only baselineを実行する。外部R build pinを再検証し、`inspect-vN/baseline/baseline-stdout.bin` に候補・根拠・request IDを保存する。hostの成功receipt SHAを表示する。分析は非採用、全検証軸unknown。hybridのCLI内部lexical fallbackは表示のみ、後続選択に使用不可。欠落・改変した入力artifactは開始前拒否。
3. 利用者がbaselineと候補IDを確認し、別途 `selection-vN.json` を同canonical形式で作る。scopeは `current-Q explicit user query v1; non-LLM; no adoption`、request_sha256、baseline_evidence_sha256、baseline_request_sha256、mode（existing/compose/abstain）、ids、relation、definition。existingは候補ID1個（完全一致優先）、composeは既存候補ゼロの場合のみ許可ID2〜6、relation/definitionは明示、abstainは空ID。これは候補選択であって承認ではない。
4. `--resolve --attempt N --request-sha256 REQUEST --r-build-sha256 BUILD --baseline-evidence-sha256 BASELINE --selection-sha256 SELECTION` は旧baselineを独立再検証し、同じ入力でfresh baselineを再実行・raw SHA一致確認し、選択を決定JSONへ変換してQで再分析する。未知ID・旧receipt・source/DB/embedding変更・fallback・exact候補に反する選択・不正出力・namespace/timeoutを拒否。意味・項構造・構文はunknownのまま、Qの候補・構成根拠・grounded draft/例文templateを保持。結果は `resolve-vN/replay/baseline-stdout.bin`。自動採用・登録・公開しない。

## 証拠と限界

成功は親の厳密schema/namespace/資源/全raw process/command digest/原本/外部selection検証後だけ。独立SQLでの全検索順位再計算や利用者本人性の認証を主張しない。任意入力の候補を登録・編集・取消する一般化X経路、真正user embedding/LLM、実性能・正式品質・権利・配布は別途未達。既存W/X/lifecycleは変更しない。公開CIは小型合成receiptの検証、公開fixtureでの日本語文脈・候補選択・造語・逆分解・hybrid・fallback・stale選択・非破壊を試験する。本番形態SHAを緩めず、合成形態はtest-only Rust bridgeである。実Q/モデル/私有データを起動・読取しない。正式評価分母に加えない。gold0、freeze false、全正式gate false、全Issue OPEN。
