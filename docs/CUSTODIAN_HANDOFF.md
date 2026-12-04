# v0.1 独立管理者・専門家・許諾担当への引渡し契約（未実施）

本書は [評価契約r1](EVALUATION_PROTOCOL.md) の運用手順であり、freeze承認・正式評価・許諾の代替ではない。開発側へtest144のquery、gold、個票、私有群統計、評価者の私有情報を返さない。ここには実testもその例題も含めない。

## 1. 事前に独立当事者が固定する証拠

| 担当 | 私有保管する必要証拠 | 検証・停止条件 |
|---|---|---|
| 許諾担当 | 辞書・原典・モデル・参照実装ごとの版、取得元、許諾根拠、ローカル利用・再配布区分、帰属、制約 | 未確認資料を配布しない。利用条件の未確定時はfreeze不可 |
| 独立管理者 | dev96/test144・6層各16/24、17フィールド、重複と意味漏洩監査、私有gold commitment、snapshot/provenance、選定規則、全arm config、seed、評価契約 | 同義/反義/項方向/翻訳等の概念群越境を実内容で確認。開発露出v6・commitment v3と以降の履歴を照合。test非公開、独立保管 |
| 人間専門家2名以上 | 能力・経験と独立性、盲検ID対応、独立評価の軸別判定と理由・出典、提出digest | モデル名を隠す。未判定はnull。AI査読は代用不可 |
| 別裁定者 | 各提出のdigest、対立理由、最終裁定・未決、履歴 | 自己裁定・同一人物重複禁止。形態159件の不足レビュー318/裁定159も実提出で解消 |
| 実験担当（独立管理下） | 同一条件の全登録armの実出力・順位・失敗、資源raw、overlay再検索、通信隔離証拠 | 欠測・未取得・timeout・採用0を成功としない。既存語と新語の別分母。test後の再選定は未使用testで再検証 |

公開manifestは `preregistration_preflight.py` の `validate` を満たす `preregistration-manifest.json`。schema_version=1、scope=public_commitment_only、test_groups=144、development_groups=96、test_strata各24、development_strata各16、uint64 seed、reviewer_count>=2。commitmentsはtest/development/corpus/provenance/evaluation_contract/selection_protocol/model_configurationの各SHA-256。evidenceは8種のopaque referenceとSHA。参照の実物・真正性・権限は独立当事者が確認する。ファイルのSHA一致だけで許諾/盲検/専門能力を推定しない。既存r1契約のMRR cutoffとその他補助指標、速度閾値はtest参照前に明文化・独立査読する。

## 2. 私有側の数値変換契約

`tools/custodian_observation_reference.py` の厳密フィールドを使用する。`contract` はstratum(文字列1〜6)→group ID(各24)→opaque query ID→`gold_count`, `place_items`, `overlay_fixture_queries`。group/query IDは全体で固有、各群非空。gold_countは1〜4層で正、5〜6層で0。項rubric0〜5、6層0。overlay membership 0/1は現adapterの規約であり別overlay実測を代用しない。候補数は実出力を分母とする。

`observations` は登録arm→同一stratum/group/query→ `outcome`, `retrieval`, `appropriate`, `false_adoption`, `candidates`, `place`, `appropriate_abstention`, `appropriate_paraphrase`。outcome nullは未実行、abstainは観測済み保留。retrievalはgold対象の `hits_1`, `hits_5`, `hits_20`, `first_rank` またはnull。first_rank nullはtop20未取得、retrieval全体nullは欠測。候補の `meaning` は1妥当、`morphology` と `unknown_rafsi` は1違反、各nullは未判定。placeは `query_valid` と固定項数の `items` またはnull。部分欠測は完全判定でない。適切existingには正採用、適切novelには同一候補の3軸既知妥当、対象項rubricには完全妥当が必要。実際に選択した候補と裁定の対応は管理者が私有原本で確認する。

全armの `resources` と `overlays` は公開schema2の契約に従う。cold20以上の独立起動、warm全query固定順3反復、p50/p95、段階時間、RAM/VRAM、容量、構築/更新、条件・欠測理由を原本と照合。別overlay fixtureの結果を固定SHAで結合。補助指標が未実装なら欠測を維持し、正式採用に進まない。

## 3. 実行と公開境界

独立管理環境の信頼済み自前コードから `custodian_evaluation_runner.evaluate(manifest_raw, registered_arms, contract, observations, resources, overlays, **anchors)` をimportする。CLIに私有ファイルを渡す経路はない。anchorsは `query_contract_sha256`, `registry_sha256`, `contract_sha256`, `manifest_sha256`, `development_sha256`, `exposure_sha256`, `eligibility_sha256`, `group_eligibility_sha256`, `overlay_fixture_sha256`, `seed`。受領後の入力から期待値を再生成して照合したことにしない。canonical JSON SHA方式は `public_evaluation_result.canonical` を使用し、raw manifest/評価契約は実bytes SHAを使う。group eligibilityと公開eligibilityは異なるanchor。query contractと私有group anchorは私有側のみ。

戻り値の `public_bytes` がNoneなら理由を記録して停止。未定義bootstrapを再抽出や0補完しない。返されたbytesだけを新規 `public-evaluation-result.json` へ排他的に保存する。登録armファイル、manifest、公開結果を独立当事者が開示範囲を確認してから渡す。公開CLIは次の通り（大文字は実際に事前固定した公開SHAに置換）。

```
python tools/public_evaluation_result.py --manifest preregistration-manifest.json --arms registered-arms.json --result public-evaluation-result.json --expected-sha256 MANIFEST_SHA --development-sha256 DEV_SHA --exposure-sha256 EXPOSURE_SHA --eligibility-sha256 PUBLIC_ELIGIBILITY_SHA
python tools/public_evaluation_workflow.py --manifest preregistration-manifest.json --arms registered-arms.json --result public-evaluation-result.json --expected-sha256 MANIFEST_SHA --development-sha256 DEV_SHA --exposure-sha256 EXPOSURE_SHA --eligibility-sha256 PUBLIC_ELIGIBILITY_SHA --output public-evaluation-revision.json
```

改訂時は新規出力ディレクトリ、`--previous`、外部保管した `--previous-sha256`、最新から順の全 `--ancestor`、固定enum `--reason` を使用。旧版を上書きしない。公開結果と改訂SHAは監査台帳に保持。validatorの成功は構造・必要条件に限る。全arm実出力の同一候補の軸間結合、専門家資格、独立保管、test commitmentの開示整合、許諾、実通信遮断は別の真正な証拠が必要。現実装のfreeze/formal gateはfalse固定。外部の承認を得ても開発側が手でtrueに書き換えない。

## 4. 補助指標（スライスP・別報告）

`custodian_auxiliary_reference.evaluate` はLと同じprivate contract/observations/resources/overlays/anchorsに、同一arm/query universeの `aux_contract` と `aux_observations`、事前固定した `aux_contract_sha256` を追加する。各queryのcontractは `query_language="ja"`、`gold_language_counts`（ja/en/otherの非負整数、合計がK gold_count）、`component_gold_counts`（0〜6単位、gold0も明示）、`risk_eligible`（hard_negative/antonym/place_directionのbool、後二者は前者の部分集合）。observationは `language_gold_positions`（各言語別top20 gold順位の昇順整数列または主retrieval欠測時null）、`component_gold_positions`（固定各単位の順位列またはnull、gold0はnull）、`confusion`（各riskの0/1/null）。未実行・未判定を0にしない。非採用は混同なし0だが、誤採用率や適切回答ゲートの代替にしない。実際の語義ID・gold partition・risk/成分ラベル・専門家判定の真正性は管理者側で検証。

主schema2は不変。返却 `auxiliary_bytes` は主result SHA・manifest SHA・registry SHAに結合した別のpublic auxiliary schema1。goldあり言語別query/成分単位のRecall@1/5/20・Hit・MRR(top20)とrisk queryの混同率、別census、欠測、全群bootstrap10000、層別point。私有group/query/anchorを公開しない。正式test前にこの補助定義・MRR cutoff・公開範囲を独立事前登録する。合成試験以外未実施、正式gate false、主schema2の補助欄の欠測表示を勝手に置換しない。

Qでは `public_auxiliary_bundle.validate` に許諾済み公開raw bytesと登録arm、最新からの公開改訂祖先、独立保持の期待SHA（manifest/development/exposure/eligibility/main/auxiliary/revision/contract）を渡す。主schema2/補助schema1の結合、共通eligible、欠測と比率・census・主指標との必要条件、祖先SHAと最新改訂検証を確認する。私有anchor・個票は渡さない。元の旧改訂結果の再検証、私有観測からの独立再計算、真正性や正式gate認定は別作業。CLIは公開数値合成試験のみ。実test144やgoldの作成を要求しない。

## 5. 公開全履歴の提出（S）

開発側へ渡すのは公開許諾済みの manifest raw、登録arm raw、最新補助 raw、最新から順の各 `(revision raw, 対応する主schema2 result raw)` の組だけ。各改訂のresult原本を保持する。事前固定のmanifest/development/exposure/eligibility/contract/overlay fixture SHA、公開後に独立台帳へ固定したregistry raw・最新revision/result/auxiliary SHAを別経路で受け取る。信頼済み管理者コードで `public_evaluation_history.verify(manifest_raw, registry_raw, auxiliary_raw, history, anchors=anchors)` を呼ぶ。anchorsの厳密キーは `manifest_sha256`, `registry_sha256`, `development_sha256`, `exposure_sha256`, `eligibility_sha256`, `contract_sha256`, `overlay_fixture_sha256`, `head_revision_sha256`, `head_auxiliary_sha256`, `head_result_sha256`。成功は公開集計再検証と外部anchor一致のみ。過去補助原本の再検証・独立再標本化・真正性・許諾を代用しない。履歴32件、総32 MiB、各2 MiBの上限で拒否する場合は私有データを抜き出さず管理者と仕様変更を査読する。私有入力受付CLIなし。

提出前に独立管理者は実際の本人性・所属/能力・権限・独立性を開発者以外の経路で確認し、専門家2名以上の盲検個別提出と別裁定者による裁定の対応を私有台帳に記録する。形態159件は個別2判定と別裁定を要する。権利担当は各資産の出典、固定hash、実行許可と再配布許可、通知・帰属、判断根拠、判断主体の権限を私有保存する。開発側への提供は許諾済み公開集計と独立保持hashに限定。外部主体の真正性はこのAPIで認証しない。自己生成receiptでの承認は禁止。

## 6. 主・補助全公開改訂の提出（T）

Sの10 anchorsに加え、独立管理者が公開時に別保管する索引rawのSHA256を別経路で受領する。索引は `schema="public-evaluation-complete-history-v1"`, `manifest_sha256`, `registry_sha256`, `entries` の厳密4キー。entriesは最新から順に `revision`（連続整数）, `revision_sha256`, `result_sha256`, `auxiliary_sha256` の組。開発側へ渡す全改訂を `(revision raw, 主schema2 raw, 補助schema1 raw)` の三つ組として提出し、`public_evaluation_complete_history.verify(manifest_raw, registry_raw, index_raw, history, anchors=anchors, index_sha256=external_index_sha256)` を呼ぶ。32改訂、総32 MiB、各2 MiB（索引64 KiB）の上限。全祖先、主結果の保存validation、全補助算術/主指標整合、各層・armの補助eligible census不変を検査する。既存Sの最新補助のみの検証は完全履歴の代用不可。真正な外部管理者・事前登録・権限・独立性・私有評価・再標本化・許諾は引き続き別確認。公開許諾のないraw/私有データは提出しない。索引SHAを開発側で自己発行して承認しない。合成fixture以外の実提出なし。

## 7. 未決

独立管理者、人間専門家2名以上、別裁定者、許諾権者の実提出なし。正式gold0、実test未生成・未閲覧。開発r4は96群1884候補全ambiguous。受入閾値はPROJECT_GOAL/EVALUATION_PROTOCOLのまま。正式品質制約付きPareto・全機能offline・リリース未達。公開結果に含められない失敗例は私有保管、開発側には許諾済み集計のみ。開発側の追加技術作業は独立参照、実推論隔離、補助指標と資源計測、実用機能の検証を継続する。
