# スライスV：native worker原本保存と親再検証

基盤main `00c3044477aebbafd2bda599b13fbab08d146e85`、tree `8e69c787a739dc3a77fcc4b239038dd01ee07a1e`。U PR #34の正式独立再査読6193893224、PR CI47390506301・main push CI47391153865の全110/110成功、Issue #1〜#9個別同期9/9、全OPEN。本番CLI33回・test-only Rust29回、Rustハーネス15/15は公開合成入力のCI実行であり、実Q/固定本番形態辞書・新規モデル推論ではない。初回2失敗は履歴に保持。

## 具体的な欠落と設計

O/Tでは `local_semantic.py run_inner` の一時領域に実infer-worker request/response/decisionがあり、実行後に消失する。旧 `offline_qwen_native.py` はその外側のJSON等のhashを保持するがworker生ファイルを復元できない。Uは外部5 SHAとouter原本を検証するだけであり、旧raw_worker_result_verified=false/full_model_result_acceptance=falseを変更しない。既存O/T/U・固定J/Q Rust/Cargo・既存成果は不変。

Vの `tools/native_worker_raw.py` と `tools/native_runtime_raw_inference.py/.sh` は新規scope `native-worker-raw-v1` / `admitted-native-worker-raw-v1`。既存固定J lexical baseline、固定0.6B CPU FP32 `local_semantic.py infer-worker`、新鮮な固定J Rust replayを別プロセスとして結合。既露出固定queryの最初の1件のみ。`worker-raw/` に実request.json、response.json（workerが直接生成）、decision.json、dependencies/loader/baseline/worker/replayのstdout/stderr、evidence.jsonをexclusive保存。request SHA・候補ID・選択・出典・固定形態辞書・runtime/モデルmanifest・fresh replayの整合を再検証する。responseはdecode済み選択/metricsであり生生成token IDは存在しない。親の再検証は原本間と固定入力の結合であり、外部発行者の真正性・同時不変性の証明・意味/項/構文の科学的認定ではない。

各stream最大8 MiBを取得中に制限し、実プロセスexit/経過/command SHA/stream bytes/hashを保存。timeout/overflow/欠測は拒否、原本を上書きしない。Linux固定direct childに親死亡SIGKILLと親PID race guard、timeout時process group kill。RLIMIT_FSIZEはworkerのみで、Rust/SQLiteに適用しない。任意の孫プロセスの完全containmentは保証しない。Windows外側はdirect WSL launcherを止め、内側専用shellは960秒timeout、外側980秒。外側の断片に全stream取得済みのSHAを捏造しない。固定DBはSQLite read-only immutable URI、既存WAL/SHM/journalを拒否、writable fallbackなし。実J ELFでのURI互換性は未実行。失敗時のneutral baselineはfresh admissionと固定入力照合が成立する場合のみ非採用原本として保持。資源拒否後の再probe/重いpostpins・モデルretryなし。

## 実行と受入（まだ実行しない）

真正な外部権利判断、実audit-v5/v2、S監査済み導入/O install/ABI成功、独立資源回復後のみ、Windows hostから次の新規入口を一度実行する。0.6B RAM >= 6120513720 B、既存host/WSL CPU・disk・GPU条件、専用bash `unshare -Urn`、loのみ・外部routeなし、固定source/ELF/DB/モデル/venv、既存pinを維持。新規 `.local-slice-v/runtime-infer-vN` と対応する既存O install attempt Nを結合。

```sh
python -B tools/native_runtime_raw_inference.py --run --attempt N --audit-install-sha256 S_SHA --install-sha256 O_SHA --audit-outcome-sha256 P_SHA --rights-sha256 EXTERNAL_RIGHTS_SHA
```

成功した場合だけ、独立保持した完成V evidence SHAを含む5 SHAで `verify_completed(attempt, expected_sha256, p)`。事前に独立資源回復を確認し、現在のhost gateが拒否すればpayloadは読まない。外部4 pins・S/O/v5/rights/ABI・Linux子のvenv前後tree（Windows親はreceipt/interpreter照合）・固定J入力/モデルの親前後照合・outer/inner rawとnamespace・process command・replayを再検証。技術的成功時のみ `raw_worker_result_verified=true` / `worker_response_chain_verified=true`。`full_model_result_acceptance=false`、`raw_generated_tokens_available=false`、外部権利真正性・正式品質/性能/offlineゲートfalse。旧O/T/U receiptのみや欠落・改変・不一致・再hashした不正選択は拒否する。受入APIは追加モデル/Rust起動をしない。

## 公開回帰と残存受入

PR #35 初回HEAD `3b5d0b94b2a967a2d62ce7707562aff5a7eee96e` のCI 47395722664は114/114成功（Linux実capture 3/3）。独立正式査読6194404988はREQUEST_CHANGES。原本のhashが一致しても固定Jが生成できない項マーカー/詳細draftを受理する欠陥を修正した。固定 `semantic_detail.rs:6–102` のUTF-8 byte offset、ASCII境界、brace/underscore、Unicode White_Spaceと固定句読点のtrim、240 Unicode scalar・先頭32件と全count、ordered条件、項候補・例文・固定不確実性の全フィールドを再導出し型も照合する。非空の日本語markerを含む完全保存chain正例と、baseline/replay/選択/出典を整合させ全process/file/receipt hashを再計算した改変負例（offset、bool index、excerpt、truncation、places、examples、uncertainty）を追加。固定J/Q・O/T/Uは変更しない。これらは意味/項構造の専門家評価ではなく決定論的出力契約の検証である。

公開小subprocessの実capture、合成原本の実validator、別Linux capture検証、親外部境界mockの全chainと拒否回帰を必須CIに追加。修正後Windows portable worker 6/6、wrapper 7/7、専用shell構文1/1を実行成功。wrapper実子入口・親受入の合成連鎖、outer capture起動時censusの競合回避、host/WSL/post gate拒否前の重いsource/payload検証禁止、改変・外部pin不一致・full model誤認拒否を検査。Linux専用3件（実preexec親死亡signal・worker限定RLIMIT・timeout/overflow・実親死亡/子reap）は初回PR CIで実行成功、修正HEADでの再検証は未確認、ローカル未実施。CIは実資産・実WSL・実モデル・正式offline計測の証拠ではない。旧資源観測RAM1,406,349,312 Bで拒否、独立回復未確認、新規probeなし。真正35 wheel/241117600 B、744/43/35、全権利未判定、宣言両空欄5・License-File宣言なし4（違反断定なし）。実監査、真正外部権利、導入/ABI・実推論は未達。実Q build/検索/21操作/性能、固定test144と独立専門家2名以上・別裁定・159形態、正式品質・性能・offline/配布未達。gold0/freeze false、正式閾値不変。非公開原本をGitHubへ送らず、タグ/バイナリ公開/ADR採用/Issue closeなし。


## Slice Y source-pin compatibility

V now validates the historical J manifest SHA against `offline_qwen_native.PINS`, checks the exact 15-file source census under `.local-slice-j/build-source`, and verifies all other old fixed inputs/ELF without requiring current root files to match J. The old `offline_qwen_native.verify_pins()` and J source/ELF remain unchanged; V no longer calls the old root-equality verifier. Updated `native_worker_raw.py` SHA-256: `4ab768a91acbf074a92b74a3ca77a1350fc06b759651c0f28f4126e3ca599d16`. This is code/pin compatibility only; no V worker or real inference was executed.


## Current-Q installからのV受入

V scopeを `admitted-native-worker-raw-v2-current-q`、出力を `.local-slice-v/runtime-infer-current-q-vN` とし、旧O verifierへの依存を新current-Q専用 `verify_install(attempt,p)` へ変更。外部4 SHAの名前は維持するが新しい2導入receiptを必須とし、旧receiptを同等と扱わない。現Q16と旧J15/ELF、旧監査・権利・導入コードは別々に拘束する。Vはadapter Python `74215f59242deecf5410dd588091fd2772ecb05c246d02aebf40f67e2eaac1d8` とshell `54a630646399fea03349ba8ad4c3bb13addb0b1461b48f3cacb1fea9a9fa625a` を固定し、新専用venv/child SHAを用いる。J worker rawの5段階・選択/再生・未認証権利・full_model_result_acceptance=falseは維持。V raw captureの固定stageを導入4段階へ拡張（worker用制限とは別）。実際の推論は未実施。
