# スライスU：実CLIと状態遷移の受入

基盤main `37756e471004f8eb190fedd96c10def3b5bafedf`、tree `fc12dce21a730cd45bd99c52e5a772cd40de0a68`。T PR #33正式APPROVED 6193363468、PR/main CI各105/105、Issue #1〜#9後処理9/9、全OPEN。固定J/Q・既存成功/拒否原本を変更しない。前回host RAM1,406,349,312 B拒否。独立回復未確認、再probe/実build/WSL/実監査/実推論なし。

## 公開実CLI回帰

初回PR #34 HEAD `9d2430af182ae80ae582b787b61c00540ab31332` のCI run 47388418889 step 7は本番固定gismu/rafsi SHA検査が合成辞書を拒否して失敗。独立正式REQUEST_CHANGES 6193702548を受け、本番pin・既存Rust/Cargo・固定Q16を変更せず分離した。修正版HEAD `9d9fa45240f084949510ad753d1414adec1786fe` のrun 47390068730は新規Rustハーネス15/15を含むcargo testが成功したが、実際のハーネス配置が想定したdeps配下ではなくstep 7の探索に失敗した。必須CIのlocked offline cargo test直後に、`cargo test --locked --offline --test product_public_fixture --no-run --message-format=json` のcompiler-artifactからtest実行ファイルを厳密に1件取得し、`python3 -B -S tools/product_cli_public_e2e.py --binary target/debug/lexigen --fixture-harness "$harness"` を実行する。欠測・複数・失敗は拒否。三語義の合成辞書、合成FP32ベクトル（実モデル出力ではない）、許可IDを用いる合成決定のみ。実製品CLIはimport、日本語検索、文脈only負例、単発/resident全結果一致、JSON/dense/SQLite hybrid、編集/取消/履歴/完全一致・FTS更新と5形態依存入口の本番pin拒否を検査する。別の `tests/product_public_fixture.rs` はcfg(test)の合成Lexiconと既存Rustモジュールを利用し、形態依存のanalyze/index・valid/missing/invalid/stale決定・索引fallback・既存語優先・2〜6成分compose/decompose・項構造/例文・承認を同じSQLite上で実行する。これは本番CLIでの形態成功ではない。4 DB checkpoint・出典・形態proofを接続し、実CLI呼出数とtest-only呼出数を別記録。合成入力の実Rust動作と実辞書・実モデル・正式品質/性能は別物。CIはOS隔離・正式warm実証ではない。ローカルでは実バイナリ未起動、純Python fixture self-testと新規Rustファイルのrustfmt検査のみ成功。CIの成否は実runで確認する。

## 実Q 21操作の状態遷移

独立資源回復後のみ、R build→R lookup成功SHAを外部保持し `python -B tools/product_workflow_checkpointed.py --run --r-evidence-sha256 R_SHA`。新規 `.local-slice-u/product-workflow-v1`、専用bash `unshare -Urn`、Sの21操作/固定原本/既存公開露出範囲・T親raw受入を再利用する。旧T領域やrunnerを変更しない。3つの追加checkpointは各最大512 MiB、コピー前にファイル容量+1 GiBの余剰diskを要求、WAL/journal/shmが存在すれば拒否する。閉じたDBのbyte一致と21 stepのDB hash連鎖で、18非変更操作・3変更操作を4独立状態に結合。全imported senses/snapshots/snapshot_senses/FTS rows、live approved ID/語義/証拠/履歴prefix、live/stale/revoked FTS MATCH、取消後の非存在、証拠不変をread-only検査。承認proof・compose/decompose・再検索provenance・固定rafsi/gismu hashを結合。ASCIIの既露出合成承認fixtureに限定、一般Unicode tokenizerや独立形態・意味・構文の正しさを証明しない。

CLI別wall time 21件、コピー別wall time 3件を別記録する。合成fixture、既露出単発・保存決定再生の診断であり、正式warm・全test性能、ピークRAM/VRAM、実index build/update計測の代替ではない。親WSL raw上限は収集後の制限。資源gate拒否時は私有postpins未検証を明示してfail closed、追加の重い読取をしない。失敗/部分出力を上書きしない。成功の外部SHAとR SHAを `verify_completed` に渡す（資源成立後）。実Qは未実施。

## 推論受入と欠測

`native_runtime_inference_acceptance.verify_completed_inference(attempt, expected_sha256, p)` は、真正に独立保持したT成功receipt SHAとTの4 pins（S/O/v5/rights）を全て要求。外部権利真正性は別確認。T外側生stdout/stderr、サイズ/hash、S/O/v5/v2/rights/ABI/モデル/DB、admission/namespace/子receiptと固定sourceを再検証する。O旧直接推論receiptのみ、部分/追加/改変出力は拒否。旧 `offline_qwen_native` はinner local_semantic request/result rawとstderrを保持しない。再構築したnative wrapper JSONのhashは生worker rawの証明ではない。raw_worker_result_verified=false / full_model_result_acceptance=falseを維持する。次は固定旧入口を壊さず、真正実推論時にinner request/result rawを隔離保存できる入口が必要。実audit/真正外部権利/実install/ABI/推論未達。35 wheel/241117600 B、744/43/35、全権利未判定、宣言両空欄5・License-File宣言なし4（違反断定なし）、0.6B RAM6120513720 Bを保持。

## ローカル検証と未達

公開軽量試験 checkpoint 3/3、checkpointed 3/3（T既存合成CLI応答を用いる全21操作と親replay、再hash中間DB改変拒否）、推論受入2/2、CLI純Python fixture 1/1、専用shell構文1/1。実機・新規モデル・独立評価なし。真正な専門家2名以上・別裁定、159形態、独立参照、固定test144、全arm正式評価・実性能・ライセンス/NOTICE/SBOM・release未達。旧gold0/freeze false/全正式gate false、正式閾値不変。私有資産を公開せず、タグ/バイナリ公開/ADR採用/Issue closeなし。


## Y後のS/T/U製品経路の修正

Sの実入口 `pins()` は、旧M `m.pins()` と旧cold `cold.pins()` が現在rootのJ15等値を強制するため、新Qに対して停止していた。Rの `verify_historical_reference()` を再利用し、MのJ manifest/ELF pinをRの固定Jとcross-bind、Mの残る全固定原本・旧replay原本・現行tool SHAを検証する。旧M/cold/J/R runner・Q16 source・本番形態pinを変更しない。TのS固定SHAは `8b3cfdd28985c5b4cb92d675160348c80d87f90a5f300e462aca6d1f1e529dde`、UのT固定SHAは `84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1` へ更新。W/Xの外部pin・既存source mapは現行Uを結合するため、そのコードは変更しない。

公開回帰は合成J15 snapshotと異なる現在root、合成ELF/保存trial/M原本で実validatorを通し、旧検証器の拒否、新入口の成功、manifest/ELF cross-bind・歴史source改変/extra・M原本/trial/旧receipt改変拒否を確認する構成。既存の公開実CLI/4 checkpoint/21操作合成回帰を維持。実Q/R/Uは未実施であり、S/O導入→T/Vには別途旧J root照合が残る。真正外部権利・資源回復・実推論・X人間承認・正式品質/性能/配布は未達。全正式gate false、gold0、freeze false、全Issue OPEN。
