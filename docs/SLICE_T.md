# スライスT：製品成功経路の結合

基盤はmain `202cb342968ed529e6ef4a8ea03c5c90eaab096a`（PR #32、正式承認6192886441、PR/main各99 CI成功）。A〜Sの固定原本・旧コードを保持。直前host観測CPU11.7%、RAM1,406,349,312 B、disk37,973,934,080 B、GPU3111/8192 MiB。独立した資源回復機会は確認できず、再probe・WSL操作・実build/lookup/audit/install/inferなし。

## 製品実行順序（資源成立後のみ）

1. R `python -B tools/native_product_build.py --run`。固定Q16 sourceから隔離locked offline jobs1。成功SHAは独立保管。
2. R `python -B tools/native_product_lookup_measure.py --run --build-evidence-sha256 BUILD_SHA`。既露出単一queryのcold20/resident4限定、正式warmではない。
3. T `python -B tools/product_workflow_admission.py --run --r-evidence-sha256 R_SHA`。新規 `.local-slice-t/product-workflow-v1`、Sの子を専用child領域で使用。親shell raw、全子成果SHA、Sの21操作raw/receipt/DB chain・最終承認履歴、Rと最終辞書のsenses/snapshots/snapshot_senses/search_ftsの論理一致を検査。旧S出力を使用・上書きしない。成功後は独立保持のT SHAとR SHAを `verify_completed` に渡す（資源gate成立後）。失敗は成功として再認定しない。親WSL出力はtimeout付き収集後上限を検査するため、ライブメモリquotaではない。中間全DBの独立再構築は未達。

公開合成21操作回帰は実S workflow/replayと実SQLiteを使うが、CLI応答は合成であり新Q ELF、実辞書、実rafsi、意味・項構造の正解を証明しない。保存決定再生と新規推論も区別する。Linux CIのcapture分岐は小さな合成subprocessのみ。

## 監査済み推論

別の独立資源回復機会でP audit-v5/v2成功を取得し、真正な外部担当の権利判断を得てS `native_runtime_admitted_install.py` を使う。固定35 wheel/241117600 B、744/43/35、lock `22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab` は不変。実権利35件未判定、License/Expression双方空欄5、License-File宣言なし4（違反断定なし）。

T入口: `python -B tools/native_runtime_admitted_inference.py --run --attempt N --audit-install-sha256 S_SHA --install-sha256 O_SHA --audit-outcome-sha256 V5_SHA --rights-sha256 RIGHTS_SHA`。4 SHAは外部保管。S/O成功原本・v2再検証・rights source URL・Oのvenv/ABI/model/DB検査をhost/child/postで結合し、旧直接Oのみを拒否。外部権利の真正性/再配布権を認定しない。Qwen3-0.6B CPU FP32 RAM6120513720 Bを維持。1.7B timeout240秒、4B未取得、新規実推論未達。外部許諾なしに実行しない。

## 独立公開評価

`public_evaluation_complete_history.verify` はSの主全改訂に加え、各補助rawを管理者保管の索引SHAに結合し、全主/補助の公開算術、母集団eligible census不変を検査する。提出契約は [CUSTODIAN_HANDOFF](CUSTODIAN_HANDOFF.md) を参照。非公開test144、個票、gold、私有群統計は受付しない。真正性・独立再標本化・専門家・権利・品質gateを認定しない。評価契約/閾値、gold0/freeze falseは不変。

## 公開回帰結果

Windows最終ローカル試験: product_workflow_admission 4/4、product_workflow_regression 5/5、native_runtime_admitted_inference 6/6、public_evaluation_complete_history 4/4（合計19/19）、Git Bash構文検査2/2。横断回帰は全21操作、実SQLiteの中間承認状態・履歴・FTS・親受入、最終language/snapshot/FTS改変の再hash拒否まで検査。CLI応答・外部R/source/contextは合成。推論入口は外側stderr空を成功条件とし、O内部モデルstderrは既存SHA検査を保持。外側rawは各8 MiB prefix、観測/保存量とSHA、timeout時部分出力、部分子receiptを保存する（subprocess収集後の上限であり強制メモリquotaではない）。

## 未達

資源回復、実Q build/性能/21操作、実監査/権利/導入/ABI/推論、独立専門家2名以上+別裁定、159形態裁定、独立形態/構文参照、正式固定評価/全test warm/配布。旧原本・未達を保持し、タグ、バイナリ公開、正式採用ADR、Issue closeを行わない。公開CIは軽量合成回帰とshell構文検査のみ追加。


## Y後のS/T/U製品経路の修正

Sの実入口 `pins()` は、旧M `m.pins()` と旧cold `cold.pins()` が現在rootのJ15等値を強制するため、新Qに対して停止していた。Rの `verify_historical_reference()` を再利用し、MのJ manifest/ELF pinをRの固定Jとcross-bind、Mの残る全固定原本・旧replay原本・現行tool SHAを検証する。旧M/cold/J/R runner・Q16 source・本番形態pinを変更しない。TのS固定SHAは `8b3cfdd28985c5b4cb92d675160348c80d87f90a5f300e462aca6d1f1e529dde`、UのT固定SHAは `84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1` へ更新。W/Xの外部pin・既存source mapは現行Uを結合するため、そのコードは変更しない。

公開回帰は合成J15 snapshotと異なる現在root、合成ELF/保存trial/M原本で実validatorを通し、旧検証器の拒否、新入口の成功、manifest/ELF cross-bind・歴史source改変/extra・M原本/trial/旧receipt改変拒否を確認する構成。既存の公開実CLI/4 checkpoint/21操作合成回帰を維持。実Q/R/Uは未実施であり、S/O導入→T/Vには別途旧J root照合が残る。真正外部権利・資源回復・実推論・X人間承認・正式品質/性能/配布は未達。全正式gate false、gold0、freeze false、全Issue OPEN。
