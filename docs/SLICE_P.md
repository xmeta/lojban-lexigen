# スライスP — 実依存監査・権利引渡し・常駐検索診断・補助評価

部分実装。O統合main `4da810d132abccf21482380eac8d6fb8fe0ed0e4`（PR #28、独立承認6187994925、main CI77/77）を起点。Rust変更なし。正式評価契約、全受入閾値、固定test144非公開、gold0、freeze/正式ゲートfalseを維持。

## 実wheel静的監査

Oの35実wheel（241,117,600 B）、固定lock SHA `22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab`、供給/取得原本、v2閉包拒否、v3 WSL RAM拒否を変更しない。新規 `native_runtime_audit_v4.py/.sh` はv3閉包、実wheel RECORD全payloadのstreaming hash/size/census、実METADATAと公開sidecar SHA、同梱12 vendor metadata、license/NOTICEの実member SHA/size、予算、各stage資源、OS隔離、非公開SBOMと集計を結合する。候補コードをimport/installしない。2/2合成試験。検査結果は権利許諾ではない。

実行は一回だけ。host CPU90.5%、RAM1,929,834,496 B、disk36,010,192,896 B、GPU3483/8192 MiB・利用率35%。CPU≤50%/RAM≥3GiB条件でhost拒否、WSL起動なし、exit2。admission SHA `4990f23d917904c7f63ee0810e19d4c53bdecfa8ea55a6e20d8eac6b42ba3a8a`。実閉包/RECORD/通知監査未実施。再試行なし。

`native_runtime_audit_receipt.py` は歴史保存用validator（3/3合成試験）。固定admission・source・lock、Linux errno、厳密receipt census、各wheel/closure/SBOM/集計の結合を検証する。実拒否の検証成功（host_refusal_verified、success_verified=false）SHA `135d49b3ad7177f1edbc6dd9da3a0937626826a0520e41388dad38c040e23250`。独立査読で旧成功検証のSHA欠落と依存辺欠落のP1二件を検出したため、原本を維持し、新規 `native_runtime_audit_receipt_v2.py` を現行成功経路に必須化。closure/SBOM必須SHA、固定供給metadataの全依存辺744（active43）、context・extra・version・全35到達の完全照合を追加。公開合成試験2/2、固定供給metadata照合1/1（ローカル専用、実wheel閉包の再計算ではない）。`native_runtime_audit_resume.py/.sh` はv2必須・旧証拠固定・新規audit-v5出力・一回限り明示実行、合成試験3/3。実成功は未取得、resume未実行、再試行なし。保存receiptの整合性検査はwheel payload独立再hashではない。

## 権利引渡し

`native_runtime_rights_handoff.py --prepare` は固定実lock、供給metadata、35件の取得receipt/全SHAを照合し、確認対象・出典URL・宣言・sidecar SHAと全許諾nullのローカル専用worksheetを作成する。実35/35、License/License-Expression両方欠測5、License-File宣言なし4（classifiersや実archive通知を否定しない）。実archive通知確認は未完。権利receipt不在。出力 `.local-slice-p/rights-handoff-v1/pending-review.json` SHA `5654c5ccc400fc05f203add8396cf851cbdf51a32ff4c117af85ae85434e81bf`、runner SHA `a72e19799d8f8727602ad820a532b0e10b901c1b5728ae037ef45bf0b07f87ac`。自己試験2/2。

外部担当者は実archive通知/同梱依存/利用条件を確認し、必要に応じて権利者の根拠を取得する。O installerのschema1 local-install-only receiptを、各filename/SHA/source_url/license_expression/local_execution_authorized/redistribution_authorized/approval_reference付きで独立に提出し、別経路でSHAを固定する。`--check-receipt-sha256` は構造と固定供給URLを照合するだけで、真正性や許諾を証明しない。未判定を承認に変換せず、worksheetをinstaller receiptに流用しない。実閉包・RECORD・実権利証拠・資源を満たすまで導入不可。辞書/モデル/コード/再配布は別判断。

## Resident候補検索の診断

J固定Rust CLIはargv単発execute→JSON→exitでresident APIなし。新規 `native_lexical_resident.py/.sh` はsrc/store.rsの固定SQL（SHA `5072a4041715b87f6a94b71098719a33e598d04872337178eea9bcaa492e294a`）、既露出1query、固定実辞書backup、J lookupとのordered全6field候補一致を必要条件にする。Python system SQLite readonly単一接続で初回＋5反復、nearest-rank p50/p95、current RSS/peak Python RSS、Rust単発CLIのelapsed/child RSSを分離。tokenizerはASCII/CJK限定。候補同一性はこのqueryのみであり、Rust bundled SQLite・provenance・CLI全体・dense/modelとの一般同等性は主張しない。

各stage・各反復の計時外WSL資源判定、host資源、admission/source/fixture/ELF/query/SQL SHA、OS namespace/route、全sampleの個別receipt・集計再計算・出力census、固定Rust stdoutからの候補hash再導出を共通validatorで検査。4/4合成試験。P host拒否後に実行を繰り返さないため実resident計測未実施、正式warm=false。過去cold4/20・0/20・Windows8/20は独立に維持、O cold v4実行未達。

## 独立管理者側の補助評価

`custodian_auxiliary_reference.evaluate` は既存L runnerの同一私有数値入力を再利用し、主schema2 bytesが成立した場合にだけ別のpublic auxiliary schema1 bytesを生成する。主評価/正式ゲートを変更しない。固定日本語query、言語別gold数のja/en/other分割とtop20取得gold順位集合（互いに排他、合併の@1/5/20件数とfirst rankがKの観測と一致）、固定component gold数0〜6単位と各取得順位、hard negative/反義/項方向の適格フラグ、実誤採用観測との整合を検査。

日英/日日は対象言語goldありquery、成分はgoldありcomponent単位、混同は事前固定risk対象queryで実際の誤採用が該当するか（非採用は0、未実行/未判定null、採用なしを品質合格としない）。全component/gold0/適格・実行・採用・既知誤採用censusを別記。Recall@1/5/20・Hit・MRR(top20)を各unitの比率から集計する。群単位の固定seed10000回bootstrap、全群を維持し分母0再標本は未定義、層別pointも報告。既存Lのpaired bootstrapは不変。6/6軽量合成試験のみ（wrapper境界試験はmock、L本体の正式実行ではない）。実test・gold・query・group統計・私有anchorを開発側へ返さない。補助定義は独立管理者が事前登録に反映・確認するまで正式採用判断に使わない。

## 次の条件

host/WSL資源回復後の独立実監査、外部権利receipt、隔離導入/pip check/CPU ABI、host/WSL最低6,120,513,720 Bの固定Qwen FP32実推論、独立cold20と正式resident warm全test3反復、全機能offline、専門家2名以上＋別裁定者、159形態裁定、正式gold、品質制約付きPareto、許諾・releaseが未達。全Issue OPEN。公開はコード・合成fixture・集計・SHAのみ。
