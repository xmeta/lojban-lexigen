# スライスQ — 製品resident検索・監査成功回帰・公開補助評価結合

状態: 部分実装。正式品質・性能・freeze・配布ゲートは未達。Pの実資源拒否は変更しない。

## 製品検索 (#3 #5 #9)

`lexigen lookup-resident DB` は既存v1 SQLiteを読み取り専用で開き、stdin/stdoutのJSON Linesで検索する。各行は `{"id":1,"query":"走る"}` の形（idはu64、queryは非空白・NULなし、UTF-8最大1024 bytes）。入力frame最大8192 bytes、応答最大4 MiB（いずれもLF除外）。成功はidとresult、エラーはid（不明ならnull）とerror。完全な不正frame/不正query/lookup失敗は次の要求へ進める。長すぎるframe・途中EOFはエラー後に停止、正常EOFは正常終了。要求ごとにtransactionを取り、来歴・承認履歴を再検証し、単発lookup/proposeと同じStore検索、候補順序、根拠を返す。起動時にDB作成・移行しない。応答上限はSQLite作業メモリの上限ではない。

`tests/resident_lookup.rs` の4合成統合テストは同一processの反復・単発同値・外部commitの可視性・不正入力と破損復帰・起動拒否・承認根拠・frame/応答上限を検査する。担当側rustfmt確認済み。正式warm実測ではない。単発にもtransaction内検査が入り、旧時間計測を新実装の性能とみなさない。

固定Jを用いる既存runnerはROOTの旧15 source SHAを要求する。開発機ではJ root/旧ELFを保持し、Qの16 sourceを専用 `.local-slice-q/product-source` に分離した（manifest SHA256 `d4d44f71431ab80711432153dc3ac44c3b5e426b32aa0f5db9c74cf8c33f4a2d`）。公開PRではQの変更sourceを通常のsrc/testsに置く。新checkoutでJ runnerをそのまま使うとpin不一致で停止することが正しい。旧runner/証拠を書き換えず、固定旧snapshotで歴史的再現、新Q sourceで別の新buildを行う。資源回復・事前gate・通信隔離・locked offline jobs1・未使用target/output・新ELF/source pinを条件に新buildと計測経路を実証する。現時点でQのローカルELFは未生成。

## 実依存監査 (#2 #6 #9)

`python -B -S tools/native_runtime_audit_success_ci.py` は35合成component、744 dependency edge（43 active）、35到達、12 vendor、40 receipt fileを作り、固定metadata loaderのみmock、実v2/v1 validatorを通す。成功、null SHA・空edgeの旧P1、再hash後のedge/vendor/license/RECORD/権利改変等を検査。担当側Windows self-test 5/5。実wheelの読み取り・導入・権利認定ではない。Pの実host拒否、35件権利未判定、固定lockと実archive、必要RAM 6,120,513,720 Bを保持する。今回監査/cold/residentを再試行しない。

## 公開集計検証 (#7 #8)

`tools/public_auxiliary_bundle.py` は公開manifest、登録arm、主schema2 raw、別補助schema1 raw、最新からの改訂祖先rawを外部SHAで結合し、厳密schema、共通eligible、欠測、各層と全体、順位/比率、seed/10000反復のinterval条件、risk census、主結果との必要な上下限を検査する。最新改訂のvalidator結果も再照合する。旧改訂の元結果を再実行するものではない。補助の言語別Hit/MRRと主Hitの整合、非採用の混同0観測・親子risk整合の独立事前査読指摘を修正した。公開aggregate検証であり、私有gold・群統計からの独立再計算や専門家資格・独立管理の真正性の証明ではない。

CLIは合成 `--self-test`（担当側3/3）と `--pipeline-test` のみ。後者は公開K合成fixtureの144数値群・2 armを既存K/L/JとPに通し、実公開改訂生成とQ validatorを接続するCI経路。私有test144の生成・閲覧なし。主schema2/正式paired評価/閾値不変。補助6系統を正式品質の代替にしない。gold0、freeze・正式gate false、全Issue OPENを維持。
