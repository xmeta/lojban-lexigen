# スライスX：提案に結び付いた明示承認・専用辞書登録

## 目的と基盤

Wは固定J/Qの同一要求・同一決定を読み取り専用で比較するが、独立した既存CLIの `approve-multi` は特定の意味解析結果への利用者承認を要求しない。Xはその結合を実装する。W PR #36、正式独立承認6194703101、PR CI47399668138/main CI47400358797各117/117、main `235a659e861911e3b8bbe08746c235b15110de01`、tree `2e94a2f61ea84573cb8079ae4898a428cd5a9eb1`、Issue #1〜#9同期9/9・全OPEN。

対象はWの真正成功で既露出1要求が `compose/proposed`、既存候補なし、非空の新語候補、未承認である場合だけ。既存・曖昧・保留・欠測を採用へ変換しない。汎用入力・実モデル新規実行をこの限定経路で実証したとは扱わない。

## 二段階の実製品入口

`tools/product_native_user_adoption.py/.sh` は固定WとそのR/U/V/S/O/v5/rights検証を再利用する。独立した資源回復、真正な先行成功原本・権利が揃ったときだけ、Windowsで次の入口を使用できる。以下は実行手順の仕様であり、今回実行していない。

```text
python -B -S tools/product_native_user_adoption.py --inspect --attempt N --r-build-sha256 R_BUILD --r-lookup-sha256 R_LOOKUP --u-sha256 U --v-sha256 V --audit-install-sha256 S --install-sha256 O --audit-outcome-sha256 AUDIT --rights-sha256 RIGHTS --w-sha256 W
```

inspectは `.local-slice-x/review-vN/packet.json` のみを新規保存する。候補全体、出典と項根拠、元DB、Q ELF、request/corpus/provenance、baseline/replay/decision SHAを提示する。利用者が内容を確認し、採用する候補と定義、sense IDを明示した場合のみ、別の外部当事者が `.local-slice-x/approval-vN.json` を用意する。承認のschemaは次の7フィールドに限定する。

| フィールド | 内容 |
|---|---|
| scope | `X local user-directed proposal adoption; unpublished candidate snapshot` |
| packet_sha256 | 独立固定したpacket原本SHA |
| base_db_sha256 | packetに記載した元DBのSHA |
| candidate | packet内で選んだ候補全体（word/components/rafsi/score） |
| definition | 利用者が明示した非空のUTF-8定義（4096 bytes以内、NULなし） |
| sense_id | 未使用のローカルID、英数字で開始・英数字/_.-のみ、128文字以内 |
| confirm_local_adoption | JSON boolean true |

JSONは既存receipt契約（キー順ソート、ASCII escape、末尾改行）を使用し、外部から固定したapproval SHAを渡す。このツールは承認を生成せず、SHAは本人性や法的権限を証明しない。実際の本人性・意思・許諾は外部確認を要する。開発担当は承認を代行しない。

同じ9外部SHAと `--attempt N` を指定し、`--inspect` の代わりに `--apply --packet-sha256 PACKET --approval-sha256 APPROVAL` を使用する。出力 `.local-slice-x/adoption-vN` は排他的で、失敗後も再使用・上書きしない。

## 登録・独立確認

host/WSL資源条件はWより緩和しない（0.6B由来原本検証のためRAM下限6,120,513,720 B）。通信隔離bash、loのみ、外部routeなし。コピー前は元DB2個分＋1 GiBのdiskを要求する。固定Q ELF・元DB・形態辞書・source SHAを維持し、initial.sqlite/candidate.sqliteへの閉じたbyte同一copyを作成。各段階はbounded capture、30秒、outer980秒/内側960秒。実機で全経路の時間内完了は未確認。

Qの7呼出：同一要求baseline、同一decision replay（W原本bytes一致）、decompose-multi、approve-multi（唯一の変更、直前に明示承認・packet原本を再読）、lookup、history、export-approved。approve以外は読み取り専用、元DB・initialは非変更。逆分解の一意性・全形態証拠・word/ID衝突・退役IDを検査する。登録後は独立SQLによる全既存senses/snapshots/membership/approval/history/FTS/schemaの差分、1新規row/evidence/revision1、正確な定義と出典、FTS token payload、検索可能なtokenのMATCH、完全lookup envelope・履歴・exportを再検証する。PythonのUnicode実装やSQLiteの版差による拒否はあり得る。完全なUnicode同値性は主張しない。

成功時のみ `verify_completed(attempt,p,packet_pin,approval_pin,evidence_pin)` で新規候補DB SHAを返す。失敗は `complete=false/quarantined=true`。変更が途中で生じたcopyも未受入として保存し、自動公開・元辞書置換をしない。digestは観測された同一性を示すが、OSの不変ACLではない。意味・項構造・構文はunknown、本人性・正式評価・性能・offline・配布・freezeはfalse。

## 公開検証と残存条件

Windows self-test 5/5、shell構文・公開E2EのPython構文検査成功。公開小SQLiteの差分、承認とpacket改変、全lookup出典・history、物理/先行証拠/Q起動をmockしたhost→child→parent実validator連鎖、登録直前の承認変更拒否（approve未呼出）、登録後raw改変拒否を検査。

`tools/product_user_adoption_public_e2e.py` は公開CIの本番Rust CLIでimport、承認flagなし・本番形態pin拒否、readonly lookup/history/exportを呼び、既存の別test-only Rustハーネスの合成形態辞書による逆分解・登録と明示的に区別する。合成形態SHAの置換はテスト専用Python process内のみ。登録した日本語定義の実SQLite差分・FTS改変拒否をXのvalidatorで検査する。固定J/R ELFや実辞書の成功、実際の利用者承認、実推論、正式評価の証拠ではない。追加CIの実結果はPR/mainで確認する。

現在は空きRAM1,406,349,312 Bの拒否を継承し、独立資源回復未確認。実Q build/lookup/U21操作、35 wheel真正監査・権利・導入/ABI、V新規実推論・W実再生、Xの真正承認登録、159形態裁定・独立専門家・固定test144・配布受入は未達。1.7B timeout240秒、4B未取得、gold0/freeze false、正式閾値・全Issue OPEN不変。実機再probe・私有資産読取・WSL再起動・原本上書き・タグ/バイナリ公開なし。


## W source-pin update after Y

X's `W_FIXED` now binds `product_native_decision_replay.py` SHA-256 `9f46aa319fe45c6d704b0931a5eeeaeb155cb7336b14d4167244afab47f258ce`, which includes the exact Y source-delta validator and new V pin. This updates code/pin compatibility only; no user adoption, real Q replay, dedicated DB registration, or publish operation was performed.


## Current-Q導入接続の固定SHA

XのW_FIXEDを `daa9936fe88bbc318343c7cf852796f64fe2ded065dbee4f8b409073539669c0` に更新。Xの外部9 SHA・別途明示承認・review packet・元DB保全・専用DB・採用後再検索検証は変更しない。実利用者承認、実登録、実編集・取消の個別承認経路と実Q確認は未達。


### Current-Q 承認後ライフサイクル（追加境界）

`tools/product_native_user_lifecycle.py` / `.sh` は、X の受入済み候補 DB を起点とする限定された追補経路。旧 X とその証拠を変更しない。ステップ1は revision 1 から編集または取消（revision 2）、ステップ2は受入済み編集から別承認による取消（revision 3）のみ。任意の再編集・分岐・自動公開は対象外。

- `--inspect --attempt N --step 1 --operation edit --new-definition ...` または `--operation revoke` は X の9外部SHAに X packet/approval/evidence の3外部SHAを加えた12個を要求。ステップ2は `--step 2 --operation revoke` と、先行 lifecycle packet/approval/evidence の追加3外部SHA（計15個）を要求する。後者は同一attemptの完全受入済み編集だけを再検証する。
- inspect は排他的 review ディレクトリへ packet を出すだけ。利用者本人が独立に確認・作成した canonical approval JSON（scope、attempt、step、packet_sha256、prior_evidence_sha256、base_db_sha256、operation、current、history_prefix、new_definition、confirm_local_lifecycle=true）を別経路で取得し、step1 は `approval-vN.json`、step2 は `approval-revoke-vN.json` として `.local-slice-user-lifecycle/` に配置する。プログラムは真正な本人性を認証せず、承認を代行しない。
- `--apply` は同一step/外部SHAに加え `--packet-sha256` と `--approval-sha256` を要求し、操作の再指定を拒否する。元DBと受入済み先行候補を変更せず、新規の排他的コピーだけを操作する。承認直前再照合、履歴prefix、対象行・形態証拠、全非対象行・FTS・schema、完全lookup/history/export、親子rawおよびDB hash chainを検証し、不一致・取消済み起点・旧承認・欠落・timeoutは受入しない。Unicode/FTS正規化の差異も安全側に拒否し得る。
- 公開CIは合成DB/模擬上流・資源・captureの自己試験に加え、テスト専用形態fixtureの初回登録から実Rust CLIの編集・取消・lookup/history/exportの出力と実SQLite checkpointを独立validatorで照合する。本番辞書pin成功、真正X承認、実機性能・権利・評価・配布の証明ではない。独立資源回復・真正利用者承認・全外部証拠が揃うまで実行不可。正式各gate=falseを維持。
