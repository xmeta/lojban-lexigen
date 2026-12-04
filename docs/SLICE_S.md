# スライスS — 製品横断再生・監査済み導入・公開評価履歴

状態: 部分実装。今回の独立host資源観測 CPU11.7%、空きRAM1,406,349,312 B、空きdisk37,973,934,080 B、GPU3111/8192 MiB・7%。R build admissionはfalse（3 GiB未満）。実build、lookup、監査、導入、推論は開始せず、連続再試行なし。既に稼働中のWSL/他プロセスは停止・再起動しない。Pの旧拒否証拠を保持する。

## 製品横断再生

`product_workflow_replay.py` / `.sh` は、新Q製品ELFのR成功lookup証拠を独立固定SHAで要求し、Rのbuild・個別raw・候補/DB・資源・namespace receiptを再照合した後に、既露出M決定と合成承認fixtureだけを新規backupで実行する入口。保存a8m一致/a25m stale拒否、異常ID、形態合成/逆分解、明示承認・完全一致lookup・編集・取消・履歴・retired ID拒否・exportのCLI応答を個別に保存して親で再生検証する。Mの旧実ELFによる成功21件は保持し、Qで再実行したとは主張しない。新規出力 `.local-slice-s/product-workflow-replay-v1` のみ。ユーザー本人の意味承認ではない。正式testや新規推論は含まない。

## 監査済み導入の入口

`native_runtime_admitted_install.py` / `.sh` は旧導入コードを保持しつつ、正式候補の導入経路に固定audit-v5成功outcome外部SHA・外部権利receipt SHAを必須化する。既存resumeのv2 validator（744辺/43 active/35到達）をhost/child/postで再利用し、固定35 wheel/241117600 Bのlock・供給metadata・取得・権利source URLと結合する。構造検証だけで権利の真正性を認定しない。外部権利担当が実際に許可した文書と独立固定SHAがない場合は実行しない。旧直接installerは歴史的互換性のため残り、新wrapperを経ない旧成功はこの監査済み経路の成功とみなさない。child前提検証前のWSL資源gate、shell親namespace結合、既存installerのclosure/RECORD/ABI/venvのgateを保持。実監査・実導入・実ABI・推論は未実施。

## 公開評価履歴の受入

`public_evaluation_history.verify` は公開許諾済みbytesだけを受け取り、最新から順に全revisionと対応する主schema2集計を実際に再検証する。従来の最新結果＋祖先hash照合だけでは検出できなかった過去validationの偽装を拒否。外部保持のregistry raw SHA、overlay fixture SHA、manifest/development/exposure/eligibility/contract/head result/auxiliary/revision SHAを要求。現行の評価契約をローカルで照合し、Qの補助schema検証と結合する。履歴32件・総32 MiB・各2 MiB上限、超過時は拒否（評価閾値の変更ではない）。過去補助版の再計算は対象外。CLIは公開合成self-testのみ。合成4/4、旧validation改変と再hash、祖先欠落、外部anchor不一致、私有フィールド混入を拒否。独立管理者の本人性、専門能力、権利、私有個票・resamplingの真正性は検証しない。gold0、freeze_allowed=false、全正式ゲートfalse。

## 今回の試験と限界

Windows Python `-B -S` 公開self-testは評価履歴4/4、監査済み導入4/4、製品横断再生5/5（prime再実行0.079秒、0.013秒、0.227秒、全exit0）。導入の結合試験は合成audit/権利oracleであり、実v2監査・権利認証・ABI実行の証明ではない。製品試験は個別receipt・異常応答・exact lookup・Windows/Linux path正規化・実合成SQLite履歴の検証であり、21操作全体の合成E2Eや実Q製品実行ではない。中間DBのSHAは実行時観測で、親側の全中間DB再構成は未実施。実行時の出力制限はpipeに限定し、DB書込をfile size上限で妨げない。最終DBは親もimmutable readonlyで件数・quick_check・承認履歴/生応答一致・承認残存なしを確認する。今回新しい資産やモデルを実行しない。

## 将来の明示実行順

1. 独立した資源回復機会でRの事前gateを確認し、専用buildを一回実行。新ELF成功receiptを外部固定する。
2. Rの限定lookup測定を同じ固定build SHAで実行し、成功証拠を独立固定する。次に `python -B tools/product_workflow_replay.py --run --r-evidence-sha256 R_SUCCESS_SHA` を新規領域で実行する。実資源拒否直後の再試行は禁止。
3. 別の資源回復機会に `python -B tools/native_runtime_audit_resume.py --host` を一回実行。v2成功証拠・実通知を外部担当へ渡し、真正な権利判断を得る。外部固定監査成功SHAと外部認証済み権利SHA、未使用attempt番号が揃った場合にのみ `python -B tools/native_runtime_admitted_install.py --run --attempt N --audit-outcome-sha256 AUDIT_SHA --rights-sha256 RIGHTS_SHA` を実行する。失敗出力を保存。導入後も推論は別gate（空きRAM6,120,513,720 B）・権利・新規出力が必要。
4. 独立管理者はCUSTODIAN_HANDOFFの私有評価を開発環境外で行い、公開許諾済みmanifest/registry/全revision・対応する公開結果/最新補助結果と独立保持のanchorを提出する。専門家2名以上・別裁定者・形態159件・独立参照・真正な権利判断は外部実施。正式品質/性能/配布は未達。

旧原本、固定J source15/ELF、Q source16、R runnerを変更しない。未許諾資産、私有SBOM、実辞書、索引、モデル、個票を公開しない。全Issue OPEN維持。


## Y後のS/T/U製品経路の修正

Sの実入口 `pins()` は、旧M `m.pins()` と旧cold `cold.pins()` が現在rootのJ15等値を強制するため、新Qに対して停止していた。Rの `verify_historical_reference()` を再利用し、MのJ manifest/ELF pinをRの固定Jとcross-bind、Mの残る全固定原本・旧replay原本・現行tool SHAを検証する。旧M/cold/J/R runner・Q16 source・本番形態pinを変更しない。TのS固定SHAは `8b3cfdd28985c5b4cb92d675160348c80d87f90a5f300e462aca6d1f1e529dde`、UのT固定SHAは `84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1` へ更新。W/Xの外部pin・既存source mapは現行Uを結合するため、そのコードは変更しない。

公開回帰は合成J15 snapshotと異なる現在root、合成ELF/保存trial/M原本で実validatorを通し、旧検証器の拒否、新入口の成功、manifest/ELF cross-bind・歴史source改変/extra・M原本/trial/旧receipt改変拒否を確認する構成。既存の公開実CLI/4 checkpoint/21操作合成回帰を維持。実Q/R/Uは未実施であり、S/O導入→T/Vには別途旧J root照合が残る。真正外部権利・資源回復・実推論・X人間承認・正式品質/性能/配布は未達。全正式gate false、gold0、freeze false、全Issue OPEN。


## 現行Q専用の監査済み導入（旧O/S/Tと分離）

旧S/Oは歴史J15と現在root等値を要求するため新Qで停止する。新 `native_runtime_current_q_install.py/.sh` は旧O/S/T・監査・権利・原本を変更せず、Rのhistorical JとVの旧J全pin検証、現Q16 manifest、旧venv/N証拠を独立に結合する。旧監査と権利の真正な外部SHAを別々に保持した運用者が、独立資源回復後のみ `python -B tools/native_runtime_current_q_install.py --run --attempt N --audit-outcome-sha256 AUDIT_SHA --rights-sha256 RIGHTS_SHA` を実行する。旧成功receiptの転用は禁止。新規専用 `.local-slice-o/current-q-install-vN` に隔離子のclosure、全RECORD検証、監査SBOM/closureと一致、ハッシュ固定pip、ABI、venv identity、上限付き実raw stdout/stderr、親/子/admissionを結合。2つの独立外部SHAと、成功後に外部保持する `audit_install_sha256`・`install_sha256` をVへ渡す。失敗・部分結果・既存attemptは拒否、再試行しない。親WindowsはLinux venv全mode/linkの再構成を主張せず、V子が実tree identityを照合する。署名者の真正性・権利そのものをdigestで認証したとは扱わない。真正導入・ABI・推論は未実施。
