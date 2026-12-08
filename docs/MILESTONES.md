# 戦略C マイルストーン・受入ゲート

**2026-12-08 所有者決定:** [ADR 0004](adr/0004-product-first-minimal-rights.md) によりD0/D1/R0を分離する。G0の全8ゲート成立は正式受入条件として保持するが、D0が成立した資産によるG1〜G4の着手を妨げない。G5で正式独立評価・配布を判定する。追加監査は #130 へ延期し、各工程の品質・性能・利用者承認・非公開境界は維持する。

**2026-12-07 計画改定:** G0の権利・依存受入基準は [ADR 0003](adr/0003-practical-g0-rights-and-release.md) を優先する。採用構成・実比較に必要な資産を対象とし、公開ライセンスに基づく段階別判断、非採用の明示、配布時の条件確認を行う。個別許諾receiptや全候補の高度な来歴監査を一律の必須条件としない。以下の旧観測は履歴として保持し、正式品質・実測・独立査読・CI・利用者承認・非公開境界は維持する。移行実装までは旧実行制限が残る。#65はOPENのまま。

2026-12-05。上位Epic #1、[戦略C](STRATEGY_C.md)、[ADR 0002](adr/0002-selective-jbotci-reuse.md) に基づく管理計画。従来のM0〜M4技術段階と混同しないよう、管理ゲートをG0〜G6と呼ぶ。GitHub Milestones機能の作成APIが現行連携で利用できないため、下記のIssueトラッカーを実際の管理入口とする。ネイティブMilestone作成/割当済みとは主張しない。

## 工程と対象Issue

| ゲート | 管理Issue | 対象Issue（主所属、一意） | 主成果物 |
|---|---|---|---|
| G0 基盤調査・権利・実行準備 | #65 | #2 #50 #51 | 出典・依存・権利・辞書差分・資源条件 |
| G1 辞書・決定論的形態基盤 | #66 | #3 #4 #52 #53 #54 | SQLite移行、形態正負例、比較・採否ADR |
| G2 日本語検索・索引・モデル選定 | #67 | #5 #55 #56 #57 #58 | provider、BM25/RRF、索引、dev比較 |
| G3 制約付き推論・意味・項構造 | #68 | #6 #7 #59 #60 | 推論・項・例文、独立検証 |
| G4 オフラインCLI・承認辞書統合 | #69 | #9 #61 | 真正統合実行、別途承認、CRUD/FTS/履歴 |
| G5 独立品質評価・正式性能・配布受入 | #70 | #8 | 固定test、実測、権利、再現配布、最終受入 |
| G6 v0.2以降の拡張 | #71 | #62 #63 | 拡張形態、WebGPU適合性・採否 |

#1は全工程の親Epicであり、G0〜G5の必須受入と#2〜#9の全必須条件を満たした場合のみ完了。G6は必須外。#50〜#61は比較/改善の分割タスクであり、外部依存の採用強制ではない。不採用の処理は比較・ADR・親受入への影響を証拠化し、未検証を成功扱いしない。

## 依存・並行化・判定

```mermaid
flowchart TD
  G0[G0 権利・準備] --> G1[G1 辞書・形態]
  G0 --> G2[G2 検索・索引]
  G1 --> G2
  G1 --> G3[G3 意味・推論]
  G2 --> G3
  G1 --> G4[G4 CLI・承認]
  G2 --> G4
  G3 --> G4
  G4 --> G5[G5 正式評価・配布]
  G5 --> E[Epic 1 完了]
  E --> G6[G6 後続]
  P[独立評価設計・管理者準備] --> G5
  P --> G2
```

矢印は必要な契約・証拠の方向で、全Issueの閉鎖を次工程の着手条件とする意味ではない。#8の評価設計・独立管理者準備はG0と並行。#57の基準測定、#54/#55/#59/#60/#61の公開fixtureや契約設計は該当依存の許容範囲で先行可。G2/G3/G4の正式品質・性能・配布に依存する最終チェックはG5の実測と共同で確定し、循環したIssue閉鎖条件を作らない。G5の準備/実行はG1〜G4の全Issue閉鎖を要求せず、固定採用候補、契約、真正実行証拠、評価・権利条件を要求する。G5の最終受入時に全必須条件を照合し、最後に#1を閉じる。

## 進捗管理・終了条件

- 工程の状態は planned / ready / in progress / blocked / evidence ready / accepted として根拠付きで扱う。トラッカーOPENは未完了を意味し、Issue件数から完成率を推定しない。
- 個別Issueの終了は既存DoDに従う。トラッカーのチェックは個別Issueの受入証拠・採否ADR・必要CI/独立査読を確認後のみ更新する。旧J/Q pin、外部権利、実資源、利用者承認、非公開データ境界は不変。
- G5の品質閾値は [EVALUATION_PROTOCOL](EVALUATION_PROTOCOL.md) と [PROJECT_GOAL](PROJECT_GOAL.md) を正本とする。dev96/test144、専門家2名以上と裁定、test前freeze、cold20/warm全test3反復、欠測/保留/全arm、独立査読・配布受入を維持。gold0、freeze=false、正式未達の現状を完了扱いしない。
- 予定日: 全工程未設定。真正資源・権利・独立評価者の確保と初期見積もり後、依存を考慮して設定する。根拠のない日付・自動合格・資源制限の緩和を行わない。
- xmetaが管理・進捗・コミット・PR、metasquare-jpが独立査読。mainに入る文書/コードはGitHub Flowに従う。
- ネイティブMilestonesを利用可能になった時はG0〜G6を同名で作成し、上表の主所属を1 Issueにつき1 Milestoneに割り当て、既存トラッカーと相互リンクする。既存Issue/受入条件を変更・重複作成しない。期限は上記方針に従う。


### G0観測状態（PR #75統合・公開配布digest追加後、2026-12-05）

- PR #73: metasquare-jp review 6201892048、merge `5b1f272312ecef187e5616b6ea01a6aeb7409c0c`、main push CI 47504891314 135/135。
- PR #74: metasquare-jp review 6202375609、merge `330a0a9c219edbe94bb20623849428ace0408cbc`、main push CI 47509900336 7/7・47509900319 135/135。
- PR #75: metasquare-jp review 6202461473（HEAD `1e37ff3284a2da2848a592d8fd6c0e6f558cb725`）、merge `691bf54c5becb559d91993b4640ef26383aabb06`、tree `a8ab8a0407a8175776d43e9e9a57aa162d8c81ef`、PR CI 47510625979 135/135・main push CI 47511030999 135/135。thread 0。
- HTTPX 0.28.1とNumPy 2.3.5の対象wheelについてPyPI公開digestと既存lock SHA256の一致を確認。NumPyの対象wheelはTrusted PublishingありのPyPI Publish AttestationとしてPyPIが検証した表示（SLSA build provenanceではない）。HTTPXはprovenanceなし。NumPyのbuild recipeは固定release commitで照合したが、可変 `maintenance/2.3.x` とcheck_version run log未取得のためsource tag/commitは未確定。実archive内容・同梱/リンク・許諾は未達。[G0補助証拠台帳](evidence/g0-httpx-numpy-public-artifacts.json)と[外部証拠blocker台帳](evidence/g0-admission-blockers.json)を参照。
- これは公開metadataと統合証拠の追加であり、wheel payload/RECORD/NOTICE監査、利用・再配布許諾、実依存閉包、真正辞書差分、資源回復・実性能の代替ではない。35 wheel実archive監査0/35、実行許諾0/35、再配布許諾0/35を維持する。
- #65/#2/#50/#51/#1の複合受入チェックは未達。Issue OPEN、gold0、freeze=false、正式gate=false。G0〜G6の終了基準、主所属、予定日方針は変更しない。

## G0観測更新 — 2026-12-05

G0 (#65) remains OPEN/BLOCKED. New evidence:
- HTTPX/NumPy raw license/notice sources are present 4/4 in the COS workspace; two newly missing originals were SHA256/Git-blob verified.
- Public artifact survey covers all 35 locked wheels: 34 PyPI-hosted artifacts match filename+digest; 15/34 have PyPI Publish Attestations and 19/34 have no PyPI provenance; one torch artifact is indexed by PyTorch outside PyPI.
- NumPy's publisher workflow commit is identified, but exact source checkout remains unverified; Linux component notices are templates, and the release README states SBOM shipping is not implemented.
- Read-only host snapshot passes build/audit RAM but fails native-inference RAM; no model/build ran and no execution authorization exists.

These results improve public evidence and owner targeting only. They do not satisfy rights, actual archive/RECORD/NOTICE audit, dependency closure, common dictionary comparison, native inference, genuine performance, or release acceptance. Keep #1 and #65 OPEN, all existing G0 external blockers, gold0, freeze=false, and formal gate=false. The tracker remains Issue-based; no native GitHub Milestone API operation is claimed.

CI安全措置: Rust baseline workflowのNumPy wheel download/install/reference-test stepを権利ゲート未達の間fail-closedでskipし、新しい監査ツール2本をpy_compile対象に追加した。CI成功時もNumPy runtime self-testのskipを明示し、実行受入に数えない。


### G0観測更新（2026-12-06）

- #65の8ゲートを `docs/evidence/g0-residual-gates-20261206.json` に機械可読で整理。権利・Project License・private Rust・辞書・モデル・依存/SBOM・common snapshot・runtime/performanceを全てBLOCKEDとして保持。
- 新規権利補完はSymPy AUTHORS、CPython final 1.6 CNRI原文、NumPy/Torch native build/notice境界。source evidenceとwheel artifact inclusion/rightsを分離。
- 静的依存グラフと実使用runtime profiles、性能測定契約を追加。CIで正負テストとevidence/source pin照合を行う。実build/link/runtime/SBOM/性能測定は未実施。
- 権利者への問い合わせは行わない。公開証拠で確定できない権利は未確定のまま残す。
- #1/#65 OPEN/BLOCKED、35 wheel archive/execution/redistribution各0/35、formal crypto0、gold0=true/0 rows、freeze=false、formal gate=falseを維持。ネイティブGitHub Milestone作成済みとは主張しない。

### G0 validator remediation・manifest/source evidence update（2026-12-06）

- 11件の独立査読mutationに対する意味検証と独立regression harnessを追加。ローカル結果はvalidator 39/39、独立mutation 18/18、依存graph 7/7、AST inventory 8/8。GitHub CIの成功は別途確認する。
- 10固定JSONのraw/canonical SHA pin、strict JSON、unknown-field/in-memory mutation拒否、validator/source code SHA pinを追加。
- 固定main tree 229 entries/221 blobsを完全保存し、Git tree root SHA `0e023ec10b521805838957179a24d9f02b72f4f5`を再構築。21 manifest patternsの一致0件。3 source filesから87 AST import rowsを再生成。
- 5 packageの25 public source path pinsは、各固定revisionの完全Git treeと全件一致。ただしwheel build provenance、archive notice、execution/redistribution rightsには昇格しない。
- #65はOPEN/BLOCKEDを維持。8ゲート全てBLOCKED、35 wheel archive/execution/redistribution各0/35、formal crypto0、formal performance0、gold_set_count=0、freeze_allowed=false、formal_g0_accepted=false。#1もOPENのまま。

## G0 公開権利境界の追加証拠（2026-12-06）

PR #79 は `cad0568b38a2af04c05571f0b91ad19f77dde25f` に統合済み。metasquare-jp 独立承認 `6208608454`、未解決査読スレッド0、PR CI `47608853880` / main push CI `47611186943` は各139成功＋NumPy権利ゲート1件意図的skip。

- `docs/evidence/g0-model-rights-public-source-delta-20261206.json`（SHA256 `25751593176299fc1b863f912110a4ef4d19187947e0c1501706f2e7a719de9b`）: Qwen3-4B/4B-Baseの公開README/LICENSEとBekko/mmBERTの7 model cardを固定。Qwen4BのLICENSE原文確認を反映。MITはカード宣言のみ。実weight、Tokenizer、ONNX、学習データ、実使用base checkpoint、変換来歴、実行・再配布許諾は未確認。専用stdlib validatorのローカル44件成功。
- `docs/evidence/g0-project-private-boundary-20261206.json`（SHA256 `e23e6c7e2afdf90bfb17290fcbadaf32cbf45be7213e1dbc7ac198853c4d14d3`）: 固定base229 entries/221 blobsとPR #79統合後242 entries/234 blobsのGit treeを再構成し、18変更を照合。指定license/notice/authorファイル名0、Cargoのgit/private依存宣言0、公開ADRは任意adapter方針のみ。全著作権表示・実際のprivateコード再利用・使用権は未確認。専用stdlib検証器のローカル17件成功。
- 既存runtime validator 42/42、独立mutation 23/23を維持。全8ゲートはBLOCKED。gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。禁止payloadアクセス、実推論、正式benchmark、権利者問い合わせなし。公開証拠の同一性は法的許諾・正式品質・実物検証を代替しない。

## G0 公開依存宣言・辞書フィールド権利境界（2026-12-06）
- 固定35 wheel候補の公開PEP658 `.metadata` sidecarを35/35既存SHA-256と照合（合計447967 bytes）。Requires-Distはマーカーなし・直接参照なし41件、条件付き/直接参照分類703件。41件の依存先名称は全て候補lockに存在するが、バージョン制約・マーカー・extras・選択済み実行閉包・native link/SBOMは未確定。歴史的不足名3件の記録を維持。実wheelは未取得・未展開・未実行。`docs/evidence/g0-pep658-dependency-declarations-20261206.json`、stdlib verifier、18試験。
- 公開コード・メタデータ6件から、既存normalizerの4保持フィールド、比較schemaの13フィールド、上流のuserを含む14フィールドを固定。追加9フィールドの目的別権利・プライバシー証拠は未確認。辞書実データは未取得。歴史的local-useは比較・再配布許諾ではない。`docs/evidence/g0-dictionary-field-rights-boundary-20261206.json`、stdlib verifier、9試験。共通原本比較は未実施。
- G0 8ゲートはBLOCKED。正式受入・品質評価・権利・gold・freezeは変更なし。

## G0 native wheel公開証拠の追補（2026-12-06）

- NumPy/OpenBLAS/LAPACK/GCC等の候補公開原文11件を固定revision・Git blob・SHA256で照合し、`docs/evidence/g0-numpy-native-source-pins-20261206.json` にpin/観測のみ記録（SHA256 `990cf3e0e5cdfcb3b9c825d85380e4ee4e3d848f77a165262f94c9bd5fdeb5cf`）。第三者source本文は転載せず、実コンパイラ・build image・依存artifact・native inclusion/link/noticeは未検証。GCC候補のヘッダとCOPYING.LIBの相違を保持する。
- Torch候補RC run `23370825618`（head `70d99e998b4955e0049d13a98d77ae1b14db1f45`）のPython3.12 CPU build/test/upload job成功、RC/配布S3 HEADのpublisher checksum metadata 2/2が固定wheel digestに一致。3 endpoint Content-Length一致。RC object時刻はupload job内。`docs/evidence/g0-torch-rc-public-metadata-20261206.json`（SHA256 `19f357b2d69ad18de1b48bcf533dee96394f12b490a750fc917a327336e96425`）。upload step記録なし、actual artifact digest、署名付きbuild provenance、実promotion/checkout/materialsは未検証。HEADのみ・payload取得なし。ETagをSHA256証明としない。
- 新規stdlib試験 NumPy 14/14、Torch 27/27、既存runtime 42/42・mutation 23/23成功。全8 G0 gate BLOCKED、archive/execution/redistribution 0/35、formal independent crypto 0、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。実測・配布許可なし。

## G0・v0.1統合追補（2026-12-06）

- 基準main `bda2675a1f63341d378ea9e8c2f60e98bec27938`。PR #94 共通原本lineage: 独立APPROVE 6210208953、merge `ebedab101072dca54c63a01bba759c8d797fc6ec`、PR CI 47641175220 / main CI 47641574160 SUCCESS。PR #95 限定PEP 440/508意味検証: 独立APPROVE 6210252396、merge `bda2675a1f63341d378ea9e8c2f60e98bec27938`、PR CI 47642283900 / main CI 47642655604 SUCCESS。34合成選択node、706 marker判定、43 active、未対応意味論は拒否。CPython 1.6歴史タグと現行Git refは区別。
- 新規結合・日本語閲覧・回帰保護の実装とローカル試験は [統合証拠追補](evidence/g0-v01-integration-20261206.md) を参照。正式G0受入、運用承認、実環境選択・実測を意味しない。全8 gate BLOCKED、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。#1/#65はOPEN。既存正式受入条件・固定原本・v1/v2変更経路は不変。

## v2 実行前admission・承認セッション統合（2026-12-06）

- #96統合済み main `82ad917bc333bdf61896d5aa47ee3baf7eb525ec`、独立APPROVE 6210443404、PR/main CI 47644836889 / 47645269528 SUCCESS。新規の実行前境界、承認セッション、固定ソースランチャーと合成試験の内容・source pinは [証拠追補](evidence/g0-v2-admission-session-20261206.md) を参照。
- 実既存G0/モデル/依存/Provenance検証器を接続し、操作要求と準備済み承認の整合性を判定。既存品質・測定・trustは完了済み合成履歴の別途検証に限定。76 source pins、14/14 local synthetic PASS。日本語対話CLIは閲覧・選択・別途同意の準備まで、実行・DB変更・承認ファイル発行なし。旧v1/v2 byte不変、旧入口の全体置換・真正な実行admissionは未完。
- 全8 G0 gate BLOCKED、archive/execute/redistribute 0/35、formal quality/performance 0、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。#1/#65/#61 OPEN。正式数値予算・seed・反復契約変更なし。


## v2 明示同意・原子的SQLiteと子プロセス復旧（2026-12-06）

- #98統合済み main `d5427ce511a985367e0a6e186b3c6d09fbaaf84f`、独立APPROVE 6210685509、PR/main CI 47650555914 / 47651013641 SUCCESS（143成功・1意図的skip・0失敗）、82 source pins、新規15/15 PASS（7.630s / 5.044s）。[固定証拠追補](evidence/g0-v2-synthetic-authorized-service-20261206.md)。10関連Issueに各1コメント同期済み。
- 公開合成専用の明示同意→実#97 runtime/trust metadata検証→sandbox HMAC permit→BEGIN IMMEDIATE→履歴/FTS/lookup、revision・nonce replay拒否・rollback/競合。全4操作の新規本番入口はfail-closed。旧入口、真正な外部認可、歴史的DBとの厳密な前任hash結合、本番DBは未達。
- 新規監督プロセス存続下の合成復旧probe（local 6/6 PASS、22.838s）：独立OS子プロセスでcommit前crash、commit後ACK喪失、再起動後同一DBのreplay拒否を検証。監督プロセス自体の再起動・鍵/nonceの全サービス永続性・本人認証・OS sandboxは未証明。新規probe自身のCI/独立査読/統合はこの記録では先取りしない。
- G4/G5は未受入、#1/#65/#61 OPEN維持。G0 0/8、G0全ゲートBLOCKED、正式品質/性能/配布未成立。


## v2 結合admission・v3 サービス再起動耐久性（2026-12-06）

- #99統合済み main `7912c44c01ac90054a51a75e4df21e8e2b4f42ba`、独立APPROVE 6210725279、PR/main CI 47651567871 / 47651940178 SUCCESS（144成功・1意図的skip・0失敗、復旧6/6）。[固定証拠追補](evidence/g0-v2-joint-admission-durable-restart-20261206.md)。
- 生成Qwenと埋め込みBekkoを併用する明示的経路向け結合admission。実#97/#98検証、共通target/environment/evidence kind、操作別trust、供給済みwheel metadataの固定35台帳照合。ONNX Runtime欠落により結合依存受入は不可。本番全操作拒否、既存source pin不変。8/8 local synthetic PASS（32.418s）。
- v3公開合成サービス再起動probeは外部試験ハーネスだけが限定capability/鍵/観測済みjournal prefixを保持し、全サービスOSプロセスの終了・再生成、同一DBでのcommit前crashと再試行、commit後ACK喪失/replay拒否、全journal・履歴・FTS・schema/FK検証を実証。10/10 local PASS（29.046s）。ハーネス消失・未観測commitの巻戻し・電源喪失・本番認可の保証なし。
- この記録は新規差分のローカル結果であり、その正式査読・CI・統合を先取りしない。旧直接入口の全体封鎖、実DB・真正外部認可、G0 8/8 BLOCKED、実archive/execute/redistribute 0/35、正式独立暗号検証0、正式品質/性能/配布未成立。`gold_set_count=0`, `freeze=false`, `freeze_allowed=false`, `formal_gate=false`, `formal_g0_accepted=false`。#1/#65/#61 OPEN維持。


## v2 公式入口の固定source censusと結合admission（2026-12-06）

- #100統合済み main `98eb696561451f0be5fe34a1437995b4eb4ef3da`、独立APPROVE 6210823538、PR/main CI 47653640751 / 47654134479 SUCCESS（各146成功・1意図的skip・0失敗、main 8/8結合admission・10/10耐久復旧）。10関連Issue同期済み。[固定証拠追補](evidence/g0-v2-official-joint-route-20261206.md)。
- 新公式入口は既知25公開ソースのblob/SHA256固定censusを検証→実#100/#97/#98結合admission→census再検証。対応resolve/adopt/edit/revokeのみ、本番すべて拒否。旧直接Python/shell/Rust入口・lookup/history・binary/distributionの全体強制は未保証。10/10 local PASS（22.509s、85捕捉Python）、実stdin正常合成bundleはexit2 BLOCKED（Bekko missing_profile_roots）、不正bundleはexit2 REJECTED。
- この記録は新規差分のローカル検証であり、自身の正式査読・統合・CIを先取りしない。G0全8ゲートBLOCKED、実archive/execute/redistribute 0/35、正式独立暗号検証0、正式品質/性能/配布未成立。`gold_set_count=0`, `freeze=false`, `freeze_allowed=false`, `formal_gate=false`, `formal_g0_accepted=false`。#1/#65/#61 OPEN維持。

### 2026-12-06: fixed synthetic workflow / custodian v4 / isolated stage / partial dependency

PR #101 integrated at `3458b930a76e57ceedb91f0014adee37045c528e`; main push CI 47655424484 succeeded (147 steps, 1 intentional rights skip). New work adds a fixed Japanese public-synthetic receipt/consent/execute workflow with real disposable SQLite, custodian-held restart leases, transaction-only three-file smoke stage and partial Bekko declaration semantics. See [source pins, tests and limitations](evidence/g0-v2-synthetic-workflow-custodian-stage-20261206.md). The new change's independent review and CI are not claimed here. No general morphology/search, real DB, production authorization, global old-entrypoint blocking or complete dependency closure. G0 0/8; gold_set_count=0; freeze=false; freeze_allowed=false; formal_gate=false; formal_g0_accepted=false. #1/#65 remain open.


### 2026-12-07 — bounded synthetic product and G0 lineage

PR #105 integrated at `c1b12072f5029a69d450a9b18fd32d266be44552`; independent approval 6211609226, PR/main CI 47667931766 / 47669032847 both 156 successful steps, one intentional rights skip, zero failures. Main indexed workflow 8/8 (16.939s); [evidence](evidence/g0-synthetic-indexed-workflow-v4-20261206.md). PR #106 independently approved (6212071817), PR CI 47678217978: 157 successful steps, one rights skip, zero failures, new lineage 9/9 (1.511s); merged at `6c25b087a3158e9c972742481ab088fa5df48bc8`, [evidence](evidence/g0-synthetic-projection-content-lineage-v2-20261207.md). Main push CI 47678863730 was started; no success claimed at authorship. New fixed pure community normalizer lineage: 7/7 local (0.878s), [evidence](evidence/g0-synthetic-normalization-lineage-v1-20261207.md). This new change's independent review/CI not claimed. G0 0/8, all formal authority/freeze flags false, gold_set_count=0; #1/#65/#61 stay open.

G0/#51 progression is synthetic content and normalization evidence only. No completion/closure, deadline, milestone assignment or acceptance criterion changes.


### 2026-12-07 — joint synthetic lineage and staged review lifecycle bridge

PR #108 merged at `7174b03bf57bd89bd6685d51d87534ff85b51060`, independent APPROVE 6212185305; PR CI 47681008133/job146181794448 SUCCESS (159 success, one intentional rights skip, 0 failure, new 9/9 in 1.990s); [evidence](evidence/g0-synthetic-joint-lineage-v3-20261207.md). Main push 47681666916 started; success not claimed at authorship. Same fixed projection artifact rows now execute actual pure normalization with a per-ID ordered parent/selected receipt and independent counts; no actual comparison or rights. New stage-to-v4 bridge executes the actual isolated read-only review and actual separate v4 synthetic service workflow with fixed source capture, ordered display parity and separate consent/execute per operation. Final local 12/12 in 73.485s. [Evidence and exact pins](evidence/g0-synthetic-stage-bridge-lifecycle-v1-20261207.md). New hosted CI/review not claimed yet. G0 0/8, formal and freeze flags false, gold_set_count=0; #1/#65/#61 OPEN.

G0/#51 and G4/#61 progress is bounded synthetic evidence. No formal closure, milestone assignment/deadline change or relaxed acceptance threshold.

### 2026-12-07 — known-root partial projection, not complete closure

PR #108/#109 merged and main CI SUCCESS (159/160 success respectively; one intentional rights skip each). Fixed Bekko known-root reconstruction now covers 25 reachable metadata nodes including psutil; zero unreachable nodes, missing onnxruntime only; its unknown transitive closure remains unverified. Local 6/6 worker and prime; [fixed evidence](evidence/g0-bekko-known-root-projection-v1-20261207.md). No old fixture change, no full closure or rights/runtime/quality acceptance, G0 0/8 and all formal/freeze flags false. Hosted CI/review for this new change not claimed at authorship.

### 2026-12-07 — operation-bound input and v5 synthetic service boundary

#111 merged at `7a9e6513ce6ddd382a984a61cab34d2a69868abf` after independent APPROVED 6212446538 and PR CI 47685991582 (162 successes, one intentional rights skip); main CI started. Its real two-role metadata preflight binds operation/request/packet/approval and validates external dictionary claim metadata without granting permission. New v5 private indexed derivative + fixed isolated stage and actual disposable custodian connect adoption/edit/revoke/history/lookup to operation-specific #111 G0 denial manifests. Local 11/11 in 210.831s, including actual service crash, ACK loss, duplicate command, journal/FTS tamper and custodian-loss refusal. [Evidence and exact pins](evidence/product-synthetic-operation-boundary-v5-20261207.md). No new hosted CI/review claim at authorship. G0 0/8, all formal/freeze flags false, gold_set_count=0. No production, historical receipt authentication, real dictionary/model, durable recovery, global old-entrypoint enforcement, quality/performance or distribution acceptance. #1/#65/#61 OPEN; criteria unchanged.
