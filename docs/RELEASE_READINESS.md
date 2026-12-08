# v0.1 リリース準備・未決条件

## 2026-12-08 — 製品開発優先方針（ADR 0004）

[ADR 0004](adr/0004-product-first-minimal-rights.md) に従い、D0の適法な開発利用とR0の正式配布審査を分離する。試行別承認機構の追加は原則停止し、資産・用途単位の包括開発承認と標準ツール・通常ログへ移行する。旧制限は実装・独立査読・CIで変更するまで維持。既存証拠は履歴として保持し、正式G0/freeze/品質・性能・配布の未成立を変更しない。

- PR #129 review follow-up (ADR 0004): selected development entry points use isolated Python (-I -B -S), load pinned local dependencies explicitly, and retain ordinary operation/result logs in fresh output directories. The former per-attempt acknowledgement described below is historical, not a current D0 requirement. D0 is limited to selected, rights-checked assets and actions; production, redistribution, SQLite mutation and formal acceptance remain separate and unauthorized. Dictionary inspect/prepare require --source-dir and --output; runtime install/infer/inspect-model require an explicit operation and fresh --attempt. Existing historical evidence is unchanged.

## 2026-12-08 — ADR 0003 開発用選定構成の実行入口

新版の [G0 admission ledger v3](evidence/g0-admission-ledger-v3-20261208.json) と [選定出典証拠](evidence/g0-practical-selected-sources-v3-20261208.json) を参照する。8ゲートは独自コードMITのみ成立、非公開Rustは不採用（公開Rust依存48件＋独自コードを代替候補とする）、残り6件はblocked。正式G0・freeze・配布・品質評価は未成立。

- 公開LLG gismu/rafsi固定原本2件のSHA再照合とgismu 1,342件のローカル正規化を実施。日本語brivla全体を代表しない。SQLite import、実共通snapshot比較、再配布は未実施。
- 最初の比較対象は Qwen3-0.6B と Bekko a8m。Linux CPython3.12 x86_64の固定公開METADATAから選定閉包を34件・28件に解決した。全候補の権利許諾は要求しない。実選定wheel/モデルの許諾・通知・閉包・実推論は未成立。
- NumPy 2.3.5の限定参照構成（1 wheel）は固定実archive・METADATA・LICENSE・native component censusを検証済み。実行前に再検証し、CIで通信隔離・明示操作・fresh venv・offline hash-locked install・pip check・参照self-testを行う。
- 開発用CLI: `python -I -B -S tools/run_product_managed_entry_v12.py runtime preflight numpy-reference --stage install`。モデル構成も同じ入口で判定する。実行操作のacknowledgementは対象・stage・attempt・wheelhouse等に結合し、権利判断だけでは実行を許可しない。辞書入口は固定LLGのみ、出力は新規ローカルディレクトリ、SQLite変更不可。現行Qwen/Bekko実行は選定wheel等の権利未達で拒否される。
- 旧v1/v2/各sliceの検証器・証拠・履歴は固定のまま保持する。旧直接入口の存在とグローバル実行禁止を混同しない。v12は外部dispatch、SQLite変更、正式製品実行を認定しない。高度な追加保証は #130 へ分離するが、採用資産の基本監査は必須。

## 2026-12-07 — 採用構成に限定した権利受入計画

[ADR 0003](adr/0003-practical-g0-rights-and-release.md) を今後の権利・依存受入計画の正本とする。公開ライセンスによる許諾を段階別に確認し、採用・比較対象に限定して進める。個別許諾receipt、全候補の詳細archive/暗号学的Provenance監査を一律の必須条件から外す。実配布物に適用されるライセンス・通知等は確認する。以下の旧台帳・監査結果は当時の証拠として保持し、現在の実測や許諾を新規に証明するものではない。旧検証器・CIは新経路の実装と独立査読まで現状維持。正式G0、freeze、正式配布は引き続き未成立。

## 2026-12-07 — G0権利方針の版付き追補（PR #128）

所有者確定方針は [G0_POLICY_DECISIONS_20261207.md](G0_POLICY_DECISIONS_20261207.md)、現在の受入判定は [G0 admission ledger v2](evidence/g0-admission-ledger-v2-20261207.json) を参照する。以下の従前記録は観測時点の履歴として保持し、現在の方針に優先させない。

- Project License Gate は独自コードに限定して成立（MIT、Copyright (c) 2026 xmeta）。root LICENSE を適用し、Cargo.toml の固定バイト列は変更しない（Cargo license metadata は未設定）。第三者・ファイル単位の通知調査は未完で、リポジトリ全体の配布許可を意味しない。
- [モデル成果物権利マトリクス v1](evidence/g0-model-artifact-rights-matrix-v1-20261207.json) は Qwen 3候補・Bekko 2候補、91件のファイルメタデータ（うち76件のモデルpayloadメタデータ）を固定公開証拠から投影する。実payloadの検証・実行許可・再配布許可はいずれも0。LFS pointer digest は実物検証ではない。宣言ライセンスと実成果物への適用確認、base checkpoint、変換・量子化来歴は別に扱う。
- 学習データは公開・再配布しない。再配布許諾が未確認という理由だけでモデル公開を一律禁止しない。派生モデルへの個別制約、契約、privacy/confidentiality は個別評価し、未評価を制約なしとみなさない。preflight は最終許諾ではない。
- 残り7ゲートは blocked。旧監査証拠・固定値・過去の成功/未達履歴は不変。正式G0受入、freeze、freeze_allowed、正式配布は未成立。旧台帳からの引継ぎ記録は各観測時点の記録であり、今回の新規実測ではない。

マトリクス SHA-256: `d62910e16d962b893ee9755167ea3aeb2f83debcdea112c30b1fcc3f828866ef`。台帳 SHA-256: `ac8d038939f904c3a3fb0577c7b09df1d719d893610f5ed999d75602c468e965`。

Independent review P2 (6217742374): whole-inventory synthetic preflight now requires per-payload applicable-license status, nonblank expression and evidence SHA-256 shape for both operations. A fixture digest is not authenticated permission; no authorization is granted. The historical pinned v3 synthetic fixture still reports eight blocked gates; the current versioned ledger reports seven blocked gates and only the scoped project-license gate satisfied. Prior unmerged projection hashes remain in commit ece9a0be6a381690c16223098f357b737f479b11.


正式リリースの承認文書ではない。コード/モデル/辞書/第三者依存の権利は別に確認する。未許諾資産をバンドルしない。

## 実依存監査

`tools/release_dependency_inventory.py` はCargo.lockとJのregistry cacheを固定し、crate圧縮アーカイブを展開せずにchecksum・Cargo.toml宣言・通知ファイル候補を調べる。lock SHA `07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde`。全registry48項目中46 SHA一致・46ライセンス宣言・45通知ファイル候補。欠測はbumpalo 3.20.4、zerocopy-derive 0.8.66。r-efi 6.0.0は宣言あり、root通知候補なし。全lockの監査であって実ELFにリンクした依存だけのSBOMではない。ライセンス式の解釈・選択、同梱通知、第三者著作物の範囲を別途確認する。

v1 SHA `3d6c18c768600eef2d779881443996562dc9004b4813a44b9cf460b5c24d23b8`、v2で旧原本固定・crate前後checksum・LLG/Qwen宣言照合を追加。v2 SHA `6f02cb2497b1220e331c9ee1bd4a91192c6b6f48ef34eeee5268dcf5407fa90e`、runner `a9e36242431d25eca323978eccecedecc8dc0da3b9c3a785de8ad1b120c3ad0a`。local-only、self-test1/1。アーカイブ・辞書・モデル本体を公開しない。

LLG public_domain宣言は固定SHA一致。Qwen 0.6B/1.7B LICENSE固定git blob一致（両SHA256 `832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e`）。4Bの公開LICENSE原文は追加証拠で確認（実weights未取得）。Bekko a8m/a25mのローカルruntimeディレクトリにはLICENSE/READMEなし、モデルカードの宣言と実際の再配布条件の結合が必要。コミュニティ辞書の取得条件・帰属・個人情報除外、参照実装・CLLの版/範囲を公開証拠だけで確認する。権利者への問い合わせは行わず、不明な権利は未確定のまま残す。main Lツリーにproject LICENSEなし、Cargo publish=false。所有者によるコードライセンス決定なしに配布しない。許諾を推定して付与しない。

## オフライン実行候補の準備

既存J Rust buildとM replayはローカル限定証拠。再現手順はSLICE_J/L/Mを参照。新しいRust sourceは新規専用bashで通信隔離下のlocked offline jobs1 build、fmt/clippy/testを要する。モデル実行はMの固定0.6B CPU FP32入口、資源条件・固定source/ELF/model pin、未使用出力先が必要。現状のWSL標準Python3.12.3には必要依存なし。

次の技術作業は、許諾を確認したLinux x86_64 Python3.12用の依存wheelと全transitive lock/hashの固定、専用native venvの非破壊準備、offline pip `--no-index --require-hashes`、実import/ABI互換性、native入口の検証済みvenv対応。Windows runtimeをWSLにコピーして互換とみなさない。現在lock/wheelhouse/venvは未完成。無制限ダウンロード、システムPythonの強制変更はしない。現native入口は/usr/bin/python3固定なのでvenv対応を実装/査読してから利用する。

スライスN: `tools/native_runtime_wheelhouse.py/.sh` はQwen3-0.6B CPU FP32用のLinux x86_64 CPython3.12に絞った読み取り専用準備判定。固定 .local-runtime/wheelhouse.lock.json の外部SHA、24必須package名（候補集合、完全依存閉包ではない）、torch CPU版・許容wheel tag、exact file census・size/SHA・regular single-linkを検査する。synthetic fake wheel identityはwheelの実行可能性・METADATA・ABIの証明ではない。完全依存閉包/資源付きinstall・venv・実importが未実装のためinstall_admittedは常にfalse。モデル取得/インストールなし。

WSL CPython3.12.3 x86_64、`unshare -Urn` 下のself-test5/5、実readinessはroot/lock/wheelhouse未配置でexit2。loのみ、外部IPv4/IPv6非loopback経路0。証拠 `.local-slice-n/wheelhouse-readiness-v1/evidence.json` SHA `56ddb3704cc3573528ff512fbd786b6824361e54582142b5ef531e8e0a10c9dc`、runner `33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e`、shell `f8e775ab6f48811c5af565d794703e58fa9b1f176059fa9096f9ad3752e65c95`。実モデル起動に必要な完全lock/依存wheelと権利証拠、閉包検証、隔離install/pip check/CPU ABI、固定venvをnative意味CLIに接続する作業は未達。準備判定を実install成功と扱わない。

本ツールの実行対象はLinuxのみ。Windows Pythonで直接self-testするとstat/fstat identity差のため担当者の3/5、独立査読者の4/5となった。identity検査を緩和せず、専用bashからWSLで実行する。先の担当者による隔離5/5とreadiness実証は保存済みだが、その後の追加WSL確認はサービスWSAETIMEDOUTで起動できなかったため欠測。CIはLinux。実資産を検証する場合は独立に固定したlock SHAを `--lock-sha256` で渡す。既存readiness出力先は上書きしない。

## リリース受入の分離

スライスOの観測と現行入口は [SLICE_O](SLICE_O.md) を参照。上記N時点の欠測を更新する: 実wheel35/35・241,117,600 B、全SHA/census一致、lock SHA `22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab`、pip-only隔離venvの実証と実辞書CLI5経路の歴史的子receipt監査。実閉包v2はsetuptoolsのnested vendorで拒否、v3限定修正後の実行はWSL RAM2,931,359,744 Bで拒否。実閉包・実license/NOTICE inventory、外部権利receipt、隔離third-party install/pip check/実ABI、新規モデル推論は未達。次の導入は固定lockと外部権利receiptの両SHA、資源、未使用出力先を条件とする。実wheel/lock/venv/モデル/辞書はローカルのみ。配布権や全機能offlineを自動認定しない。

スライスP [SLICE_P](SLICE_P.md): 実35 wheelの閉包/RECORD/通知/SBOM監査入口を追加。host CPU90.5%、RAM1,929,834,496 Bで起動前拒否（実閉包/RECORD/通知未実施）、保存拒否receipt検証済み。35件の実固定source/metadata/取得証拠を結合した未判定権利worksheetはローカルのみ生成。外部receipt真正性/許諾を自己宣言しない。次の新規監査/真正な許諾後のみ導入、旧拒否を上書きしない。

スライスQ [SLICE_Q](SLICE_Q.md): 完全35合成component成功receiptで既存実validatorの成功・拒否経路を回帰検査。実監査の代替ではない。Rust製品residentは新sourceで、J固定runnerのsource/ELF pinは変更しない。新checkoutの旧pin拒否を回避せず、旧snapshotと新隔離buildを分離する。実Q ELF、計測、実wheel監査、権利receipt、導入/ABIは未達。

スライスR [SLICE_R](SLICE_R.md): main `3b3bdb5b27ec34d0ee71f11e508e8b9b5f78c71a` に対応する16-file Q source manifest `tools/native_product_q_source.sha256`（SHA256 `4a03adc6267b30e37478c4fb87ed2ef702af1759407337e28adcdfacd6ae4946`）を固定し、現在のpublic sourceをexclusive stagingへコピー。歴史的Jは別のbuild-source snapshot/ELFで検証し、rootの旧J一致を要求しない。隔離offline build/成功receipt再検証、実製品lookup限定計測入口を維持。これはsource-pin準備のみで実build/lookup未実施。資源回復後のみ明示実行。新ELF/実性能未実施、正式ゲート・権利判断を代替しない。

スライスS [SLICE_S](SLICE_S.md): 監査済み導入入口で固定audit-v5/v2成功receiptと外部認証済み権利SHAを結合し、既存導入gateを保持。公開全改訂対応結果を再検証する受入API、Q製品の保存決定・承認操作再生入口を追加。host空きRAM1,406,349,312 Bで実build/監査/導入/計測/推論なし。旧直接installerの証拠を新経路の成功と扱わない。真正な外部権利・独立専門家・正式品質/性能・配布は未達。

スライスT [SLICE_T](SLICE_T.md): 新Q横断実行の親生出力・全子成果・最終辞書/FTS/出典の再検証、監査済みS/O導入とaudit-v5/権利の4外部SHAを必須とする推論入口、主/補助の全公開改訂検証を追加。実Q・実依存・真正権利・実推論・正式品質/性能の代用ではない。旧直接入口を正式T成功と扱わない。

スライスU [SLICE_U](SLICE_U.md): 実Q workflowの中間3 checkpointと最終DB、FTS MATCH/原本・形態証拠・段階時間の限定受入、公開fixtureの実CLI CI入口と別test-only形態依存ハーネス。本番辞書pinを保持し、初回CI失敗を記録。T推論成功は追加の外部T SHAでouter rawまで再検証するが、旧Oで失われるinner worker rawは復元不能としてfull_model_result_acceptance=false。実監査/権利/導入/推論・正式評価/配布は未達。

スライスV [SLICE_V](SLICE_V.md): S/O/v5/rightsの4外部SHAと完成Vの外部SHAを要求する独立新規推論入口。固定Jの生baseline、実infer-worker入出力ファイル、実replayと内外streamを保存/再検証。原本連鎖検証は法的許諾・生token・意味品質・実製品Q連携・正式offline/性能の証明ではない。旧Uを遡及修復しない。実モデル起動、実監査/権利判断/導入は未達。正式release受入を変更しない。

スライスW [SLICE_W](SLICE_W.md): 真正R/U/V成功とS/O/v5/rightsの外部8 SHAを要求し、固定Q ELFで既露出1要求をread-only再生する入口。Uの21操作受入とWの2 CLI呼出を分離する。Vの技術的原本連鎖から意味品質・法的権利・正式性能を推定しない。公開合成DBによるCI CLIのURI回帰は実J/R ELFの互換性や全機能offlineの証明ではない。実W未達。

スライスX [SLICE_X](SLICE_X.md): Wの成功原本と外部承認を結合した候補DB登録入口。元DB非破壊、独立した新DB差分・FTS・CLI履歴/再検索の照合。新規DBはdigestで同定する未公開候補であり、正式配布・利用者本人性・意味評価を認定しない。実X未達、外部承認未取得。公開test-only形態経路は本番形態pinを変更しない。

スライスY [SLICE_Y](SLICE_Y.md): 製品CLIのDB open modeを分離し、明示import以外のmissing-path作成を防止。公開CLI回帰とreadonly schema0非変更、portable relative immutable file URIのlookup/history/export出力一致・DB byte preservationを追加。production absolute file: URI（POSIX DB pathから構築）はpublic Linux CLI E2Eで検証し、Python親側readonly checkはPath.as_uri()を使用。URI入力を保証するのはW/Xのlookup/history/exportのみ。context-candidatesとdev-retrieveはfilesystem-path precheckを維持。Windows UNC pathは未検証・未主張。src/main.rs/store.rs変更により歴史的J/Q source pinとは別revisionとなる。旧pinは保持し、新Q/R buildとfresh downstream pinsが必要（資源制限により未実施）。実辞書・実Q/X・権利・実性能・正式品質・全機能offline・配布受入を証明しない。

| ゲート | 必要証拠・状態 |
|---|---|
| コード | main固定commit、独立査読・必須CI、再現build・実辞書CLI、依存SBOM/通知、所有者ライセンス。部分実証 |
| モデル・辞書 | 出典/版/全hash、許諾・帰属、オフライン準備/導入、来歴保持。未確定 |
| 全機能offline | ローカル検索/新語/承認CRUD/評価/実推論の同一固定構成、OS隔離、外部LLM API0、実timeout/失敗。限定証拠のみ |
| 正式品質 | CUSTODIAN_HANDOFFに従う独立test144・dev96、専門家2名以上＋別裁定、全arm固定、正式全指標閾値。gold0、freeze/gate false |
| 正式性能 | cold20/warm全test 3反復、段階時間/RAM/VRAM/容量/build/update、品質適合構成のParetoと事前登録選定。欠測維持 |
| 配布 | 受入済み構成・再現手順・署名/ハッシュ・通知・データ非公開境界・利用者向け説明・独立査読。未達 |

固定test・人間裁定・許諾の真正な提出は外部当事者が実施する。全項目を満たすまではリリースタグ/バイナリ公開・Issue closeを行わない。合成fixture、限定実辞書再生、過去推論、CI成功を正式品質測定へ算入しない。


V/W/X compatibility code has been updated for the Y source revision (historical J snapshot verification, exact W three-file delta, X W_FIXED update). This is not execution evidence: real Q build/R lookup, V/W/X replay/adoption, model rights, human evaluation, formal performance/quality, and distribution gates remain false.


## Y後のS/T/U製品経路の修正

Sの実入口 `pins()` は、旧M `m.pins()` と旧cold `cold.pins()` が現在rootのJ15等値を強制するため、新Qに対して停止していた。Rの `verify_historical_reference()` を再利用し、MのJ manifest/ELF pinをRの固定Jとcross-bind、Mの残る全固定原本・旧replay原本・現行tool SHAを検証する。旧M/cold/J/R runner・Q16 source・本番形態pinを変更しない。TのS固定SHAは `8b3cfdd28985c5b4cb92d675160348c80d87f90a5f300e462aca6d1f1e529dde`、UのT固定SHAは `84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1` へ更新。W/Xの外部pin・既存source mapは現行Uを結合するため、そのコードは変更しない。

公開回帰は合成J15 snapshotと異なる現在root、合成ELF/保存trial/M原本で実validatorを通し、旧検証器の拒否、新入口の成功、manifest/ELF cross-bind・歴史source改変/extra・M原本/trial/旧receipt改変拒否を確認する構成。既存の公開実CLI/4 checkpoint/21操作合成回帰を維持。実Q/R/Uは未実施であり、S/O導入→T/Vには別途旧J root照合が残る。真正外部権利・資源回復・実推論・X人間承認・正式品質/性能/配布は未達。全正式gate false、gold0、freeze false、全Issue OPEN。


Current-Q専用導入・受入経路は旧J root等値の技術的障害を回避する設計であり、旧権利/監査の内容や真正性を置換しない。新receiptの成功は独立回復後の真正実行・実外部権利が揃ってから判定する。旧実績合算、合成fixture・CIを実測/正式品質に算入しない。全35権利未判定、RAM 1406349312 B拒否、0.6B必要6120513720 B、gold0/freeze false/全正式gate false/全Issue OPENを維持。


### Current-Q 承認後ライフサイクル（追加境界）

`tools/product_native_user_lifecycle.py` / `.sh` は、X の受入済み候補 DB を起点とする限定された追補経路。旧 X とその証拠を変更しない。ステップ1は revision 1 から編集または取消（revision 2）、ステップ2は受入済み編集から別承認による取消（revision 3）のみ。任意の再編集・分岐・自動公開は対象外。

- `--inspect --attempt N --step 1 --operation edit --new-definition ...` または `--operation revoke` は X の9外部SHAに X packet/approval/evidence の3外部SHAを加えた12個を要求。ステップ2は `--step 2 --operation revoke` と、先行 lifecycle packet/approval/evidence の追加3外部SHA（計15個）を要求する。後者は同一attemptの完全受入済み編集だけを再検証する。
- inspect は排他的 review ディレクトリへ packet を出すだけ。利用者本人が独立に確認・作成した canonical approval JSON（scope、attempt、step、packet_sha256、prior_evidence_sha256、base_db_sha256、operation、current、history_prefix、new_definition、confirm_local_lifecycle=true）を別経路で取得し、step1 は `approval-vN.json`、step2 は `approval-revoke-vN.json` として `.local-slice-user-lifecycle/` に配置する。プログラムは真正な本人性を認証せず、承認を代行しない。
- `--apply` は同一step/外部SHAに加え `--packet-sha256` と `--approval-sha256` を要求し、操作の再指定を拒否する。元DBと受入済み先行候補を変更せず、新規の排他的コピーだけを操作する。承認直前再照合、履歴prefix、対象行・形態証拠、全非対象行・FTS・schema、完全lookup/history/export、親子rawおよびDB hash chainを検証し、不一致・取消済み起点・旧承認・欠落・timeoutは受入しない。Unicode/FTS正規化の差異も安全側に拒否し得る。
- 公開CIは合成DB/模擬上流・資源・captureの自己試験に加え、テスト専用形態fixtureの初回登録から実Rust CLIの編集・取消・lookup/history/exportの出力と実SQLite checkpointを独立validatorで照合する。本番辞書pin成功、真正X承認、実機性能・権利・評価・配布の証明ではない。独立資源回復・真正利用者承認・全外部証拠が揃うまで実行不可。正式各gate=falseを維持。


### 利用者入力の非LLM分析入口

[PRODUCT_USER_QUERY](PRODUCT_USER_QUERY.md) は固定W/X実験と分離した任意入力の現行Q読み取り専用分析・明示候補選択入口。R build外部SHA、利用者request/baseline/selection SHAと原本を結合し、lexical/hybridと非採用fallback、既存語優先、候補ID制約、意味・項構造・構文unknownを維持する。一般化された採用・編集・取消への接続、実Q/モデル/資源/権利/独立品質/配布は未達。公開fixtureはtest-only形態を使用し、実製品・正式評価を代替しない。


一般入力のresolve→別途承認→専用DB登録→限定編集/取消を、[PRODUCT_USER_QUERY](PRODUCT_USER_QUERY.md) の専用版付き経路で接続する。固定W/X/lifecycleを変更せず、その独立SQL/FTS/CLI validatorを再利用。非LLMで1件の未公開snapshot、step1 edit/revoke・step2 revokeのみ。真正資源・権利・人間承認・実Q/実性能・正式品質/配布は未達。

## G0 evidence update — 2026-12-05

Status: BLOCKED; this update is not a G0 or v0.1 acceptance.

- Fixed lock: 35 wheels / 241,117,600 bytes / SHA256 22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab.
- Public artifact identity: 34/34 PyPI filename+SHA256 matches; 32/32 new PyPI queries also match exact byte size and prior source URL. The torch wheel is on the PyTorch CPU simple index and matches its lock digest and existing PEP 658 sidecar digest.
- PyPI provenance: 15/34 PyPI-hosted files have a Publish Attestation; 19/34 have no PyPI provenance. All 15 attestation subjects match filename+lock digest. No SLSA Build Provenance bundle and no independent cryptographic verification were completed.
- Source identity: publisher workflow commits are identified for the 15 attested artifacts, but Publish Attestations are not source-build provenance. Two new workflows use unbound input refs. NumPy's candidate source tag is v2.3.5 at c3d60fc, but its mutable maintenance/2.3.x build checkout is not verified from the unavailable run logs.
- Raw third-party sources: HTTPX LICENSE.md and NumPy LICENSE.txt were newly saved and verified; the two existing NumPy notice files remain previously verified. Four files are present in the COS workspace; raw texts are not committed.
- NumPy component notices: Linux-only build-template evidence lists OpenBLAS, LAPACK, GCC runtime, and libquadmath. The release README says wheel SBOM generation/shipping is not implemented. Actual wheel components and NOTICE members remain unverified.
- Historical acquisition: prior receipt records 35/35 digest matches but permission_verified=false, installed=false, dependency_closure_verified=false, and no license inventory. It is not an authorization or archive notice audit.
- Resource snapshot: 4.116 GiB available host RAM passes the 3 GiB build/audit sub-gate but fails the 6,120,513,720-byte native inference RAM gate by 1,700,462,776 bytes. WSL memory was unavailable; no model/build ran and no execution authorization was supplied.

Still required before release: project-owner root LICENSE and publication scope; separate permissions for private Rust assets; custodian-approved fixed dictionary snapshot with field-level rights; model weights/tokenizer/config and rights; per-wheel local-execution and separate redistribution receipts; authorized archive member/RECORD/NOTICE/native-SBOM audit; actual selected dependency closure; common-snapshot comparison; new resource recovery and explicit per-attempt execution authorization; fixed evaluation and genuine performance measurements.

Unchanged acceptance metrics: actual archive/RECORD/NOTICE audit 0/35; local execution authorization 0/35; redistribution authorization 0/35; gold0=true (0 gold rows); freeze=false; formal_gate=false; formal_g0_accepted=false. Issues #1 and #65 remain OPEN/BLOCKED.

CI safety note: the existing NumPy wheel install/reference-test step is now fail-closed and skipped while execution authorization is 0/35. The two new audit tools are syntax-checked by CI. Any resulting CI success must disclose the intentional NumPy test skip; it must not be described as 135/135 executed steps or as native runtime acceptance.


## G0 evidence update — 2026-12-06 (public evidence only)

Status remains BLOCKED; this is not a G0 or v0.1 acceptance.

- SymPy 1.14.0 AUTHORS is fixed at commit `16fa855354eb7bcabd3fe10993841e03b1382692` / blob `1062f3bf743c0a37bcde05b1afc1ba5e98a95822` / SHA256 `82b1038521b0696c63c90b31ed4a0a2c9c4c16871c648b157b07ca44b6f18f8d`. It is an attribution roster, not a standalone grant.
- The final Python 1.6 CNRI license handle 1895.22/1012 is now identified and its public HTML bytes SHA256 is recorded. The exact final CPython source revision and regex inherited-code mapping remain unresolved; beta and 1.6.1 SPDX texts are not substituted.
- NumPy OpenBLAS gitlink revisions and GCC/libquadmath notice boundaries, plus PyTorch dynamic LICENSE aggregation and vendor notice limitations, are documented. None proves the exact locked wheel's built or linked contents.
- Runtime defaults to lexical-only (no generation or embedding model). Qwen3 generation and Bekko embedding are explicit optional profiles. Model/tokenizer/ONNX payloads were not acquired or executed. Bekko ONNX Runtime is missing from the fixed 35-wheel candidate lock.
- Static dependency analysis: Rust 49 nodes / 75 edges, four direct dependencies, SQLite bundled feature requested. Python 35 wheel candidates, three historical required package names missing. Selected target/feature/runtime closure, native linkage and actual SBOM remain unknown.
- Formal performance contract preserves all quality thresholds, 240 concept groups, dev96/test144, cold20/warm3 and paired bootstrap 10,000. No numeric p50/p95 target is approved before a dev baseline and independent preregistration.
- Current resource snapshot (2026-12-06 00:52:09 UTC): Windows available RAM 4,485,341,184 B; WSL 3,964,063,744 B; Qwen 0.6B admission requirement 6,120,513,720 B. No inference/benchmark ran and no process was stopped.

No rights-holder, publisher or maintainer was contacted; no email or permission-request materials were prepared. Unknown rights remain unknown. Wheel archive audit, execution and redistribution remain 0/35; formal independent crypto verification remains 0 (conditional mathematical checks 15/15).

## G0 validator hardening and Python source census (2026-12-06)

The PR #79 remediation adds a second, canonical JSON identity layer to the raw SHA-256 pins for ten fixed evidence documents. Duplicate JSON keys and non-finite values are rejected. The validator recomputes canonical hashes after parsing, so unknown-field insertion and in-memory evidence mutation fail closed. The workflow pins the exact SHA-256 of the validator, dependency analyzer, AST inventory generator and independent test harness.

The complete GitHub main tree at `e3570bf2991884792cea2e0818e702121c6193b7` is retained as `g0-python-manifest-tree-20261206.json`. Its 229 entries / 221 blobs reconstruct root tree SHA `0e023ec10b521805838957179a24d9f02b72f4f5`; the recursive API result was not truncated. None of the 21 bounded Python manifest patterns matched. The inventory generator parses exactly three pinned public Python files and reproduces 87 AST import rows. This does not establish a selected Python dependency closure.

The five-package source-linkage delta fixes 25 public source path pins across five exact upstream revisions; all 25 matched the corresponding complete, non-truncated upstream Git trees. PyPI filename/digest/size metadata is separately bound to the fixed wheel ledger for four packages; torch retains its official CPU-index metadata boundary. These observations do not attest the wheel's actual build checkout, source material, archive notices, execution permission or redistribution permission.

Local stdlib results: import inventory 8/8, dependency graph 7/7, runtime validator 42/42, independent semantic mutation tests 23/23, integrated evidence PASS. CI run 47608633959 completed with 139 successful steps and 1 intentional skip (NumPy reference install/self-tests; rights gate). CI fetches fixed main commit `e3570bf2991884792cea2e0818e702121c6193b7` and verifies all 18 runtime source blob/SHA256 pins from that immutable revision via `git show`; modified PR checkout docs are not compared against historical source pins. Local snapshot has no resolvable Git HEAD and is not used as source-pin acceptance evidence.

No new runtime, model, dictionary, wheel or private asset was acquired or executed. No rights-holder was contacted. Keep all eight G0 gates blocked until their separate evidence is complete; wheel archive notice/execution/redistribution remain 0/35, formal independent crypto 0, formal performance measurements 0, gold_set_count=0 and freeze/formal acceptance false.

## G0 公開権利境界の追加証拠（2026-12-06）

PR #79 は `cad0568b38a2af04c05571f0b91ad19f77dde25f` に統合済み。metasquare-jp 独立承認 `6208608454`、未解決査読スレッド0、PR CI `47608853880` / main push CI `47611186943` は各139成功＋NumPy権利ゲート1件意図的skip。

- `docs/evidence/g0-model-rights-public-source-delta-20261206.json`（SHA256 `25751593176299fc1b863f912110a4ef4d19187947e0c1501706f2e7a719de9b`）: Qwen3-4B/4B-Baseの公開README/LICENSEとBekko/mmBERTの7 model cardを固定。Qwen4BのLICENSE原文確認を反映。MITはカード宣言のみ。実weight、Tokenizer、ONNX、学習データ、実使用base checkpoint、変換来歴、実行・再配布許諾は未確認。専用stdlib validatorのローカル44件成功。
- `docs/evidence/g0-project-private-boundary-20261206.json`（SHA256 `e23e6c7e2afdf90bfb17290fcbadaf32cbf45be7213e1dbc7ac198853c4d14d3`）: 固定base229 entries/221 blobsとPR #79統合後242 entries/234 blobsのGit treeを再構成し、18変更を照合。指定license/notice/authorファイル名0、Cargoのgit/private依存宣言0、公開ADRは任意adapter方針のみ。全著作権表示・実際のprivateコード再利用・使用権は未確認。専用stdlib検証器のローカル17件成功。
- 既存runtime validator 42/42、独立mutation 23/23を維持。全8ゲートはBLOCKED。gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。禁止payloadアクセス、実推論、正式benchmark、権利者問い合わせなし。公開証拠の同一性は法的許諾・正式品質・実物検証を代替しない。

## G0 公開依存宣言・辞書フィールド権利境界（2026-12-06）
- 固定35 wheel候補の公開PEP658 `.metadata` sidecarを35/35既存SHA-256と照合（合計447967 bytes）。Requires-Distはマーカーなし・直接参照なし41件、条件付き/直接参照分類703件。41件の依存先名称は全て候補lockに存在するが、バージョン制約・マーカー・extras・選択済み実行閉包・native link/SBOMは未確定。歴史的不足名3件の記録を維持。実wheelは未取得・未展開・未実行。`docs/evidence/g0-pep658-dependency-declarations-20261206.json`、stdlib verifier、18試験。
- 公開コード・メタデータ6件から、既存normalizerの4保持フィールド、比較schemaの13フィールド、上流のuserを含む14フィールドを固定。追加9フィールドの目的別権利・プライバシー証拠は未確認。辞書実データは未取得。歴史的local-useは比較・再配布許諾ではない。`docs/evidence/g0-dictionary-field-rights-boundary-20261206.json`、stdlib verifier、9試験。共通原本比較は未実施。
- G0 8ゲートはBLOCKED。正式受入・品質評価・権利・gold・freezeは変更なし。

### 製品v2非完全一致候補処理（2026-12-06）
- `tools/product_user_query_dismissal_v2.py` / `product_user_query_resolve_v2.py` / `.sh` は既存候補全件の明示的除外をfresh baselineと別scopeのreceiptに結合し、合成候補を非採用状態で提示する。v1の固定ソース・採用・lifecycleは変更しない。合成policy15試験・resolve17試験。実Q/WSL/DB起動なし、v2採用/編集/取消/FTS一般化未達、G0/正式品質/配布creditなし。

## G0 native wheel公開証拠の追補（2026-12-06）

- NumPy/OpenBLAS/LAPACK/GCC等の候補公開原文11件を固定revision・Git blob・SHA256で照合し、`docs/evidence/g0-numpy-native-source-pins-20261206.json` にpin/観測のみ記録（SHA256 `990cf3e0e5cdfcb3b9c825d85380e4ee4e3d848f77a165262f94c9bd5fdeb5cf`）。第三者source本文は転載せず、実コンパイラ・build image・依存artifact・native inclusion/link/noticeは未検証。GCC候補のヘッダとCOPYING.LIBの相違を保持する。
- Torch候補RC run `23370825618`（head `70d99e998b4955e0049d13a98d77ae1b14db1f45`）のPython3.12 CPU build/test/upload job成功、RC/配布S3 HEADのpublisher checksum metadata 2/2が固定wheel digestに一致。3 endpoint Content-Length一致。RC object時刻はupload job内。`docs/evidence/g0-torch-rc-public-metadata-20261206.json`（SHA256 `19f357b2d69ad18de1b48bcf533dee96394f12b490a750fc917a327336e96425`）。upload step記録なし、actual artifact digest、署名付きbuild provenance、実promotion/checkout/materialsは未検証。HEADのみ・payload取得なし。ETagをSHA256証明としない。
- 新規stdlib試験 NumPy 14/14、Torch 27/27、既存runtime 42/42・mutation 23/23成功。全8 G0 gate BLOCKED、archive/execution/redistribution 0/35、formal independent crypto 0、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。実測・配布許可なし。

### v2別途明示承認・限定登録（2026-12-06）

別scope・外部approval pin、全候補棄却証拠保持、fresh baseline/replay、原本不変、独立SQLite/FTS/履歴/lookup/export検証、quarantineを実装。合成試験11/11成功、実Q/本番DB/正式品質・性能・権利は未検証。v2編集取消と時刻ベースの有効期限契約は別追補。既存v1固定証拠、G0全8 gate BLOCKED、gold0、freeze=falseを維持。

### v2限定編集・取消・履歴（2026-12-06）

`tools/product_user_lifecycle_v2.py` / `.sh` は別途明示承認、採用receiptと原本DBの固定、編集後の別receiptに基づく取消、原本・前段候補の不変性、独立SQLite/FTS/履歴/lookup/export検証と失敗隔離を結合する。対象は採用後の1回の編集または直接取消、および編集後の1回の取消に限定。合成試験5件と採用→編集→取消の合成連鎖1件を追加。時刻ベース失効、利用者本人認証、実Q/WSL/本番DB、正式品質・性能・権利・配布は未検証。v1固定ソースと全G0 gate BLOCKEDを維持。

### G0 Torch候補vendorとモデルartifact公開metadata（2026-12-06）

Torch候補固定source treeの直下35 gitlinks・ideep内1 nested gitlink・12 source pin（うち8 license、4 recipe/config）を既存RC evidenceと結合。実際の選択、system/vendor判別、生成notice、native link、producer materialsおよびwheel inclusionは未検証。Qwen 3候補・Bekko 2候補の固定revision tree metadataは97 entries、既存runtimeの設定済み33 file/license参照とsize/blobまたはLFS metadata digestを照合。API応答metadataは実payload bytes・conversion/training lineage・利用権の証明ではない。stdlib-only offline verifier 13+17試験を追加。収集器は公開tree APIのみ（CIでは起動しない）。全G0 gate BLOCKED、実archive通知監査・実行/再配布許諾0/35、正式独立暗号検証0を維持。

### G0 補足証拠とWindows資源観測の台帳結合（2026-12-06）

PyYAML候補の固定revisionとLibYAML 0.2.5候補（unsigned tag）の公開source 7件をblob/SHA256で固定。静的リンクのrecipe intentと実際のwheel build/cache inputs・native inclusion・生成noticeを区別する。Windowsのみ08:15:09 UTCに空きRAM 1744121856 bytesを観測し、既存3 GiB非LLM条件・Qwen 0.6B CPU見積条件とも未達。WSL未観測、実推論・正式性能測定なし。残存ゲート台帳にTorch vendor、model metadata、PyYAML source、host observationの4件を追加し、実ファイルSHA256/Git blob照合を必須化。stdlib試験13+12、runtime 42、mutation 25を追加・維持。全8 gate BLOCKED、archive/execution/redistribution 0/35、formal independent crypto 0、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。新しい性能予算・実行・配布権限を設定しない。

### v2選択snapshot再検証・G0共通原本receipt preflight（2026-12-06）

v2受入済み採用/限定編集/取消の選択履歴末端を外部8/11/14 SHAで読取専用再検証するCLI、既存SQL/FTS/history/lookup/exportと全前段承認の再検証、5合成試験（4末端）を追加。現在の実行許可や全体最新性、本人/時刻認証は主張しない。Common snapshotの外部pin bundle、同一原本revision/digest/census、13 fieldsのcounts-only purpose/権利claim、2 producer/artifact、stageのmetadata preflight、3固定公開sourceの実バイト検証、31合成試験を追加。既存比較器・変異操作・残存台帳は不変。実原本・実artifact・真正権利receipt・本番DB未検証、全8 gate BLOCKED、archive/execution/redistribution 0/35、正式独立暗号検証0、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false。

### v2 mixed nonexact path — 公開実CLI回帰

`tools/product_user_chain_public_e2e_v2.py` はCI内の既存locked/offline build済み公開CLIと分離されたRust test-only morphology bridgeを使用する。一時合成原本3行から非完全一致既存2語義を全件明示棄却→fresh baseline/replay→合法候補→別途v2明示承認→登録→編集→取消を結合し、実SQLiteの4 immutable snapshots、lookup/history/export/FTS差分、既存v2のpure decision/approval/SQL validator、旧・改変・欠落・完全一致棄却拒否、production morphology pin拒否を検証する。fixture digest/packet projectionは真正なoperational R/Q receiptに渡さない。既存のfull receipt合成試験と補完関係にあり、本番Q/DB、本人認証、時刻失効、正式品質・性能・権利・配布の証明ではない。G0全8ゲート、既存v1/v2製品sourceと固定証拠は不変。

### 選択依存閉包・事前登録済み測定計画のmetadata preflight（2026-12-06）

`tools/g0_selected_closure_receipt.py` は固定公開source 8件をraw SHA256/Git blobで再検証し、外部pin付きtarget/profile/environmentとreceiptのroot・artifact/PEP658 identity・全宣言edge census・明示marker/version claim・到達性を照合する。unknown/missing/duplicate/unreachable、inactive無条件edge、未対応のextra/direct URL active edge、native/runtime昇格を拒否。Bekkoのonnxruntime、historical admissionのcharset_normalizer/requests/urllib3不足も拒否する。合成無条件edgeのみのfixture 33 nodes/705宣言/41 active edgesは解決済み実閉包ではない。30試験（Windowsでは実symlink試験のみ権限不足でskip、mock拒否成功）。`--check-source-pins` または `--receipt PATH --receipt-sha256 SHA --target PATH --target-sha256 SHA`。入力は2MiB以内の事前screen済みmetadataのみ。PEP440/508意味解決、環境/producer認証、実artifact/native/runtime/SBOM/権利は未検証。

`tools/g0_measurement_plan_preflight.py` は固定公開source 3件、既存preregistration validator、外部固定manifest/arm registry/dev baseline claim/plan/independent registration digestを結合。dev96（6×16）、独立test144 commitment（6×24）、同一arm設定・環境・dev結果digest、外部指定seed、10,000 paired bootstrap、cold>=20、warm全query固定順3回、batch1、全stage/別測定/環境項目、固定品質閾値、外部budget/反復/warmupの欠落・矛盾を検査する。`--check-source-pins` または `--bundle PATH --bundle-sha256 SHA --manifest PATH --registry PATH --baseline PATH --plan PATH`（各64KiB以内のpublic metadata）。29合成試験。dev結果本体・独立登録主体・query order/warmup証拠本体・予算承認は未検証で、数値は合成fixtureまたは外部宣言に限定し、正式予算/seed/反復を決定しない。正式実測0、test144アクセスなし、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false、全8 G0ゲートBLOCKED。既存台帳・v1/v2製品コードは不変。

### v2外部承認の信頼・鮮度preflight（2026-12-06）

`tools/preflight_approval_trust_v2.py` は独立に固定した6 canonical JSON文書 policy/context/subject/result/packet/approval を各SHA256で束縛し、既存v2 adoption/lifecycleのpure approval validatorと外部pin censusを再利用する。4 operation/step（adopt、step1 edit/direct revoke、step2 revoke）、attempt/sense/DB/lineage、subject/issuer/key ID+fingerprint/algorithm、verifier/time/revocation/replay source identity、外部署名検証結果・signature digest、失効/nonce status、外部時刻とpolicy指定の半開区間・最大有効期間・結果ageを照合。自己verifier label、未知/重複/不一致・期限切れ/未来/古い結果・撤回/nonce使用済み・改変/不正前任を拒否する。10合成試験、28固定継承source+自身（29）。

CLI `python -B -S tools/preflight_approval_trust_v2.py --help`。各6 nameについて `--document NAME=JSON_PATH --pin NAME=EXTERNAL_SHA256` を一度ずつ与える。対象は事前screen済みmetadataのみ。出力は supplied evidence の整合性であり、実署名検証、trust anchor、本人/独立発行主体認証、信頼時刻の取得、ライブ失効確認、nonce予約/消費、実DB/前任receipt検証、再生防止強制、本番変更許可ではない。全てfalse。syntheticとexternal_assertionのmodeは混在拒否するが、external-labelled合成claimの真正性は判定できない。外部policy・信頼アンカー・独立検証器・時刻/失効/replay状態と別の運用enforcementが必要。既存v1/v2変異経路・G0証拠・正式品質/性能基準は不変。

### 選択候補のjoint品質証拠と完全合成receipt接続（2026-12-06）

`tools/g0_selected_answer_preflight.py` は単一public-synthetic stratum5 novel queryに限定し、5つの外部固定metadata（observation/eligibility/selection/semantic/place）の候補順序、identity/digest、選択候補と意味/形態/rafsi/項rubricの同一対象性を結合。6固定公開Python sourceをSHA256/Git blob照合し、既存 `query_stats` を変更せず再利用する。旧数値validatorで妥当な未選択候補があれば通る反例を、選択候補のjoint claim不足として拒否する。21合成試験。固定sourceのin-memory loaderは単一threadの隔離合成試験用途のみ、実専門家/意味/実candidate payload/正式品質の認証なし。test144・goldの取得なし、freeze_allowed=false、formal_gate_pass=false、formal_g0_accepted=false。

`tools/test_full_receipt_approval_trust_v2.py` は既存の完全な採用→編集→取消の合成host/child/receipt/SQL fixtureをそのまま利用し、受入済み3段のcanonical packet/approval bytes・DB/前任pinを採取後、fixture mock解除し、PR91の実preflight/固定source mapで検証する。誤候補、旧承認、異なる前任、失効/使用済みnonce/古い結果を拒否。既存full verifierは前任承認の欠落・改変を拒否し、純粋preflight単独は実ファイル撤回を検出する機構ではない。preflight phaseのDB/subprocess/変異entryをtrap。合成統合試験1件、外部証拠は合成であり本人/時刻/crypto/本番変更認可を与えない。既存製品コード、品質契約、台帳、全8 G0 gate BLOCKEDは不変。

### v2履歴・外部信頼・選択品質・測定計画の統合読取経路（2026-12-06）

`tools/verify_product_user_trusted_chain_v2.py` は既存の選択履歴validatorをそのまま呼び、全受入stageのcanonical packet/approvalを固定パス・外部pinで読み、各stage外部policy/context/subject/resultの4文書を既存trust preflightに結合する。全stageのDB/前任/receipt/sense/operation、同一外部評価時刻・時刻source/evidence、nonce/signature/packet/approval/receipt/subject/resultの供給chain内重複を検査し、全履歴・外部claim再検証後の選択採用bindingとdigestを返す。31 source map。CLIは既存chainの--attempt/--stepと8/11/14外部SHA pinに--bundle PATH --bundle-sha256 SHAを追加（canonical JSON scope/attempt/step/chain_pins/stages、各stage documents/pins）。読取専用audit guard再利用。2合成試験（全3段の既存実受入fixture、API/CLI、意味的負例）。供給chain内の重複検査であり、全体最新性・永続nonce消費・ライブ失効・本人/署名/時刻認証・運用変更許可ではない。

`tools/verify_product_quality_chain_v2.py` はpublic synthetic限定の統合API/CLI（`--bundle PATH --bundle-sha256 SHA`、1MiB以内canonical JSON、内包各metadataはcanonical base64）。既存trusted chainを実行し、5品質文書・測定計画bundle・外部trust pin集合・選択採用binding・履歴digestを同じ外部品質bundleへ結合。実packet全候補のcanonical digest順序、承認候補、request SHAに由来するfixture query ID、辞書corpus/provenance、product ELF/retrieval/index/embeddingの観測可能arm projectionと登録arm、既存測定計画（dev96/test144別commitment・10,000 paired bootstrap）を検証。選択適切claim、全候補の欠測・形態/rafsi違反を拒否。既存numeric validatorから合成分母/分子を取得し、全stageの既存immutable SQL/FTS/lookup/history/exportを別途再検証、採用/編集の活性lookupと取消後の不在を別計数。再度trusted chainを検証し変化拒否。2合成試験（全3段API/CLI、候補/原本/arm/計画/欠測等負例、書込/外部実行trap）。意味・項のclaimは採用時の選択候補に限定し、編集後定義の専門判断、実artifact/ELFの真正性、完全なruntime config、独立事前登録主体・実dev/test・正式集計・本人認証・暗号・再生防止の実証ではない。合成数値は正式分母に入れず、正式測定0、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false、全8 G0 gate BLOCKED。本番変更経路・v1/v2既存source/公開実Rust CLI回帰/権利台帳は不変。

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
- 正式リリース不可。全8 G0 gate BLOCKED、実archive/execute/redistribute 0/35、正式独立暗号検証0、正式品質・性能未測定。`gold_set_count=0`, `freeze=false`, `freeze_allowed=false`, `formal_gate=false`, `formal_g0_accepted=false`。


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

No real dictionary/rights comparison, full dependency closure, formal runtime/quality, execution or redistribution is authorized. Archive/execute/redistribute 0/35; independent crypto 0.


### 2026-12-07 — joint synthetic lineage and staged review lifecycle bridge

PR #108 merged at `7174b03bf57bd89bd6685d51d87534ff85b51060`, independent APPROVE 6212185305; PR CI 47681008133/job146181794448 SUCCESS (159 success, one intentional rights skip, 0 failure, new 9/9 in 1.990s); [evidence](evidence/g0-synthetic-joint-lineage-v3-20261207.md). Main push 47681666916 started; success not claimed at authorship. Same fixed projection artifact rows now execute actual pure normalization with a per-ID ordered parent/selected receipt and independent counts; no actual comparison or rights. New stage-to-v4 bridge executes the actual isolated read-only review and actual separate v4 synthetic service workflow with fixed source capture, ordered display parity and separate consent/execute per operation. Final local 12/12 in 73.485s. [Evidence and exact pins](evidence/g0-synthetic-stage-bridge-lifecycle-v1-20261207.md). New hosted CI/review not claimed yet. G0 0/8, formal and freeze flags false, gold_set_count=0; #1/#65/#61 OPEN.

No full runtime admission, actual dictionary/model, authenticated external identity, durable recovery, formal quality or distribution. Archive/execute/redistribute 0/35, independent crypto 0.

### 2026-12-07 — known-root partial projection, not complete closure

PR #108/#109 merged and main CI SUCCESS (159/160 success respectively; one intentional rights skip each). Fixed Bekko known-root reconstruction now covers 25 reachable metadata nodes including psutil; zero unreachable nodes, missing onnxruntime only; its unknown transitive closure remains unverified. Local 6/6 worker and prime; [fixed evidence](evidence/g0-bekko-known-root-projection-v1-20261207.md). No old fixture change, no full closure or rights/runtime/quality acceptance, G0 0/8 and all formal/freeze flags false. Hosted CI/review for this new change not claimed at authorship.

### 2026-12-07 — operation-bound input and v5 synthetic service boundary

#111 merged at `7a9e6513ce6ddd382a984a61cab34d2a69868abf` after independent APPROVED 6212446538 and PR CI 47685991582 (162 successes, one intentional rights skip); main CI started. Its real two-role metadata preflight binds operation/request/packet/approval and validates external dictionary claim metadata without granting permission. New v5 private indexed derivative + fixed isolated stage and actual disposable custodian connect adoption/edit/revoke/history/lookup to operation-specific #111 G0 denial manifests. Local 11/11 in 210.831s, including actual service crash, ACK loss, duplicate command, journal/FTS tamper and custodian-loss refusal. [Evidence and exact pins](evidence/product-synthetic-operation-boundary-v5-20261207.md). No new hosted CI/review claim at authorship. G0 0/8, all formal/freeze flags false, gold_set_count=0. No production, historical receipt authentication, real dictionary/model, durable recovery, global old-entrypoint enforcement, quality/performance or distribution acceptance. #1/#65/#61 OPEN; criteria unchanged.

## Historical Windows offline public-core build observation (2026-12-07)

The [evidence report](evidence/v01-public-core-windows-offline-build-20261207.md) and [machine-readable receipt](evidence/v01-public-core-windows-offline-build-20261207.json) record one internal Windows x86_64 build/test observation at source commit `e9778238bf806df22afa3917e4dac3e3b6f1caca`, which was main at the time of measurement. All 17 public Rust source inputs were checked against that exact source revision. Debug and release offline test suites each passed 42/42; clippy and the release build passed using the existing cache only. The release executable remains private to the scratch directory. This is historical evidence, not a build of the current main or a distribution artifact. It does not establish a Linux build, full all-target dependency closure, native SBOM/notices, real dictionary/model operation, formal quality, or distribution permission.

### 2026-12-07 — same-host MSVC reproducible build follow-up

The initial default-linker rebuilds differed by 24 PE timestamp/PDB identifier bytes. Two independent offline release builds using `RUSTFLAGS="-C link-arg=/Brepro"` and `SOURCE_DATE_EPOCH=0` then produced identical 3,225,600-byte executables, SHA256 `62bb983087590f0870b34ed80a621c71904680ac17a6b0da56f56d3a42a7736a`. The deterministic binary passed release tests 42/42. This is same-host Windows reproducibility only, not Linux or cross-host proof. The executable remains private. The historical evidence's G0 0/8 and project-license limitations describe its measurement date; current acceptance is tracked separately in the [v3 G0 ledger](evidence/g0-admission-ledger-v3-20261208.json) and #65. No historical source or receipt bytes are changed, and no new formal acceptance is claimed.
