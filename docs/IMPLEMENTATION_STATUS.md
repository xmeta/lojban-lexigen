# v0.1 実装実績 A〜Z（#2〜#9）
状態: 部分実装。全Issueは未完了。固定評価や専門家による意味評価を実施したとは主張しない。

[スライスZ](SLICE_Z.md): `experiments/concept`（独立 crate、実行ファイル `concept DB GISMU RAFSI QUERY [ROOT...]`）を追加。読み取り専用の1要求で、既存語優先（CJKは連続部分一致、1文字一致は非候補）→辞書衝突除外→固定gismu/rafsiによる決定論的生成と一意逆分解→既存語の語義・出典または候補の項/例文未検証草案を返す。基礎形態・取込snapshot・ローカル承認・生成候補の層、および形態/逆分解/構文/意味/項/承認の軸別状態を同時に出力。実固定辞書15,685語義で走る→bajra、イケメン melbi nanmu→6候補、承認→local_approved再検索・履歴を確認。全46テスト/fmt/clippy成功。正式評価・独立査読・CI・性能受入・配布は未達。

[スライスY](SLICE_Y.md): 明示importだけが新規DBを作成するよう製品CLIのopen modeを分離。読取は既存version 1のreadonly、承認/編集/取消は既存DBのREAD_WRITE no-CREATE、評価検証はevaluation-readonly。missing path全コマンドmatrixとschema0 readonly byte-preservationを公開CIで回帰。実辞書/実Q/実モデル/権利/正式品質/性能/配布未達。

[スライスX](SLICE_X.md): W受入済み新語候補を別途明示承認に結合し、専用DB copyにQの再生・逆分解・登録・検索・履歴・exportを行う入口。元DB・旧履歴・出典・FTS不変と新規登録差分を独立検証。承認変更/途中失敗は非受入。公開回帰は実小SQLite、mock物理境界、実CI CLIと別test-only形態経路を区別。実W/X・正式品質/性能/配布未達.

[スライスW](SLICE_W.md): R build/lookup・U全21操作・V実worker原本とS/O/v5/rightsを外部8 SHAで結合し、既露出1要求の決定を同一固定DBでQ CLIへ再生する入口。全値parity・原本・資源・隔離・非採用状態を検証。公開合成回帰と実CI CLI readonly URI回帰を区別。実Q/V/W・正式品質/性能/配布未達、実資源再probeなし。

[スライスV](SLICE_V.md): 新規native推論の実worker入出力原本・Rust baseline/replay・内外のbounded stream捕捉・外部5 SHAによる親再検証。技術的原本連鎖と正式モデル受入を分離、旧U欠測不変。公開合成回帰のみで、実J/Q・実監査/導入/ABI・新規実推論・権利/正式評価未達。資源再probeなし。

[スライスU](SLICE_U.md): 実Rust CLIとtest-only形態依存経路を分離した公開fixture、実Qの21操作を4 DB checkpoint/FTS/形態proofと結合する新規入口・限定段階時間、T推論外部5 SHAとouter raw再検証。初回CI失敗を保持。本番形態辞書pin不変。ローカル実Q/実推論/正式評価未達、inner worker raw欠測を保持。旧原本維持、資源再probeなし。

[スライスT](SLICE_T.md): 21操作の公開合成回帰と親生出力/全成果/辞書/FTS受入、4外部SHAによる監査済み推論入口、主/補助全改訂公開原本の再検証。実Q・実監査・権利・導入/ABI・推論・独立評価・正式配布は未達。旧原本保持、資源再probeなし。

[スライスS](SLICE_S.md): Q製品横断再生と親raw再検証、audit-v5/v2成功・固定権利receipt結合導入入口、公開改訂全結果の再検証。host RAM不足で実実行なし、外部判断・正式品質/性能/配布未達。

[スライスR](SLICE_R.md): 新Q固定sourceの専用隔離buildと成功receipt再検証、実製品lookupの限定cold/resident計測入口。旧J原本・資源拒否維持、実build/実計測は未実施。正式性能/品質・依存監査/導入/権利は未達。

[スライスQ](SLICE_Q.md): 製品Rust resident lookupと単発共通検索・要求別transaction、完全35component合成監査成功receipt回帰、公開主/補助/改訂束の厳密整合検証と合成pipeline。固定J再現と新Q buildを分離。実Q ELF/正式性能/実監査/実導入/正式評価は未達。

[スライスP](SLICE_P.md): 35実wheelの閉包/RECORD/通知/SBOM監査入口と厳密receipt、実host資源拒否の保存・検証、実35件の未判定権利worksheet、固定Rust lookup同一候補を条件とするresident SQLite診断、独立管理者補助評価6系統の数値adapter。実監査/導入/ABI/新規推論/正式warm/正式goldは未達。

[スライスO](SLICE_O.md): 固定Linux pip-only venv、実辞書15,685語義の隔離CLI5経路と旧子receipt監査、実wheel35/35・241,117,600 B・固定lock、実閉包v2拒否の原因特定とv3限定修正、厳密導入/venv接続入口。v3実閉包はWSL RAM不足で拒否、実license/NOTICE・第三者依存install/ABI・新規native推論・正式性能/品質は未達。

[スライスN](SLICE_N.md): native lexical cold計測入口の厳密な実結果・receipt・資源判定、v1実測4/20と修正版v3起動前拒否、保存済み同一入力のORT/OpenVINO比較の集計再検証、Linux Qwen wheelhouse準備判定。正式cold/warm・新規実推論・品質Pareto・許諾・全機能offline未達。

[スライスM](SLICE_M.md): native推論の資源・成功判定契約、厳密JSON/metrics、実CLI通信隔離拒否9件と保存済みmetrics負例6件、保存済みモデル決定の実辞書CLI再生・stale拒否・承認fixture CRUD21チェック。依存crate46/48の固定checksum・ライセンス宣言実物監査。[リリース準備](RELEASE_READINESS.md)。新規モデル推論・正式品質・全機能offline・許諾は未達。

[スライスL](SLICE_L.md): 匿名観測→群統計→公開schema2→改訂CLIの合成往復、適切回答の必要条件を群/層/全体に適用。意味worker要求SHA/候補の事前検証、通信隔離下の実辞書15,685語義・保存要求4件144候補照合と不正要求拒否。実モデル推論・正式品質未達。[独立管理者引渡し](CUSTODIAN_HANDOFF.md)。

[スライスK](SLICE_K.md): 私有匿名query観測の外部契約SHA・順位から群統計生成、矛盾判定拒否、開発r4 commitment v3、Python意味CLIのbounded JSONと固定native ELF経路。実辞書通信隔離7チェック。独立参照は資源制限で欠測、正式品質/全機能offline/許諾未達。

[スライスJ](SLICE_J.md): 独立管理者側の群統計から公開schema 2・改訂までの合成往復、固定開発証拠commitment、裁定祖先再検証、既存語優先とbounded read、最新Rust隔離ビルド・実辞書E2E50チェック。dev96群1884候補・正式gold 0。正式品質/全機能offline/許諾未達。

[スライスI](SLICE_I.md): 公開評価schema 2・改訂CLI、群単位統計参照、開発裁定祖先連鎖、最新RustソースからのWSL通信隔離build/E2E40チェック。実辞書dev96群・1884候補、正式gold 0、正式品質/全機能offline/許諾未達。

[スライスH](SLICE_H.md): 実辞書dev96群の検索runner・裁定改訂のSHA連鎖、公開commitment検証、159形態裁定の提出経路、項marker根拠と独立構文参照、G ELFを用いた通信隔離E2E21チェック。正式評価・全機能offline・許諾・リリース未達。

[スライスG](SLICE_G.md): 固定Bekko両モデルのORT/OV実測、96群の人間裁定入出力（提出0）、語義ID文脈再順位付け実辞書6例、111開発露出、159形態裁定packet、WSL Linux network namespace内の限定裁定CLI再現、LLM資源preflight。正式評価・許諾・完全offline・リリース未達。

[スライスF](SLICE_F.md): 対応Node runtimeの固定実行、LLG全1342語の独立比較と表面負例、既存pilotのWilson/paired bootstrap、99固有開発入力の露出監査、意味CLIの異常時最新baseline/明示選択拒否、最新releaseビルド。正式形態・構文/意味評価・許諾・固定test・リリース未達。

[スライスE](SLICE_E.md): 独立形態比較で502語義回収・別ローカル16187語義snapshot、両Bekko増分索引、協調排他、出典付き項仮説・候補選択CLI、16概念5構成探索・96開発草案・live評価入口。正式品質・人間評価・配布許諾未達。元辞書の正式置換は保留。

[スライスD](SLICE_D.md): 15685語義の両Bekko全件SQLite索引、増分再推論とstale/破損拒否、Qwen3-0.6B実推論と非LLM fallback、評価group契約強化。下記A〜C実績に追加する。正式品質/性能受入・独立形態照合・項/例文の意味/構文検証・リリースは未完。

## 再現
Rust stable と Cargo を用意し、初回だけ依存を取得（cargo fetch --locked）。
以後は cargo test --locked --offline、cargo clippy --locked --offline --all-targets -- -D warnings。
合成fixtureはテストで生成し、実辞書・個人入力・モデルは含めない。
公式 gismu.txt/rafsi.txt は SOURCES.md の固定ハッシュと照合して利用する。
LLG-Gについては、固定取得ファイル（`.local-source-audit/gismu.txt` と `public_domain.txt`）に対するローカル専用変換を追加。Python 3 標準ライブラリのみ。
```
python tools/normalize_llg.py --self-test
python tools/normalize_llg.py --confirm-local-use --output .local-llg-normalized
cargo run --locked --offline -- import .local-llg-normalized/store.sqlite .local-llg-normalized/manifest.json .local-llg-normalized/rows.json
```
ローカル利用許諾を確認した場合のみ実行。出力先は未作成の `.local-*` 直下ディレクトリに限定。公式固定1994年draftを変換した観測は、1437行中1342件、除外95（ヘッダ1・5文字以外94）、固定幅不正0。正規化SHA-256 `8ed9bb118efc9a632acfa9428614f57e1e53f17818b325ccf16638559f4eadb9`。audit.jsonに原ファイル・ライセンス根拠hashと変換損失を保存。最新性・再配布は未確認。項はテキストのみ。日本語/英語コミュニティ辞書のローカル変換と利用制約は [スライスC](SLICE_C.md) を参照。
```
cargo run --locked --offline -- import local.sqlite manifest.json rows.json
cargo run --locked --offline -- propose local.sqlite "走る"
cargo run --locked --offline -- compose local.sqlite gismu.txt rafsi.txt "イケメン" melbi nanmu
cargo run --locked --offline -- decompose gismu.txt rafsi.txt melnau
cargo run --locked --offline -- approve local.sqlite gismu.txt rafsi.txt melnau "美男子" local-1 melbi nanmu --approve
cargo run --locked --offline -- lookup local.sqlite melnau
```
承認は個人辞書への採用であり、意味や項の専門家検証ではない。検索候補がある場合は保守的に造語を止める。語義一致の自動確定は行わない。
同一rows SHAに異なるmanifestを指定すると拒否。語義とsnapshotの対応、承認時の構成gismu・rafsi・採点・辞書SHA・検証範囲を原子的に保存し、lookupで根拠を再取得する。同一スコープ・内容・根拠の承認は冪等、衝突は拒否。旧試作DBに来歴がない場合は拒否し、許諾済み原データから再構築する。来歴付きA/B DBには履歴テーブルを追加移行する（過去の承認イベントは捏造せずbaselineとして記録）。

## ロードマップ実績
- M0 #2: 出典調査文書は main に存在。データの利用・再配布条件、固定版、参照実装適合性は未完。
- M1 #3 / M2a #5: [スライスC](SLICE_C.md)で公式1342・日本語1548・英語12795件のローカル取込を確認。語義ID、固定manifest・SHA、snapshot membership、SQLite/FTS5、承認履歴の追加移行。全フィールド・配布許諾確定は未完。
- M2 #4: 固定公式ファイルによる2〜6成分gismuの生成・連結・採点・逆分解、探索上限とCLL掲載例。cmavo由来、独立参照実装との全範囲比較は未完。形態の完全性は主張しない。
- M2b #5: [Bekko参照実装・実測](BEKKO_REFERENCE.md)にて両固定ONNXモデルによる全1342語義のCPUエンコードと、索引identity/key照合、正確な内積・RRF、CLI統合を実行。JSON索引sidecar、変更時全再構築。OpenVINO、増分更新、正式品質比較・採用ADRは未完。
- M3 #6/#7: [スライスD](SLICE_D.md)で固定0.6B実推論・ID制約付き候補選択。項合成・例文検証・正式意味評価は未完。unknown を明示する。
- #8: 評価データ契約検証の基盤。実240群の専門家評価・固定・漏洩の意味的監査・事前登録・実測は未完。
- M4 #9: オフラインCLI、明示承認・再検索、定義編集・取消・版履歴・現行承認語のローカルexportを実装。未承認候補の保存・全機能統合・リリースは未完。
- #1: 品質ゲートは未測定、未達を合格扱いしない。

## 非公開資産
ローカルで生成されたSQLite、辞書raw、モデル、評価goldはコミット対象外。ファイルのハッシュは真正性やライセンスの証明ではない。

[スライスYのpin移行制約](SLICE_Y.md): src/main.rs/store.rsは歴史的J/Q固定source setの一部。既存J/Q/R/V/W/X pinは歴史的証拠として保持し、新source revisionに流用しない。新Q build/R lookupとfresh downstream pinsが必要だが、資源条件未達のため未実施。

Y follow-up: immutable file URI regression uses a portable relative URI and explicit subprocess working directory; lookup/history/export JSON parity and DB byte preservation are checked. Public Linux CLI E2E covers the production absolute file: URI built from the POSIX DB path; Python parent-side read-only check uses Path.as_uri(). URI input is guaranteed for W/X lookup/history/export only; context-candidates and dev-retrieve retain filesystem-path prechecks. Direct Windows UNC paths remain unverified and are not claimed.

R source-pin follow-up: the new 16-file Q manifest `tools/native_product_q_source.sha256` is fixed to main `3b3bdb5b27ec34d0ee71f11e508e8b9b5f78c71a` (manifest SHA256 `4a03adc6267b30e37478c4fb87ed2ef702af1759407337e28adcdfacd6ae4946`). R build copies the pinned current source set and validates historical J from its separate `.local-slice-j/build-source` snapshot/ELF; old J/Q assets and old runner remain unchanged. This is source-pin preparation only: no build, lookup, WSL, or resource probe was performed.

V/W/X source-pin compatibility follow-up: V now verifies historical J under `.local-slice-j/build-source` without requiring current root equality; W accepts only the exact Y source delta (three changed shared files plus one added resident lookup test, 12 unchanged); X's `W_FIXED` binds the revised W code. No V worker, W replay, X adoption, real Q, or real model execution has occurred.


## Y後のS/T/U製品経路の修正

Sの実入口 `pins()` は、旧M `m.pins()` と旧cold `cold.pins()` が現在rootのJ15等値を強制するため、新Qに対して停止していた。Rの `verify_historical_reference()` を再利用し、MのJ manifest/ELF pinをRの固定Jとcross-bind、Mの残る全固定原本・旧replay原本・現行tool SHAを検証する。旧M/cold/J/R runner・Q16 source・本番形態pinを変更しない。TのS固定SHAは `8b3cfdd28985c5b4cb92d675160348c80d87f90a5f300e462aca6d1f1e529dde`、UのT固定SHAは `84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1` へ更新。W/Xの外部pin・既存source mapは現行Uを結合するため、そのコードは変更しない。

公開回帰は合成J15 snapshotと異なる現在root、合成ELF/保存trial/M原本で実validatorを通し、旧検証器の拒否、新入口の成功、manifest/ELF cross-bind・歴史source改変/extra・M原本/trial/旧receipt改変拒否を確認する構成。既存の公開実CLI/4 checkpoint/21操作合成回帰を維持。実Q/R/Uは未実施であり、S/O導入→T/Vには別途旧J root照合が残る。真正外部権利・資源回復・実推論・X人間承認・正式品質/性能/配布は未達。全正式gate false、gold0、freeze false、全Issue OPEN。


新current-Q専用導入・受入コードを追加。歴史J15/ELF・旧venv/Nと現Q16を独立検証し、旧監査v5/権利・固定旧O/S/Tを維持。実closure・全RECORD再検査を固定監査SBOMと一致させ、hash-lock offline pip、ABI、venv identity、親子rawを新receiptで拘束する。Vが専用venvと新receiptを参照、W/X固定SHA更新。公開小規模合成検証のみ、実資源回復・実導入/ABI/モデル・実Q/W/X・正式品質性能配布は未達。旧私有原本、固定Q16、本番辞書pin不変。


### Current-Q 承認後ライフサイクル（追加境界）

`tools/product_native_user_lifecycle.py` / `.sh` は、X の受入済み候補 DB を起点とする限定された追補経路。旧 X とその証拠を変更しない。ステップ1は revision 1 から編集または取消（revision 2）、ステップ2は受入済み編集から別承認による取消（revision 3）のみ。任意の再編集・分岐・自動公開は対象外。

- `--inspect --attempt N --step 1 --operation edit --new-definition ...` または `--operation revoke` は X の9外部SHAに X packet/approval/evidence の3外部SHAを加えた12個を要求。ステップ2は `--step 2 --operation revoke` と、先行 lifecycle packet/approval/evidence の追加3外部SHA（計15個）を要求する。後者は同一attemptの完全受入済み編集だけを再検証する。
- inspect は排他的 review ディレクトリへ packet を出すだけ。利用者本人が独立に確認・作成した canonical approval JSON（scope、attempt、step、packet_sha256、prior_evidence_sha256、base_db_sha256、operation、current、history_prefix、new_definition、confirm_local_lifecycle=true）を別経路で取得し、step1 は `approval-vN.json`、step2 は `approval-revoke-vN.json` として `.local-slice-user-lifecycle/` に配置する。プログラムは真正な本人性を認証せず、承認を代行しない。
- `--apply` は同一step/外部SHAに加え `--packet-sha256` と `--approval-sha256` を要求し、操作の再指定を拒否する。元DBと受入済み先行候補を変更せず、新規の排他的コピーだけを操作する。承認直前再照合、履歴prefix、対象行・形態証拠、全非対象行・FTS・schema、完全lookup/history/export、親子rawおよびDB hash chainを検証し、不一致・取消済み起点・旧承認・欠落・timeoutは受入しない。Unicode/FTS正規化の差異も安全側に拒否し得る。
- 公開CIは合成DB/模擬上流・資源・captureの自己試験に加え、テスト専用形態fixtureの初回登録から実Rust CLIの編集・取消・lookup/history/exportの出力と実SQLite checkpointを独立validatorで照合する。本番辞書pin成功、真正X承認、実機性能・権利・評価・配布の証明ではない。独立資源回復・真正利用者承認・全外部証拠が揃うまで実行不可。正式各gate=falseを維持。


### 利用者入力の非LLM分析入口

[PRODUCT_USER_QUERY](PRODUCT_USER_QUERY.md) は固定W/X実験と分離した任意入力の現行Q読み取り専用分析・明示候補選択入口。R build外部SHA、利用者request/baseline/selection SHAと原本を結合し、lexical/hybridと非採用fallback、既存語優先、候補ID制約、意味・項構造・構文unknownを維持する。一般化された採用・編集・取消への接続、実Q/モデル/資源/権利/独立品質/配布は未達。公開fixtureはtest-only形態を使用し、実製品・正式評価を代替しない。


一般入力のresolve→別途承認→専用DB登録→限定編集/取消を、[PRODUCT_USER_QUERY](PRODUCT_USER_QUERY.md) の専用版付き経路で接続する。固定W/X/lifecycleを変更せず、その独立SQL/FTS/CLI validatorを再利用。非LLMで1件の未公開snapshot、step1 edit/revoke・step2 revokeのみ。真正資源・権利・人間承認・実Q/実性能・正式品質/配布は未達。


### G0 runtime・依存・性能契約の実装（2026-12-06）

- `tools/g0_selected_dependency_graph.py` はGitHub mainのCargo/Python公開manifestと固定lock projectionをpinして解析する。Rust 49 nodes/75 edges、Python 35 wheel candidates。target/features/selected closure/link/runtime/SBOMはunknownのまま。
- `tools/verify_g0_runtime_acceptance.py` はrights supplement、依存グラフ、runtime selection、performance contract、resource snapshot、8-gate matrixをfail-closedで検証する。positive/negative 12 tests、evidence validation成功。
- Qwen/Bekkoの実使用選択、tokenizer/embedding/weight identity、DB caller-supplied contract、LLG/community dictionary source hashesとrights boundaryを新規JSONに固定。payloadは未取得・未実行。
- cold20/warm3、240群dev96/test144、paired bootstrap 10,000の性能契約を機械可読化。数値性能予算・正式測定は未承認/0件。
- G0はOPEN/BLOCKED。実archive/実行/再配布0/35、正式独立暗号0、gold_set_count=0、freeze_allowed=false、formal_g0_accepted=false。

### G0 validator remediation and public Python source census (2026-12-06)

- PR #79's local remediation now pins raw and canonical SHA-256 for all ten fixed evidence JSON documents. Strict JSON rejects duplicate keys and NaN/Infinity; canonical pins also reject in-memory mutation and unknown-field insertion. The workflow pins the exact validator, dependency analyzer, import-inventory generator and independent test harness source hashes.
- The independent Git-tree evidence records the complete pinned main tree `e3570bf2991884792cea2e0818e702121c6193b7`: root tree `0e023ec10b521805838957179a24d9f02b72f4f5`, 229 entries, 221 blobs, non-truncated. The full path/mode/type/object-SHA/size listing reconstructs the Git tree root and matches none of the 21 declared Python packaging/dependency-manifest patterns.
- The bounded AST inventory is regenerated from exactly three fixed public Python source files, with 87 import rows. It is not a repository-wide runtime import graph. Python remains 35 wheel candidates, three required historical names missing (`charset_normalizer`, `requests`, `urllib3`), and selected closure/build/native/runtime/SBOM remain unknown.
- Local stdlib verification: inventory 8/8, dependency graph 7/7, runtime validator 42/42, independent semantic/mutation harness 23/23, integrated evidence PASS. These are local results, not GitHub CI evidence. CI run 47608633959 completed with 139 successful steps and 1 intentional skip (NumPy reference install/self-tests; rights gate). CI fetched fixed main commit `e3570bf2991884792cea2e0818e702121c6193b7` and verified all 18 runtime source-file blob/raw-SHA pins from that revision with `git show`; it does not compare changed PR checkout files against historical base pins.
- The five-package public source-linkage supplement retains fixed revisions and artifact metadata for hf-xet, huggingface-hub, safetensors, tokenizers and torch. All 25 declared public source-tree path pins were independently matched to their five exact, non-truncated upstream Git trees. This is source-tree identity only; it does not prove wheel build-source linkage, archive notice inclusion or rights.
- All eight G0 residual gates remain BLOCKED. Archive notice audit, execution and redistribution remain 0/35; formal independent crypto remains 0; formal performance measurements remain 0; gold_set_count=0; freeze_allowed=false; formal_g0_accepted=false. No model/dictionary/wheel/private payload or test144 was accessed.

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
- 実装残差：旧入口を含む配布・実行境界の一貫強制、真正な外部主体/時刻/失効、実DB schema/Tokenizerとの互換、全サービス再起動後の耐久認可・履歴連鎖。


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

The indexed synthetic workbench is repository-source scoped; the read-only stage is not a full mutation distribution. Real dictionary, identity, DB, independent durable recovery and formal quality remain unverified.


### 2026-12-07 — joint synthetic lineage and staged review lifecycle bridge

PR #108 merged at `7174b03bf57bd89bd6685d51d87534ff85b51060`, independent APPROVE 6212185305; PR CI 47681008133/job146181794448 SUCCESS (159 success, one intentional rights skip, 0 failure, new 9/9 in 1.990s); [evidence](evidence/g0-synthetic-joint-lineage-v3-20261207.md). Main push 47681666916 started; success not claimed at authorship. Same fixed projection artifact rows now execute actual pure normalization with a per-ID ordered parent/selected receipt and independent counts; no actual comparison or rights. New stage-to-v4 bridge executes the actual isolated read-only review and actual separate v4 synthetic service workflow with fixed source capture, ordered display parity and separate consent/execute per operation. Final local 12/12 in 73.485s. [Evidence and exact pins](evidence/g0-synthetic-stage-bridge-lifecycle-v1-20261207.md). New hosted CI/review not claimed yet. G0 0/8, formal and freeze flags false, gold_set_count=0; #1/#65/#61 OPEN.

Real existing-dictionary retrieval and production DB are not established. The read-only stage remains read-only; repository-scoped bridge supports bounded disposable mutations, not a complete distributed mutation artifact.

### 2026-12-07 — known-root partial projection, not complete closure

PR #108/#109 merged and main CI SUCCESS (159/160 success respectively; one intentional rights skip each). Fixed Bekko known-root reconstruction now covers 25 reachable metadata nodes including psutil; zero unreachable nodes, missing onnxruntime only; its unknown transitive closure remains unverified. Local 6/6 worker and prime; [fixed evidence](evidence/g0-bekko-known-root-projection-v1-20261207.md). No old fixture change, no full closure or rights/runtime/quality acceptance, G0 0/8 and all formal/freeze flags false. Hosted CI/review for this new change not claimed at authorship.

### 2026-12-07 — operation-bound input and v5 synthetic service boundary

#111 merged at `7a9e6513ce6ddd382a984a61cab34d2a69868abf` after independent APPROVED 6212446538 and PR CI 47685991582 (162 successes, one intentional rights skip); main CI started. Its real two-role metadata preflight binds operation/request/packet/approval and validates external dictionary claim metadata without granting permission. New v5 private indexed derivative + fixed isolated stage and actual disposable custodian connect adoption/edit/revoke/history/lookup to operation-specific #111 G0 denial manifests. Local 11/11 in 210.831s, including actual service crash, ACK loss, duplicate command, journal/FTS tamper and custodian-loss refusal. [Evidence and exact pins](evidence/product-synthetic-operation-boundary-v5-20261207.md). No new hosted CI/review claim at authorship. G0 0/8, all formal/freeze flags false, gold_set_count=0. No production, historical receipt authentication, real dictionary/model, durable recovery, global old-entrypoint enforcement, quality/performance or distribution acceptance. #1/#65/#61 OPEN; criteria unchanged.
