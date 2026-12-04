# スライスI：公開評価契約・最新ソース通信隔離再現

## 範囲
親 #1、関連 #2〜#9。PROJECT_GOAL.md と EVALUATION_PROTOCOL.md の受入基準・分割・正式freeze条件を変更しない。固定test144の生成、閲覧、採点を行っていない。全Issue未完了。

## 実装
- 公開集計schema 2: 6層×24 test群、群/問/候補/項別分母、全arm共通eligibility commitment、既存/新語の項分離、誤採用・適切回答・適切保留/言い換え、欠測、公開候補形態/未知rafsi、資源量、overlay完全一致の診断。外部保持されたmanifest・開発・露出・eligibility SHAを照合する。未測定補助指標はnull。schema 1は旧構造検査のみ。
- 公開集計改訂CLIは新規出力限定、外部previous SHA、全祖先、同一事前登録・eligibility、理由を要求。根拠そのものの真偽や保管者本人性は認証しない。
- grouped_metric_reference.py: query加重の比率、群bootstrap 10000回、同一群・eligible分母でのpaired Recall@5、独立二値単位のWilson。欠測/0分母/未定義再標本はnull、seed固定、群ID順固定。percentile区間が点推定を含むとは限らない。群の独立性・指標定義・実際の再標本原本は未検証。Python runtimeも事前登録する。
- dev裁定は祖先連鎖全体、既存評価者宣言の不変性、NFKC casefold別名重複、裁定者分離、項順序、重複候補、露出単調性、文脈候補集合・timingを検査。外部アンカー一致の旧提出は拡張露出で再利用可。人間の独立性/能力は証明しない。
- Rust決定ファイルはregular-file/サイズ上限付きreadと不正時保守fallback。候補承認とは分離。

## 実機再現
2026-12-04、WindowsホストWSL Linux、Rust/Cargo 1.97.1。実行前ホスト空きRAM 7610277888 bytes、CPU 54.6%、空きdisk 17497804800 bytes。新規作業域・G cargo cache複製、Cargo.lockとsrc/testsの15ファイルをsnapshotに固定、ビルド前後SHA照合。初期3試行はシェル/route確認の段階で停止（Cargo未実行）。修正後は別targetで成功。
- source manifest SHA256: 3a5ff430d445b7ca6cd66eeb8f16f8ab6069d8bba96c6811d83f1ea895bb1a12
- ELF SHA256: 144e3727239b5196cfc35468aaba4f59f34f15324a9621e94f2868ff70526a06
- rootless network namespace、親子識別子相違、loのみ、IPv4経路0、CARGO_NET_OFFLINE=true、1 job。fmt成功、Rust単体20/20、CLI統合1/1、Clippy -D warnings成功、native debug build成功。キャッシュ準備以前の通信とは区別。
- 新ELF E2E: 旧21チェック＋追加19チェック成功。実辞書backup 15685語義、承認/編集/取消/完全一致再検索、既存保存済みembedding索引、stale/不正決定fallback、不正索引fallback。原本は書換えず、試験承認はfixtureのみ。
- 合成2/3/4/5/6成分候補数 6/12/36/72/216、各先頭候補の独立CLI逆分解一致5/5、未知rootと不正表面形の負例。生成結果は未承認・意味unknown。外部LLM呼出0、新規モデル推論なし。
- dev r3: 96群、6層各16、候補314/307/320/320/320/303=1884、全ambiguous、文脈裁定0、正式gold0。Linux debug lexical p50/p95=0.124966/0.147586秒（n=96、正式cold/warm計測でない）。正式指標null、誤採用0分母undefined。
- E2E evidence SHA256: 79545e56c54c5546aa0c14e708207135258f962c423dcb07ebb6b444f10b97d2
- dev r3 SHA256: 706e978b32f9698395c5b6b6b2cc73ec24b4c0f09ca37441d9ea3ac16364f2c5
- 露出v5: 18原本、592出現、460固有、旧117包含。audit SHA256 f8dc33c38f3b880fafd1602e16a3e929a83795958c640a43e22c603f661170d1、registry SHA256 3160b5118c4680c9797365a3f7682756400bda428c6fafe1e6530117c1ab7b68。意味的漏洩は未確認。
- 独立参照probe: 固定合成形態5正/1負、構文5正/2負の入力準備とself-test 2/2。実行直前CPU86.8%（上限50%）、空きRAM6208339968 bytesで不許可、parser未起動。測定null、意味/項unknown。停止証跡SHA256 836d97288e6882b90db66bdade0c572bc38c7752cfacb133307d77be97a33684。準備した7文も保守的に露出v6に登録、19原本、599出現、467固有（正規化466）、v5包含。v6 audit SHA256 9dd558a46d010fc52f0f6b7d93ecbfea5db5ddb62952c3111ef0d47f8a2abb81、registry SHA256 2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791。正式freeze不可。
- Windowsローカル合成試験: validator11/11、公開改訂CLI1/1、群統計6/6、dev runner4/4、curation4/4。E2E実行後にpercentile区間の妥当な非包含を受理する修正を入れ、validator11/11・改訂1/1・群統計6/6を再実行成功。E2E SHAは当時の証跡であり、この変更後の全面再実行を表さない。
- PR #22 独立査読 P1（review 6183401019）対応: 既存・新語・合計それぞれのeligible/observed/missing項数は対応query数の1〜5倍、成功query数は成功項数以下、失敗項数は失敗query数の5倍以下。queryの順序・役割・省略等により全項成功でもquery失敗はあり得る。部分項判定は欠測のまま、完了rubricのみ観測扱い。項と候補の区間には群bootstrapを要求し、相関のある単位へのWilson適用を拒否。元P1の既存・新語それぞれの負例を実CLIでも拒否し、正常JSONに戻して再受理。修正後validator14/14、公開改訂1/1、群統計6/6、dev4/4、curation4/4。
- 修正済みPython評価経路を新規WSL通信隔離領域で再実行: 29/29合成回帰成功、loのみ、IPv4経路0、親子namespace相違、評価契約・5ソースのSHA前後一致。validator SHA256 1955d1e1a90761b56d9abfcdfbe34d16dd69dac67b64359964188ce2cdf6e739、ログ SHA256 b37ee98c74ffc0028e75dd194108747d8d7186acd5dab37d8c7d12ca85f67be0。Rust15ソース・新ELF・E2E40証跡・dev r3・露出v6の既存SHAも再照合一致。Rust変更なしのため再ビルドや実辞書E2E全面再実行とは区別する。
- 追加の独立参照v2は同一入力・既存v1停止証跡と露出v6固定SHA・新規出力限定。初回資源確認CPU39.9%、空きRAM3772755968 B、起動直前CPU51.1%（上限50%）、空きRAM3960750080 B、空きdisk16653787136 B、GPU使用3977/8192 MiB。parser未起動、欠測維持。停止証跡SHA256 14b3b1fa7fbbe7f7f210e59781750bf859804fcd25a8f631c35d6109d2925a26、旧証跡/露出不変、追加露出0、参照self-test3/3。意味/項はunknown、正式ゲートfalse。

## 再現方法
実データは公開しない。既存ローカル原本と各スライスの固定digestが必要。
1. WSL内で新規 .local-slice-i/build-source に Cargo.toml/Cargo.lock/src/tests をコピーし、そこから相対パスのSHA256一覧を .local-slice-i/source-sha256.txt に生成。既存G cargo cacheは .local-slice-i/cargo-linux-home にコピー。原本を上書きしない。
2. ホストCPU/RAM/disk、GPU状態と競合を確認後、WSLで bash tools/offline_slice_i_build.sh。新規target-v4を要求。旧測定は保持。
3. bash tools/offline_slice_i_run.sh <ELF SHA256> e2e-i-v1 （新規folder名）。native ELF/namespace/源SHAを確認する。出力はローカルのみ。
4. python -B -S tools/public_evaluation_result.py --self-test、python -B -S tools/public_evaluation_workflow.py --self-test、python -B -S tools/grouped_metric_reference.py --self-test。公開集計CLIは --help を参照。合成fixtureのみ。
5. WSLで bash tools/offline_slice_i_public_regression.sh public-regression-v1（既に存在する場合は未使用の番号を指定）。通信隔離内の修正済み公開評価経路を再現。独立参照v2は python -B tools/slice_i_reference.py --attempt v2（既存出力の上書き不可、資源条件を満たす場合のみparser起動）。

## 独立保管者・専門家に必要な次の入力
開発担当に個票を送らない。独立保管者が同じsnapshotとprovenance、評価契約SHA、armの全config/モデル/索引/選定規則、seed、dev96とtest144の独立群・各6層16/24、露出監査を確定し、17フィールドの私有評価レコードを管理する。語義IDと根拠、gold集合、hard negative、反義/項方向、意味関係、項・例文、適切保留、欠測を二名以上の資格確認済み独立盲検評価者が判定し、別裁定者が不一致を記録する。許諾権者の確認と専門家能力・独立性・盲検性の証拠を保管する。
公開側には事前登録manifest（raw SHA）、arm config SHA対応、外部eligibility canonical SHA、集計schema 2、固定overlay fixture同一性の証拠、群再標本の再現証拠、改訂前SHAと祖先、公開許可だけを提供する。個票、query、gold、非公開辞書・索引・モデルは送らない。公開CLIは宣言検証まで。実際の私有採点runner、補助指標、独立overlay anchorと実証、人間/許諾、正式cold20/warm3/性能Pareto、全機能隔離・リリースは未達。cold8/20、1.7B timeout240秒、4B未取得の旧欠測を維持。freeze_allowed=false、formal gold 0、gate false。AI査読は専門評価の代替ではない。
