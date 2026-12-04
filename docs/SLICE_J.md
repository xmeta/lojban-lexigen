# スライスJ — 管理者集計・開発証拠・隔離再現

対象: #1〜#9の部分実装。正式受入基準は変更しない。固定testの個票・query・goldは生成も閲覧もしていない。

## 公開境界と検証

`tools/custodian_aggregate_reference.py` と `tools/custodian_result_builder.py` は管理者側の純粋関数。匿名群単位十分統計を全arm・6層・各24群に照合し、群ごとのeligibility固定SHA、公開eligibility SHA、manifest、外部overlay SHA、登録armとseedを拘束する。群ID・私有群anchorは公開出力に含めない。10,000回の群bootstrapとpaired bootstrap、欠測・ゼロ分母・未定義区間の拒否を実装。CLIは合成self-testのみで、実test入力を受け付けない。公開validatorと改訂CLIをsubprocessで往復する。独立事前査読で発見した Recall=1 / Hit=0 の不整合は群・公開の双方で拒否し、MRR top-20境界と部分欠測時の必要条件を追加した。資源とoverlayの宣言は原測定や実行の独立証明ではない。補助指標・正式人間評価は未完。

`tools/dev_evaluation.py` は保持済み裁定の記録・評価者宣言・digest・件数・出典/語義・項/文脈の整合を実DBに照合し、祖先も再検証する。`tools/development_evidence_commitment.py` は固定r3と祖先r2/r1/G、露出v5/v6、intake、DB、形態packet/初期裁定の12原本を照合。96群すべて未裁定、形態159件の不足レビュー318・不足裁定159。v6は延べ599、exact 467、normalized 466、exact重複132、normalized重複133。初回commitmentの重複定義解釈を訂正し、原本を変更せずv2へ連鎖した。v1 SHA `4af97986a7fb25c91434f147aae1d15e42687ebe97cbb6d628b116a5c5e5f56f`、v2 SHA `30c997edfe356eee029f2fe702b0dd15748b33f3969cad4f6de9cc4e2156e02c`。v2生成には固定v1原本が必要。これはr3+v6の開発証拠であってr4のcommitmentでも正式事前登録でもない。外部の独立保管者による確認は未達。

Rustのdev入力はbounded readと通常ファイル制約を追加。完全一致の既存語があるのにモデルが非一致既存語を選択した場合は保留する。compose両経路の既存候補出力に未承認・意味/項/構文unknownを明示した。

## 最新ソース隔離実行（2026-12-04）

初回開始はCPU 76.4%で拒否し、新規領域へのビルドを安全条件確認後に実行。開始時CPU38.2%、空きRAM 5171056640 B、空きdisk 16653377536 B、GPU空き4097/8192 MiB。Rust/Cargo 1.97.1、固定Iキャッシュのコピー、15ソースのSHA前後一致、CARGO_NET_OFFLINE=true、独立network namespace、loのみ、IPv4経路0。fmt/Clippy成功、Rust単体21/21、統合1/1。native debug ELF。

- source manifest SHA: `797d9ebcdcf1da80c92790831629cad82e76447a9f13d2150c355b92c9b2f6ed`
- build log SHA: `56bc7f610583042a3402d42679cd21eb62fc9d982d38b9c681b52453c5fa5c60`
- ELF SHA: `5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726`
- E2E SHA: `17f24569a53472dc87e732ce6f2d394caeb3b7bad0c215a921bd1891860fc8ed`
- dev r4 SHA: `a097c35e079fe8e82bff1234a9eee5d49619446bdefe595cd83da0c2075118eb`

21 baseline + 29追加チェック成功（追加には6 Python test-suite subprocessを含む）。開始時RAM4349165568 B、CPU42.2%、disk16083427328 B、GPU空き4068/8192 MiB。実辞書15685語義、dev96群1884候補（層別314/307/320/320/320/303）、全96 ambiguous、採用0、正式gold0、正式指標null。既存露出の文脈6例、保存済みa8m/a25m vectorでhybrid、2〜6成分342候補・各成分数の先頭逆分解5/5、明示承認・編集・取消・履歴・完全一致再検索、両compose既存優先、非通常/過大dev入力拒否、公開集計生成・改訂を確認。dev lexical debug p50 0.121754716秒 / p95 0.145027005秒（96件、正式cold/warmでない）。新規モデル推論や独立Node構文/形態比較は未実行。外部LLM API呼出なし。全機能offline受入とは区別する。

## 再現と残件

公開合成試験はCIを参照。`python tools/custodian_result_builder.py --self-test`、`python tools/custodian_aggregate_reference.py --self-test`、`python tools/development_evidence_commitment.py --self-test`。実開発証拠生成には固定ローカル原本とv1が必要。実データは公開しない。`tools/offline_slice_j_build.sh` と `tools/offline_slice_j_run.sh` はWSL内で既存Iキャッシュと固定ローカル資産を利用、新規領域のみ使用する。各スクリプトの引数契約を参照。既存出力を上書きしない。

独立保管者は非公開test144群、群別母数anchor、公開manifest/arm/overlay、集計生成結果と改訂証拠を保持する。専門能力・独立性・盲検性確認済み人間2名以上による裁定、辞書・モデルの利用/再配布許諾、意味的漏洩監査が必要。正式品質測定、全機能offline、cold20/warm性能、Paretoとreleaseは未達。1.7Bの240秒timeout、4B未取得、cold8/20欠測は変更しない。全正式ゲート・freezeはfalse。
