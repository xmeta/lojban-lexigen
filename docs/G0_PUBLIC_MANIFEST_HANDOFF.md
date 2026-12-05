# G0 公開manifest宣言監査と外部証拠の再開手順

Refs #2 #50 #51 #65 #1. 本文は静的調査の補完であり、PR #73の正式査読・統合、外部権利承認、G0受入を代替しない。比較基準は jbotci a331d2de77b4346393243434b4f9cfe40fb16864 と lexigen dcadafa1155cdef3cd6986cd2093162852c888db。作成時はPR #73の旧HEADと分離したPR #74で管理した。現在の両PRの統合実績は末尾と証拠台帳を参照。

## 固定manifest直接宣言の再現

[機械可読台帳](evidence/g0-manifest-census.json) は公開固定Cargo.toml 10件（workspace親、8 root、lexigen比較版）をGit blob照合して生成した。8 rootと比較版の149直接依存宣言は、同一packageの別kind/targetを別行とする。各行の宣言、workspace継承元、feature、optional、target条件をそのまま区別し、解決済みfeature集合とはみなさない。親manifestは継承・patchの根拠であり、workspaceテストpackageを比較root数に算入しない。

| root | normal宣言 | build宣言 | dev宣言 | target付き宣言（内数） |
|---|---:|---:|---:|---:|
| jbotci CLI | 37 | 1 | 4 | 2 |
| jvozba | 6 | 1 | 3 | 0 |
| morphology | 14 | 1 | 1 | 1 |
| dictionary | 7 | 1 | 0 | 0 |
| dictionary-data | 3 | 16 | 0 | 0 |
| embeddings | 19 | 1 | 5 | 2 |
| f2llm-core | 1 | 1 | 0 | 0 |
| f2llm-runtime | 21 | 1 | 1 | 13 |
| lexigen比較版 | 4 | 0 | 0 | 0 |

- CLIの `apps/jbotci/Cargo.toml`（blob 9ac24ed1fe3b2bcf48e8f739c8c32bb2a3be7b91）は通常依存の embeddings で **native-llamaを明示有効化**する。CLIの追加アクセラレータfeatureを無効化するだけではこの直接feature指定は消えない。dictionary-data・CLL・IDE・search等も通常依存。Unix libc / Windows windows-sysは別target宣言。CLIを軽量形態専用実行物と仮定しない。
- jvozbaのdictionary-dataはdevのみ。外部構成辞書を渡す限定ライブラリ候補を先行比較する。ただしmorphologyのnative stacker・bityzba contract_scanner build依存・継承feature・推移依存を残す。辞書dataを避けられるという直接宣言上の根拠であって、実閉包の保証ではない。
- embeddings default=[]でも通常依存の辞書data、CLL、ureq等が残る。native-llamaとMetal/native CPUを別featureとして扱う。f2llm-runtimeのwasm32 WGPUは非optionalで、native Linux/Windows/macOSのoptional WGPUと異なる。f2llm-coreはdevice runtimeを持たない。
- workspace resolver 3、patchにannotate-snippets/llama-cpp-4/llama-cpp-sys-4のローカルpath指定。実際のvendorコード・C/C++リンク・archive・通知の検証は別ゲート。

採否はADR 0002に従う。現行独自実装を基準線とし、jvozba限定libraryを最初の比較候補、CLIを別armとする。直接依存数や既存の保守的lock到達数（434/98等）は費用リスクの構造的指標に限り、起動時間・RAM・実行閉包・リンクSBOM・採用可否を推定しない。#53で規範差分、#54で試作前ADRと比較後の採否を分ける。F2LLM/Bekkoの実測は#55/#56の独立候補。外部採用は必須でない。

### 再現手順

公開固定manifestのみを別ディレクトリの `upstream/` と `comparison/` に置く（台帳のmanifest_git_blobsに正確な相対パス・SHAを記録）。辞書・モデル・vendor実体・private repoは取得不要。

```sh
python -B -S tools/g0_manifest_census.py --self-test
python -B -S tools/g0_manifest_census.py --ledger docs/evidence/g0-manifest-census.json
python -B -S tools/g0_manifest_census.py --ledger docs/evidence/g0-manifest-census.json --sources PUBLIC_MANIFEST_DIRECTORY
```

Python 3.11以上。CIは公開台帳SHA256と構造・負例を検査し、上流へのネットワーク取得をしない。固定原本からの再計算は第三のコマンドで別途実行する。固定台帳だけを docs/evidence/.gitattributes の text eol=lf で保持し、core.autocrlf=true の checkout-index でも同一SHA256を確認する。任意入力のCRLFを正規化して許可することはない。上流manifestは固定Git blobの生バイトを使用する。対象ファイル以外を読む必要はない。未キャッシュの依存を取得したりCargoを起動したりしない。

## G0外部証拠の受け渡し

統合済みの外部証拠台帳を参照し、以下を真正外部証拠の再開手順とする。外部証拠はすべて未承認/未達のまま。受取・検証・独立判定を別に行う。ハッシュ値の一致だけで許諾や真正性を認定しない。

| 条件 | 証拠所有者・提出する固定入力 | 検証と再開 |
|---|---|---|
| 本体 | リポジトリ所有者：対象commit、ライセンス選択、権利範囲、著作権/通知、公開許可 | 対象ファイル・第三者部分を別照合し、LICENSE/NOTICEを別PR・査読。ライセンスの選択代行なし |
| 非公開Rust | 資産所有者：2 repoの正確なcommit、ローカル調査/再利用許可、公開可の範囲 | 許可済み環境でAPI・テスト・依存・検証限界を監査。採用/不採用ADR。無許可で取得しない |
| 辞書・CLL | データ権利担当とcustodian：source ID/版/日付、原本SHA/行数、field別利用・再配布許諾、帰属、PII検査。CLL本文と規範参照は分離 | SOURCES.mdの固定版・既存原本pinを保持。LLG宣言、CLL §1.8、Lensisku宣言と個別snapshot権利を分離。許諾原本を両armに同一条件で渡す。公開には集計のみ |
| モデル | 権利担当と実行者：各revisionのweights/tokenizer/config/LICENSE実SHAと通知、GGUF変換元/版、local useとredistributionの別決定 | 宣言モデルpinと実原本を照合。既存Bekko/F2LLM候補を混同しない。実行・配布は各許可の範囲内 |
| 35 wheel | 実行者と独立権利担当：固定lock/supply/acquireの既存外部SHA、実35件のfilename/SHA/source URL、RECORD/実archive通知/SBOM、個別license_expression/approval_reference/実行可否/再配布可否 | SLICE_SとRELEASE_READINESSの入口を使い、資源回復後に実audit-v5/v2、新outcome SHA、native_runtime_rights_handoff.pyでlocal-only worksheet、真正な外部判断後にnative_runtime_current_q_install.py。35件の未判定を埋めるまで承認なし |
| 選択依存 | 許可済みbuild operator：固定commit/lock/target/features、個別armの権利・実資源 | x86_64-unknown-linux-gnuから隔離wrapper、cargo metadata --locked --offline --format-version 1 --filter-platform x86_64-unknown-linux-gnu と cargo tree --locked --offline -e normal,build --target x86_64-unknown-linux-gnu。devとfeature統合を区別し、archive/通知/実リンクSBOMを別照合。不足なら拒否、自動取得なし |
| 共通snapshot | custodianと独立producer：同一原本SHA/行数/言語、外部権利receipt SHA、両producer revision・投影SHA、stage別除外理由・ID対応・structured/derived/extracted rafsi来歴 | PR #73が統合・main回帰成功後、schema2でraw-importとselected-definitionを別比較。missing/null/empty、undefined/not_selected、未知観測とID和集合を区別。winnerの真正性とPII検査はcustodianが別証明する。現辞書を変更しない |
| 資源 | 許可済みhost operator：新規独立資源回復証拠、固定attempt・既存preflight | build/audit 3221225472 B、native推論 6120513720 Bなど既存gateを維持。歴史的拒否値を現在値としない。実行許可なしにprobe/WSL/モデル起動をしない |

既存35 wheel/241117600 Bの歴史的取得確認は実audit・権利判定の代替ではない。非公開原本や実payloadは今回取得していない。辞書の原本候補宣言34,316定義→31,504埋込語を真正差分や除外件数と扱わない。

## 統合順序と判定

PR #73・#74は独立正式承認（metasquare-jp、review 6201892048 / 6202375609）とxmetaによるsquash merge、main push回帰まで完了した。観測main `330a0a9c219edbe94bb20623849428ace0408cbc`、tree `6f4f183556f928deba48df5017c10f7b3df020f1`。#73 main CI 47504891314 135/135、#74 main CI 47509900336 7/7・47509900319 135/135成功。詳細は[外部証拠台帳](evidence/g0-admission-blockers.json)。これはPR統合の実績であり、真正外部証拠・正式G0/v0.1受入は未達。#2/#50/#51の各複合受入チェックは未達のまま、#65/#1はOPEN/BLOCKED。ロードマップとIssueベースのマイルストーンを維持し、正式v0.1品質基準、gold0、freeze=false、正式gate=falseを変更しない。
