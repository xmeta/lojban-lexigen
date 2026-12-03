# スライスD: 永続索引・制約付き意味推論（部分実装）
2026-12-04 JST。PR #16 merge 43577bc29747b51c0338589e0709cd60103669d6 を基点。PROJECT_GOAL / EVALUATION_PROTOCOL の条件を変更しない。

## 実装
- Python ORT builder tools/sqlite_vectors.py と Rust read-only exact FP32 SQLite sidecar。384次元、語義キー・行/語義本文/ベクトルSHA・全コーパス/来歴/索引SHA・モデル/runtimeプロファイルを照合。全件ストリーミング、候補上限20（構成語24）、8MiBのsidecar SQLite cache設定、100万行/各フィールド256KiBの明示的上限。旧JSON経路は互換用（4096件制限は残る）。総RSSのハード上限ではない。破損時fail closed。SHAは来歴/整合性の照合でありモデル推論の真正性証明ではない。
- 増分は同じモデルprofile・語義キー・本文hashの既存ベクトルを再利用、変更だけ推論。全ファイルを別tempへ書き、検証後原子的置換。承認/編集/取消/出典変更時の旧索引は拒否。明示 --rebuild で再構築。辞書と索引の同時コミットではない。
- semantic.rs: exact優先、lexical/dense/RRF候補、gismu限定候補、ハッシュで束縛したallowlist選択。非LLMまたは不正/欠測モデルは候補提示/保留。新語は固定辞書による2–6成分形態生成のみ、既存完全一致時は造語を抑止。関係・項対応・例文は未検証提案、出力スキーマ/ID/件数/型を検査。モデルから承認操作を呼ばない。承認は既存approve-multi --approve。choiceモードは候補選択のみで項/例文は空、実用的項合成は未完。
- 既存DB読み取り時の即時書込ロックを回避。評価契約で正規化同一query・sense IDの別group再使用を拒否。意味的独立性の人手確認は別。

## 実機観測（正式評価ではない）
Ryzen 7 3700X 8c16t、RTX2070 SUPER 8192MiB (観測時4634MiB使用中)、物理RAM34282315776 bytes、Windows、Python3.13.12、ORT1.24.3/numpy2.3.5/tokenizers0.22.2、CPU2 threads/inter1、batch1、max512。GPU利用中のためCPUを選択。GPU全体ピーク/電力/隔離通信監査は未測定。
コーパス15685行、SHA 37cbafde9f04d09d2e37700887d3de5da88baadd630f19c21b616f3baf6fb13b、来歴SHA 47fb26aff341652b111ff827927a6a5519e50b9b774e3c6fcaa9c321e2b67994。

| ORT model | encode count | build s | encode p50/p95 ms | load s | sampled RSS bytes | initial index bytes |
|---|---:|---:|---:|---:|---:|---:|
| a8m |15685|121.6228|6.42 / 11.80|2.059|313286656|73437184|
| a25m |15685|321.3839|18.46 / 32.74|2.491|391925760|73437184|

a8m token/inference/pool総秒 3.90/102.36/3.29、a25m 3.74/304.32/3.08。索引hash a8m 562bc667c8118aa0047568dd80ea3c9800a0fc9a92ec724b1c46dc2130e8c00a / a25m 1d9ada1cd07c0bb9b9b38d259c8080c99a84601dfb929dad14bc6ed5dfaf033d。初期4KiB page。16KiB pageでa8mコピーの再配置 31014912 bytes、再推論0、再利用15685、5.22383s、RSS91377664。実DBコピーで承認追加1/再利用15685/15686行/5.824327s、編集1/再利用15685/15686行/5.709788s、取消0/再利用15685/15685行/3.695138s。各操作でstale拒否、検索/取消後の不存在確認。BLOB破損で検索/増分拒否。破損後の全件再構築実測は未実施。原DBは変更せず。RSSは20ms観測で真のピーク保証なし。

探索的同一1query×3（goldなし、release CLI、model warm/CLI別process、OS cache未制御、最初の4KiB索引）:
| model | model load s | lexical CLI p50/p95 ms | validated dense scan p50/p95 ms | RRF p50/p95 ms | hybrid+embedding p50/p95 ms |
|---|---:|---:|---:|---:|---:|
|a8m|3.8725|48.11/55.12|202.08/208.73|0.121/0.128|295.51/305.72|
|a25m|2.9580|38.93/41.16|194.39/2391.19|0.091/0.115|281.10/2483.17|

a8m token/inference/pool p50 0.194/3.243/0.233ms、a25m 0.142/7.484/0.210ms。全stage p50/p95をbenchmark_local.pyで出力。hybrid+embeddingはCLIとencode stagesの和（モデルload・artifact書出時間別、完全なE2Eではない）。p95はn=3の最大値、外れ値を除外しない。正式cold20回/warm固定test×3、RAM/VRAM、gold/品質制約付きPareto未評価。

## ローカルLLM
公式 Qwen/Qwen3-{0.6B,1.7B,4B} の固定revision・ファイルサイズ・SHA256またはGit blob identityをtools/local_semantic.pyに記録。Apache-2.0表示、取得時LICENSE照合。0.6B実取得8ファイル、weight 1503300328 bytes、SHA f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b。1.7B/4B未取得・未実行。FP32 CPU、4 threads、torch2.11.0+cu128 / transformers5.8.0。
- free形式: 2217 input/158 output tokens、load34.51s/生成83.15s/total119.81s、RSS5333774336 bytes、JSON不正、保守的fallback。
- schema形式: lm-format-enforcer0.11.3とTransformers5.8.0のimport非互換、推論前失敗。49.83sを推論時間に数えない。
- choice形式: 2094 input/3 output tokens、load20.178s/tokenize2.389s/generation24.472s/worker total49.043s、RSS3155152896 bytes、CPU backend VRAM0。hybridでexisting_candidateを返し、ID制約検証成功。意味/項/構文はunknown。1回・異なるprompt/出力制約なので品質や速度の優劣を断定しない。
- モデル取得だけ通信、推論はoffline flags/local_files_only/safetensors/remote code無効。OS通信遮断実証未実施。外部推論API未使用。モデル配布・他モデルのライセンス確認/取得は残る。

## 再現（準備済み許諾ローカルファイルを使用）
```
cargo build --release --locked --offline
python tools/sqlite_vectors.py --db .local-slice-c-dictionary/store.sqlite --index .local-slice-d/full-a8m.vectors.sqlite --model a8m
python tools/sqlite_vectors.py --db .local-slice-c-dictionary/store.sqlite --index .local-slice-d/full-a25m.vectors.sqlite --model a25m
python tools/benchmark_local.py --db .local-slice-c-dictionary/store.sqlite --index .local-slice-d/full-a8m.vectors.sqlite --model a8m --queries .local-slice-d/query-ja.json
python tools/local_semantic.py prepare --model 0.6b
```
query-ja.json は探索用UTF-8 JSON文字列配列。既存bekko_reference.pyでquery artifactを生成し、local_semantic.py run --model 0.6b --format choice --release --db ... --index ... --query-embedding ... --query ... --output ... 。--model none で非LLM経路。hintは任意。詳細 --help。出力は .local-* の未存在パス。許諾のない原本、DB、重み、個別候補/ユーザー入力をコミットしない。

## 独立査読修正
初回査読のP1二件を修正: Requestを公開構築/deserialize不可としanalyze時にschema/query/hints/候補ID/上限/種別/実DB行を再照合、偽行回帰。索引再構築は既存宛先のschemaと固定モデル来歴を確認し、別DB・同一ファイルalias・宛先変更を拒否。新規はatomic no-clobber hardlink。vector破損のみなら再構築可、metadata/schema破損で認識不能な場合は別パスに再構築（元ファイルを保持）。同時に同一宛先を変更する運用は未対応。Rust14単体+1 CLI、Python3+6、fmt/clippy成功。

## 独立形態/評価の残件
xmeta/lojban_peg_rs 固定commit e231dc1f394eaa3a4014c81175c149b4d945a355、Cargo.toml MIT表記、v1.1.0、lojban-parse --stdin lujvo/gismu/brivla/lojban_text（OK/FAIL/LIMIT）、LojbanParser::parse。独立API候補、LICENSEファイル確認できず・非公開ソースの利用許諾未確定、未取得/未実行。別候補 npm lojban@2.0.48 metadata ISC / dist.integrity sha512-NxH1Vl6xI6pBi1BNQ7KdygWQE58HqJcKC77+lbQfj+zNugHl9qPeJ+6wc5KzhNSfoY5EBEoNps1cvrcqe0eLCw==、peggy/ramda依存。--ignore-scriptsでローカル取得、lock SHA 2f9ec75c83c28787e75fcd7db2ab63329052fa58d2a77c22ec8c47402c475766。LICENSE同梱なし・Node>=25要求に対し実機24.19.0（unsupported）。探索的xulujvo実行で2/3/4/5/6成分の合成root prefix 5群の生成候補6/12/36/108/216件、計378/378受理。全形態・独立gold・過剰除外監査ではなく、互換性/配布条件未確定。再現 tools/check_external_morphology.py。パッケージ/lockは非公開のまま。OpenVINO未導入。240群の実データ、事前登録、二名の適格人間盲検評価、全受入、クリーン隔離実証、リリース未完。AI査読を意味評価に代用しない。
