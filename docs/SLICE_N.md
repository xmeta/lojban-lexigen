# スライスN — 性能計測入口、保存実測照合、native依存準備

部分実装。M統合済みmain `1e83d8caa59e6fe3ee27f67ab7e6c00ef4d4a90f` を起点。Rust変更なし、J source15/15と固定Linux ELFを保持。正式240群/専門家/許諾/全機能offline/正式品質・性能・releaseは未達。test144未生成・未閲覧、gold0、freeze/quality/performance gate false。

## Native lexical cold smoke

既存露出1query、固定実辞書15,685語義のbackup、固定J debug ELF、20個の独立プロセス、OS page cacheを消去しない。タイミングはlookup CLI起動/検索/JSON出力終了まで、候補照合と原本SHA検査は区間外。RSSはLinux RUSAGE_CHILDRENの子プロセス最大rss（KiB→bytes）。resident warm、段階時間、モデルload/embedding、正式全testは未測定。

v1実測4件（0.531416/0.693298/0.729205/0.577024秒、RSS37,539,840/37,425,152/37,351,424/37,195,776 B）。第5試行前CPU70.0%で停止、集計null、証拠SHA `829b7aa356831d2e42ea360ddf1b5fc7a56e3a657076c449587e26d4acff7eeb`。v1の4 receiptが同じ20候補・stdout SHAを持つ。旧v1ソースと未実行v2ソースを独立保存。

独立事前査読P1: 旧checked_responseは壊れた候補や重複JSONキーを受理し、summaryはboolを許す。v3は厳密JSON、完全envelope、候補Rowの型・重複・provenance key・実DB行一致、v1固定stdout SHA、各receiptの有限正時間・正整数RSS・件数・namespace/route probe・資源・admission/source SHA、全20有効試行と非null集計を必須化。旧原本pin8とJ source15、v1 receipt4を確認。self-test3/3、独立追加receipt負例9/9拒否。独立再査読P0/P1なし。

v3新規一回入場判定CPU74.9%、RAM2,788,286,464 B（最低3GiB）、disk15,658,524,672 B、GPU4034/8192 MiB使用/14%。起動前拒否、started/completed0、p50/p95/RSS null、追加露出0、原本不変。証拠 `8dc7546871ff2619da5cdefd84d335b566832a56b2116c1d498625de243a1979`、runner `7ed63bec7e7f358157e7b9fe168b435330caa203ab7eb40f6565b9a6be3b8023`、shell `b2e00b207a2742fa35622e3def588c30f9c2db71b1d1d0b7a484806269711b8a`。修正版の正常実行完遂は未実証。旧Windows cold8/20、v1 4/20、v3 0/20を合算しない。資源条件を緩和/連続再試行しない。

## 保存実測の比較契約

`performance_reference_inventory.py` は固定10原本を前後SHA照合（G比較2、索引2、H cold、E 0.6/1.7、N v1/v3、M replay）。同一3入力・batch1・384次元・FP32・CPU2 thread・固定tokenizer/モデル/索引/コーパス/来歴を照合。保存OV raw 12行（初回3＋warm9）から両モデルのwarm各stageのp50/p95を再計算、保存値と一致。ORT rawは当時保存していないのでwarm集計9件を固定原本として利用するのみ。各索引73,437,184 B、15,685語義、現行ファイルSHA一致。ONNX/IR/tokenizerの実在と固定サイズを照合（今回モデル全hash再計算なし）。以前の数値一致/ライセンスの限界はGを参照。

| 保存済みwarm embedding限定 | a8m ORT | a8m OV | a25m ORT | a25m OV |
|---|---:|---:|---:|---:|
| n | 9 | 9 | 9 | 9 |
| p50 ms | 2.967 | 3.991 | 8.552 | 10.742 |
| p95 ms | 3.737 | 5.328 | 8.906 | 11.793 |
| load s (単回) | 2.053 | 6.003 | 2.654 | 2.493 |
| sampled RSS B | 292593664 | 255111168 | 369451008 | 414707712 |

歴史的Windows同一process ORT→OV。OV RSSは先行ORTの影響を受け得る。warmはembeddingのみで検索/融合なし、cold独立起動0、GPU backend使用0の記録はシステムVRAMピーク測定ではない。Dのbuild/update実測は別スコープ（新規測定なし）。保存0.6B実worker metricsはM validatorで確認、1.7B timeout240秒、4B未取得、E5/Granite/Harrier未測定を維持。正式候補除外・採用決定なし。実行証拠SHA `912ba336e2b0e0a4d544fd65bca590abdc34da89620b9c4f7214dad92757174f`、runner `0c165a38ea79f0ccf3ed4cbdb0144ccc40c2e58fb046c7b095bc883ab1cb55d9`、self-test1/1。新規モデル推論/正式性能/品質Paretoではない。

## native依存・リリース

既存MのQwen 0.6B CPU FP32を対象に、固定Linux x86_64 CPython3.12 wheelhouseの準備判定を追加。詳細はRELEASE_READINESS。実wheelhouse/lock未準備、完全metadata依存閉包・venv install・実import ABI・実native推論は未証明。正式権利・配布は別判断。独立形態/構文0/6・0/7を維持。
