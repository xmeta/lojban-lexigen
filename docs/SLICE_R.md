# スライスR — 固定Q製品build・限定検索計測の実行入口

状態: 部分実装。実build、実製品計測は未実施。スライスQのRust統合成果と旧Jの物理再現証拠を混同しない。

## 1. 独立資源回復後の製品build

`native_product_build.py` / `.sh` は明示実行のWindows host admissionと専用Linux network namespaceを結合する。新規 `.local-slice-r/native-product-build-v1` 以外へ出力しない。新Q sourceはmain commit `3b3bdb5b27ec34d0ee71f11e508e8b9b5f78c71a` / tree `67a80bca1ac04fb1c335d4c79fac314f105e466b` の16ファイルを `tools/native_product_q_source.sha256`（manifest SHA256 `4a03adc6267b30e37478c4fb87ed2ef702af1759407337e28adcdfacd6ae4946`）で固定し、現在のpublic checkoutから排他的なR stagingへ複製する。旧Q staging `.local-slice-q` は歴史的原本として保持し、読み書き・再利用しない。旧Jの15 source/manifest（SHA256 `797d9ebcdcf1da80c92790831629cad82e76447a9f13d2150c355b92c9b2f6ed`）とELF（SHA256 `5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726`）は `.local-slice-j/build-source` と `.local-slice-j/linux-target/debug/lexigen` から別々に検証し、現在のrootを旧J sourceと一致させない。既存J cargo registryから上限1 GiB/50,000 entriesの独立cacheを構成する。symlink/hardlink・安全でないpath、未知のCargo ancestor configを拒否する。

host CPU≤50%・RAM≥3 GiB・GPU観測・disk≥4 GiB、WSL CPU≤50%・RAM≥3 GiB・初期disk≥4 GiBとbuild直前disk≥3 GiBを要求する。`unshare -Urn` による別namespace、loのみ、IPv4/非loopback利用可能IPv6 routeなし。固定native toolchainの直接binary、環境変数の明示、`cargo build --locked --offline --jobs 1 --bin lexigen` とtimeout。自動再試行・fetch・既存cacheへの書き込みなし。成功条件はhost/child receipt、source before/after、build log、native Linux x86_64 ELFのSHA結合。現実の資源・cache容量・toolchain互換は未確認。資源gateはadmission時点の測定で、プロセス全体の強制資源quotaではない。WSLの全interop経路の遮断や独立した依存供給真正性は主張しない。

`verify_completed_build(expected_sha256)` は外部保持の成功host receipt SHAを必須とし、成功receiptと参照原本を再検証する読み取り専用API。新しいELFは旧J ELFではない。buildのみであり、fmt/clippy/試験は別CI、正式品質・性能/配布は別受入条件。

実行入口は `python -B tools/native_product_build.py --run`。成功時の `evidence.json` とその外部固定SHAを後続へ渡す。現状は実行しない。新Q manifestは16 sourceのSHA256をpath昇順・`SHA256  relative/path`・LFで固定し、build前後に現在のcheckoutを検証してから排他的なR stagingへコピーする。旧Jは `.local-slice-j/build-source` と旧ELFを別snapshotとして検証し、main rootの変更済み `src/main.rs` / `src/store.rs` / `tests/cli.rs` を旧Jに流用しない。`native_product_lookup_measure.py` も旧cold runnerのroot一致検査を呼ばず、旧J snapshot・ELF・他の固定参照原本・過去receiptを個別検証する。新manifest/コードはCIでのみ検査し、実build/lookupは資源回復まで行わない。

## 2. 製品lookupの限定計測

新Q ELFを使う計測の入口は外部固定build成功receiptを必要とする。固定実辞書15,685語義の非破壊backupと既露出queryを使用し、旧Jの固定参照結果および新Q単発/常駐の候補・来歴・承認根拠の一致を条件にする。正式評価用のtest144を生成/閲覧しない。coldの独立process起動とresident processの要求応答時間は別集計し、OS page cache未制御、単一query、モデル/融合/正式全query warmとは区別する。実行の拒否・欠測を0または成功としない。

実行入口は `python -B tools/native_product_lookup_measure.py --run --build-evidence-sha256 <独立に固定した成功SHA>`（プレースホルダを実SHAへ置換）。限定cold 20独立process、resident 1 processの初回＋3反復、p50/p95（nearest-rank）、Linux VmHWM観測値と欠測を保存する。VmHWMは観測時点のhigh-waterであり、終了前に取得できなければnull、最終peak RAMの保証ではない。正式段階時間、全test warm、GPU/モデル併用は未測定。新規出力 `.local-slice-r/native-product-lookup-v1` のみ。今は実行しない。

childの24応答rawと24試行receiptを排他的に保存し、親はshellの独立parent namespace表示、個別receipt、raw SHA、固定J stdout/語義参照、Q resident JSONの意味的同値、census、集計を再検証する。backupは親でもimmutable readonly件数15,685・quick_check・前後SHAを照合する。SQLite backup全論理内容の独立比較ではない。raw/DBはローカル非公開、POSIX 0600指定がNTFS/DrvFSで同等ACLになることは未証明。成功build/計測の合成試験はそれぞれ4/4・5/5（prime Windows再実行1.239秒・1.696秒）、shell構文検査は担当側成功。合成測定receiptは歴史的cold oracleのみmock、15,685件の合成SQLiteは実count/quick_check、1件削除と再hashも拒否。実機成功とは区別する。

## 3. 実行順と受入境界

Pで記録された資源拒否直後の再実行は行わない。別の独立した資源回復機会に明示的に資源gateを満たしてから、次の順を採用する。既存出力を上書き・削除しない。成功証拠のSHAは受領後の入力から事後的に作った期待値で置換しない。

1. 新Q source pinと旧J pinを維持して専用offline buildを実行、真正な成功host receipt SHAを固定する。
2. 固定成功receiptを前提とする新Q lookup測定を実施し、別の新規出力へrawと欠測/拒否理由を記録する。
3. 実wheel監査/RECORD/通知を別の許可された資源回復機会に実行し、外部権利receiptを確認して隔離導入/ABIへ進む。Qwen3-0.6B CPU FP32必要RAM 6,120,513,720 Bは緩和しない。
4. 正式品質と全登録armの同一条件実測は独立管理者/専門家の真正な提出、事前登録、固定testを前提とする。cold20/warm全query3反復・段階時間・RAM/VRAM・索引/容量/build/update・品質制約付きParetoは未達。

未判定権利35件、gold0、freeze_allowed=false、正式品質/性能gate false、全Issue OPENを維持。公開CI合成試験、旧J実測、限定Q検索を正式v0.1の合格証拠としない。新規実行原本・ELF・辞書・wheel・私有観測は非公開。


## Downstream compatibility after Y

The V/W/X compatibility follow-up updates V to validate historical J under its immutable `.local-slice-j/build-source` snapshot, W to accept only the exact Y three-file shared-source delta plus the one resident lookup test addition, and X's fixed W hash. These changes do not produce a new Q ELF, R lookup receipt, V worker result, W decision replay, or X adoption. Those stages remain blocked by resource and rights gates.
