# スライスO — 固定native runtimeの準備と実辞書fallback

部分実装。N統合main `6324dede1572ebec119bd04f5ab4fbe38d95b7b8` を起点。Rust変更なし、J source15/15と固定Linux ELF保持。正式240群/専門家/許諾/全機能offline/品質・性能・releaseは未達。test144未生成・未閲覧、gold0、freeze/quality/performance gate false。

## 実隔離bootstrapとfallback

CPython3.12.3 x86_64/glibc2.39、固定OS Python SHA `6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410`、OS pip24 wheel SHA `e995a37590643450898cfa5bd5113831a547506cd545c335a409339d0c1e87ab`（1,756,974 B）。専用venv、pipのみ、pip check、unshare -Urn、loのみ・非loopback経路0。システムPythonを変更しない。v1実証 `acac455c4587b4785e011cd0303fb750645c9431a4d9684c9614a52be9da00c9`。

独立事前査読でv1の不完全な成功receipt受理を指摘、v2で厳密envelope・admission/source/原本SHA・型・資源・network・終了判定を追加。v2実行は固定露出1query・実辞書15,685語義backup・固定J ELF、既存保存a8m embeddingを使用。第三者依存なし。ホストCPU35.3%、利用可能RAM8,352,641,024 B、WSL CPU1.378%、RAM4,782,428,160 B（各check前も判定）。5経路は各12候補:

| 経路 | 状態 | CLI end-to-end s |
|---|---|---:|
| lexical | not_requested | 3.001 |
| saved hybrid | not_requested | 10.016 |
| missing 4B | model_unavailable_or_failed | 5.167 |
| missing 0.6B runtime | insufficient_memory_or_unmeasured | 4.400 |
| invalid index | retrieval_failed_non_llm_fallback | 5.321 |

v2子は成功exit0、Windows側はLinux errnoをWindows定数と比較し拒否。失敗原本 `fd7265ba954e398caf52416f75b18a54785a9c64454405a3b5fb5c0dbb21460d`、子 `712f6eec45dc8e68e8f0f17970a5b0ea56236cf7cbc2f766ae4a16c7e1b1d738`、admission `9be2fbcecb3a21058614d6a1788775b1416abcfd010ad984508a80bf3e6eb02f`。v3はLinux 99/101/113明示、Windows errno拒否、固定v2原本/子/admission/source/backup/interpreter照合。保存済みreceipt監査成功 `fbaa0adc4b6545c9051ae7d61ce2067a0593422c1245850ec68f4b323ee25524`。新規v3 CLI実行ではなく歴史的子結果の厳密監査。旧host失敗は変更しない。新規embedding/モデル推論なし、意味・項・構文unknown、未承認、正式性能ではない。

## 実供給と閉包

対象は固定CPU torch2.11.0+cpu、transformers5.8.0、psutil、safetensors。Nの24候補名だけでは不十分。v1閉包の保守的構文subsetからv2へ、固定OS pip wheelのpackaging/pyparsingのみをin-memory loaderで利用し、PEP508 marker/version/extraと到達可能集合を検証。候補wheelはimportしない。schema2は完全filename/size/SHA/target/roots固定。合成検証は実閉包・ABIを意味しない。

公開供給調査は外部LLM API利用ではなく事前準備の限定HTTP通信。v1: 57 metadata requests、1,742,592 B、28 wheel候補、torch CDN URL拒否（旧証拠 `5ed78e7f5c690f008e32678e94d56ccbfa37d1c0d2283c352deb873202e3f956`）。v2: 28再利用、7追加、15 requests/636,047 B、到達35、問題0、宣言サイズ241,117,600 B、wheel本体0 B。公開sidecarの宣言と実ファイルの検証は別。v2は厳密host receipt SHAとWSL資源を追加。証拠 `93f6df2e6fc98e13df7344ab763e997db77b35a24217b561e02504623add226a`。

固定torch CPU wheelは `torch-2.11.0+cpu-cp312-cp312-manylinux_2_28_x86_64.whl` 190,312,281 B、SHA `f82e2ae20c1545bb03997d1cc3143d94e14b800038669ee1aca45808a9acc338`、公式indexのsidecar SHA照合済み。実取得は35/35、241,117,600 B、全再hash/census一致、再取得0。Windows初回preflightのidentityエラーはネットワーク開始前、Linux側同一性検査を維持して修正。実取得host CPU38%、RAM5,884,067,840 B、WSL CPU11.74%、RAM3,938,365,440 B。実lock SHA `22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab`、取得証拠 `b69f59f73b3692aafe43a76ce6c957dedccb1e33964ee47f292fc410206e61db`、実closure v2拒否 `1e01259e7cc5af54ad7697d69dc6e2b78550eb200ddbc5f690adf01a8242ce4f`。取得成功と完全静的閉包は別。

v2実拒否の原因は固定setuptools80.10.2 wheel内のvendored distribution 12件。v3は固定wheel全SHA/size/name/versionと24個のexact nested METADATA/WHEELパスに限り許容し、root-level foreign dist-info、未知nested、異なるhash、欠落を拒否。v3 runner SHA `cb7bbb27df2dffed465116985ebf0fa7a61114e8f8282c880386e1d5d3e7d1fc`。実v3はhost CPU32.3%/RAM4,046,667,776 B、WSL CPU7.49%/RAM2,931,359,744 Bで3GiB未満のため起動前拒否。失敗証拠 `78d577eefaf04ed69567dc9774b0ccdd63ac78c3cd4f81fcc570dfc5df88e6b2`。実閉包・実アーカイブlicense/NOTICE inventory未完。再試行なし、取得済みwheelとlockを保持。合成2/2・独立portable合成2/2。

## 導入入口と次のゲート

`native_runtime_install.py/.sh` は専用unshare、固定OS Python/pip、厳密admission・外部lock SHA・外部local-execution-rights SHA、v3閉包、全wheel RECORD/hash/size/census、ディスク余裕、exclusive venv、`pip --no-index --require-hashes --only-binary=:all: --no-deps`、pip check、CPU tensor/safetensors roundtrip/Qwen class import、runtime package censusとvenv tree hashを要求。別modeの推論は固定install evidence SHA、同じvenv再検証、M 0.6B CPU FP32入口、host/WSL最低6,120,513,720 B、独立namespaceと原本・metrics照合。導入・ABI・新規推論は実行未達。権利receiptは外部判断の固定証拠であり、実装自体は許諾判断しない。配布権は別。sparse receiptを成功としない共通validatorを追加。

Nのnative lexical cold v3にもLinux errnoをWindows定数で照合する問題が残る。新規v4では明示Linux errno、namespaceの厳密形式、各子WSL CPU/RAM/disk receiptを追加。v1/v3実証SHAと旧ソースを固定し、別出力先のみ。Windows/WSL self-test各3/3、実v4未実行（WSL RAM不足の実観測後、連続試行しない）。過去4/20・0/20・Windows8/20を合算しない。

旧v1/v2 bootstrap・供給・closureは証拠/依存契約保存のため保持し、現行導入判断に単独利用しない。CIは公開合成fixtureのみ（OS固有pip wheelや非公開資産を必要とする実local self-testは別）。35 wheel/lock/実辞書/モデル/venv/raw evidenceはローカル限定でcommitしない。正式cold/warm、品質Pareto、全機能offline、独立形態/構文、許諾は引き続き未達。
