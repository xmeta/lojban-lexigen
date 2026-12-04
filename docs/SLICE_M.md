# スライスM — native意味推論入口と実辞書再生、依存監査

部分実装。J/K/Lの成功原本を保持。Rustソース不変、J source manifest 15/15、ELF固定SHA `5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726`。固定testは開発側で未生成・未閲覧。正式gold0、freeze/正式品質/全機能offline/release gate false。

## 意味workerとnative入口

厳密JSON（非有限数、指数overflow、過剰深さ、巨大整数、Unicode scalar、重複キー、8MiB上限）、Rust要求v1 SHA、出力先の非破壊性、モデル依存import前のRAM判定。異常な応答から最新非LLM baselineへ戻る。worker metricsの完全フィールド、モデルrevision/固定artifact、runtime、threads/seed/format、token上限、時間和、RAM/VRAM型を検査。metrics宣言は真正性/意味の証明ではない。

独立事前査読P1（各段階100秒・全体0秒・token上限超過等の成功受理）を修正。native側で同validatorを共用し、子証拠の整合とpin、ldd前ELF確認、起動試行と有効結果取得を分離。外側timeoutを追加、内側の235+5秒とworker180秒を維持。実native timeout停止の確認は未完。独立再査読P0/P1なし。local self-test15/15、native2/2。

固定0.6B CPU FP32必要RAM 6,120,513,720 B。旧native-v1はCPU50%、RAM1,490,673,664 Bで起動拒否、証拠 `4c32c84e35ad1caf92bc882dfcf1651e8bafec8588ac421724313076f04cc8d8`。今回開始観測CPU82.9%、RAM6,349,189,120 B、disk24,665,247,744 B、GPU3855/8192 MiB使用。モデル起動なし。0.6B8/8・1.7B10/10サイズ一致、4B未取得。native-v2は未実行。WSL /usr/bin/python3 3.12.3 にtorch/transformers/psutil/safetensors不在、実推論と依存ABIは未実証。資源閾値不変。

## JSON通信隔離の実証

旧json-v1 `e76c43b504f783f3eaddc6f7d4cb4a0fc0bf650d56ae6ef755afedbbe5fd2b2b` (3拒否、旧runner SHA3440466a...)。旧5ソースを .local-slice-m/source-v1 に保持。v2はUnicodeEncodeError拒否に対して期待例外型ValueErrorが違ったため停止、出力を保存。v3で正確な例外型を検査。

json-v3: 固定保存要求1件、保存済み0.6B metrics受理、改変metrics6/6拒否、実infer-worker異常9/9（overflow正負、深さ、Unicode、巨大整数、重複キー、改変SHA、無効ID、既存出力非破壊）。依存import前の拒否。Linux namespace親子相違、loのみ、外部routeなし、文書用IPv4/IPv6宛先のconnect_exが101/99で到達不能（DNS/HTTPなし）。新規モデル推論0、追加露出0。SHA `ebc6bfaab2c6db10d81ab8510fc0a3330fe105078e3dcbc1112c96722d282a51`、実runner `3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1`。

## 実辞書・保存済み決定再生

replay-v1はhost入場後native exit1、失敗位置を保持できず、承認なし。旧原本 `b96d3512ec93e3739577db856763a0fb4faa61a4051ac4fd58d92ca767fc4e55` と旧ソースを保存。原因位置は不明、既存fixture由来とCLI契約、失敗時の部分receiptを修正。replay-v2は別領域で一回入場判定CPU47.3%、RAM8,723,111,936 B、disk15,867,117,568 B、GPU3793/8192 MiB使用/10%、WSL RAM4,943,400,960 B、成功。

入力23pinとJ source15、実辞書15,685/比較16,187をread-only照合、保存要求4件。実辞書backupで保存a8m決定の同一要求再生受理、a25m要求差のstale拒否、両無効候補拒否。J既存露出の合成fixtureでcompose/decompose、明示フラグなし拒否、承認、完全一致再検索、編集、再検索、stale編集/取消拒否、取消、履歴、retired ID再利用拒否、最終export。21 CLIチェック（期待拒否含む）成功、27 checkpoint、原本前後pin一致。承認は合成個人辞書fixtureであり人間による意味裁定ではない。実推論や新たな露出なし。ネットnamespace loのみ、IPv4/IPv6非loopback経路0。実行時間は限定debug smokeで正式cold/warmではない。

replay-v2 host証拠SHA `027b03595ef0ba1ac986e458feaf27b31eccdda3b390c4f36fa4fabdf3137e51`、native証拠 `edbf094437495e99b8eacac311da6aebddfd788a8e5b93b4a521f828a4f5eba3`。runner `624197d31c215a7d908a7a3bd4a8bcba25366227ff3254f13742a8640774c17e`、bash `773d64d6cdccd16af7a983536dabaf9c70043e7cb85322048a218715915cce7c`。SQLite・個票・原本は非公開。

## リリース準備

固定lock/キャッシュ実物監査とLLG/Qwen宣言を [RELEASE_READINESS.md](RELEASE_READINESS.md) に記録。正式test/専門家/許諾/品質/性能は未達。独立形態・構文0/6・0/7、1.7B 240秒timeout、4B未取得、cold8/20の既存欠測を維持。Lの [CUSTODIAN_HANDOFF](CUSTODIAN_HANDOFF.md) を利用し、開発側が私有testを取得しない。
