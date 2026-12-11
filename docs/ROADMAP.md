# ロードマップ

**2026-12-08 製品開発優先（r31）:** [ADR 0004](adr/0004-product-first-minimal-rights.md) を現行の工程・運用承認方針とする。D0（資産・用途単位の開発利用）→ D1（製品開発・実測）とR0（正式配布）を分離し、G0全体の未成立をG1〜G4の着手条件としない。実辞書・形態検証・日本語BM25/FTS5・Bekko/Qwen比較・承認付きSQLite統合を優先。工数目標は製品70%/実測20%/権利10%。追加監査は #130、品質・性能・独立評価・配布条件は維持。旧記録は履歴として保持し、未確認資産の権利を付与しない。

**2026-12-07 権利方針改定（r30）:** G0は [ADR 0003](adr/0003-practical-g0-rights-and-release.md) に従い、採用・比較構成の選定 → 公開ライセンスによる段階別判断 → 限定取得・実行入口の移行 → 実比較・実測 → 配布条件確認の順で進める。高度な追加保証はv0.2以降の改善候補とし、既存の監査・失敗記録を維持する。旧権利receipt必須条件とNumPy CI skipは移行実装・独立査読後に置換する。以下のr29記録のうち権利監査手続きに関する従前条件はADR 0003に従って読み替え、機能・品質・性能・独立評価の条件は維持する。
基準日 2026-12-05。計画改訂 r29（実装スライスA〜Y・戦略C・管理ゲートを反映）。親Epic #1。全子Issueは未完了。初期CPU参照計測を実施済み、正式品質・性能受入は未検証。[実装実績](IMPLEMENTATION_STATUS.md)・[Bekko参照計測](BEKKO_REFERENCE.md)・[スライスC](SLICE_C.md)・[スライスD](SLICE_D.md)・[スライスE](SLICE_E.md)・[スライスF](SLICE_F.md)・[スライスG](SLICE_G.md)・[スライスH](SLICE_H.md)・[スライスI](SLICE_I.md)・[スライスJ](SLICE_J.md)・[スライスK](SLICE_K.md)・[スライスL](SLICE_L.md)・[スライスM](SLICE_M.md)・[スライスN](SLICE_N.md)・[スライスO](SLICE_O.md)・[スライスP](SLICE_P.md)・[スライスQ](SLICE_Q.md)・[スライスR](SLICE_R.md)・[スライスS](SLICE_S.md)・[スライスT](SLICE_T.md)・[スライスU](SLICE_U.md)・[スライスV](SLICE_V.md)・[スライスW](SLICE_W.md)・[スライスX](SLICE_X.md)・[スライスY](SLICE_Y.md)を参照。上位ゴールとv0.1の完了判定は [PROJECT_GOAL.md](PROJECT_GOAL.md) を参照。

| 段階 | Issue | 依存 | 成果物 |
|---|---|---|---|
| M0 調査 | #2 | なし | 出典台帳、再利用ADR、取得契約 |
| M1 辞書基盤 | #3 | #2 | Rust/SQLite等の実装、fixture、CI |
| M2 造語基盤 | #4 | #2 #3のrafsi契約 | 決定論的生成/分解/検証 |
| M2a 語彙検索 | #5 | #3 | 完全一致・BM25、語義IDと採用判定の基準線 |
| M2b 意味検索 | #5 #8 | #3、評価契約・モデル調査 | Bekko a25m/a8mの実行adapter、索引、融合、比較実測・採用ADR |
| M3 推論 | #6 | #3 #4 #5 | ローカルLLM adapter、候補選択 |
| M3 項設計 | #7 | #2 #3 #4、#6の入出力契約 | 項構造・例文、検証 |
| 横断評価 | #8 | 設計は#2と並行、実測は対象機能完成後 | 固定評価、ベースライン、測定報告 |
| M4 v0.1 | #9 | #3–#8 | 統合CLI、独自辞書、オフラインデモ |

着手順: #2と#8の評価設計を並行。出典/ライセンス/辞書契約確定後#3、次いで#4と#5。LLM最適化は決定論的基盤と非LLM baselineの完成後。固定テストの正答をプロンプトや開発セットへ混入させない。

G0 (#65 / #2 #50 #51): [固定ソース・権利・辞書差分監査](G0_SOURCE_AUDIT.md) と [外部証拠台帳](evidence/g0-admission-blockers.json) を参照。公開固定lock再計算、合成辞書比較、真正な共通snapshotの集計入口を区別して記録する。真正な権利、実wheel監査、実runtime閉包、許諾済み両arm投影、資源回復は未達。正式受入まで全対象Issue OPEN。PR #73・#74の独立承認・統合・main回帰は完了（詳細は上記台帳）。公開上流ライセンス原文の固定照合は権利担当への補助証拠であり、実archive・個別許諾を代替しない。

## 意味検索の段階的実証（#5 #8）
- S0: #2と並行し、#8でモデル候補の正確なID、revision、ライセンス、入力・pooling仕様、評価用語義・負例・dev/test分割を固定。辞書の利用条件を確認する。実行形式の小規模な互換性試験はライセンス確認後に限り先行可。
- S1: #3の語義ID/版/更新契約を確定後、完全一致・BM25を実装し、LLMなしの基準線を測る。日本語の分かち書き/正規化も評価する。
- S2: Bekko a25mを第一候補、a8mを省資源候補としてCPU推論を検証。384次元FP32の正規化済みベクトルで正確な全件検索を実装し、辞書ベクトル事前計算・永続化・差分更新・再索引を試す。OpenVINO/ONNX Runtimeの対応、出力整合性、単一クエリ遅延を比較。未対応を隠さず代替経路を用意する。
- S3: lexical-only / dense-only / hybrid（RRF等）を同一条件で比較し、既存brivla検索と構成gismu検索を別集計。候補取得と意味一致判定を分離。devで設定・閾値を決め、選定規則を事前登録して固定testを実行。a25m/a8m、multilingual-e5-small、Granite 97M multilingual R2、Harrier OSS v1 270Mを候補とし、利用不可なら理由を残す。256/128次元・量子化は追加比較であり必須の初期構成ではない。
- S4: 品質ゲートを満たす構成の精度・cold/warm p50/p95・RAM/VRAM・索引容量のPareto比較を行い、採用ADRを残す。基準未達は未達として報告し、追加調査か保留。外部ベンチマークのみでは採用を確定しない。
- S5: #6で検索された辞書IDをallowlistとして軽量生成LLMへ渡す。既存語の十分な根拠がある場合のLLM省略経路を評価し、曖昧・反義・項方向違いを類似度のみで確定しない。#9でオフライン統合、検索＋LLM併用時の資源競合を確認。

#4の造語エンジンは#5のモデル選定を待たず、#3のrafsi契約で独立に進める。#6の入出力契約・mockは先行可、本格比較は検索/造語基盤の後。評価の固定testを見てモデル/閾値を再選定する場合は別の未使用testを事前登録する。

## 評価の暫定目標（実測ではない）
| 指標 | 目標 | 条件 |
|---|---|---|
| 不正語形・未知rafsi | 公開候補で0件 | 検証済み固定テスト、負例を含む |
| 既存語検索 Recall@5 | ≥95% | 正解語義が辞書内にある集合 |
| 新規造語の意味妥当性 | ≥90% | 出力候補に対する人手評価。coverageを併記 |
| 項構造妥当性 | ≥95% | 評価対象の項構造。新規語と既存語は別集計 |
| 既存語誤採用率 | 暫定≤5% | 採用判定の分母、曖昧ケースを含む |
| 正解可能ケースcoverage | 暫定≥80% | 正解可能なケースのうち非保留で適切な回答を得た割合 |
| 承認済語の完全一致再検索 | 100% | 固定snapshotでの回帰 |
| オフライン実行 | 必須 | モデル/辞書準備後、外部通信なし |
| モデルの外部API費用 | 0円 | ローカル推論。ハード/電力費用は別 |
| 実行資源 | 報告必須 | p50/p95、cold/warm、RAM/VRAM、ハード・量子化 |

数値閾値と評価集合の確定は#8で事前登録。結果に合わせた目標緩和は禁止し、変更理由と旧目標での結果を残す。LLMなし・0.6B級・1–2B級・4B級の品質/資源を比較し、要求を満たす最小モデルを優先する。実行時間の目標は実測基準線を得てから固定評価前に定める。

## 実測成果物と終了条件
#5/#8で検索モデルmanifest、索引manifest、固定評価データとハッシュ、再現コマンド、raw結果、モデル別失敗/除外理由、採用ADRを保存する。Recall@1/5/20、MRR、誤採用、反義/項方向混同、保留、coverageを層別報告。速度はtokenizer/embedding/検索/融合/end-to-endを区別し、モデル配布容量・索引構築時間・容量・ピークRAM/VRAMも測定する。対象ハード・runtime・thread・batch・系列長を記録し、バッチthroughputから単一クエリ遅延を推定保証しない。追加最適化（SIMD/次元圧縮/ANN）は基準実装の計測で必要性が示された場合に限定する。

## スライスDで観測した進捗・残存条件
- S2: 15685語義のa8m/a25m SQLite全件索引、増分再推論、stale/破損拒否を実機確認。OpenVINO、正式品質/性能は未達。
- S5: 固定Qwen3-0.6Bの候補ID制約付き実推論と非LLM fallbackを確認。1.7B/4B比較、項・例文、統合品質評価は未達。
- 固定240群、専門人間二名、独立形態照合、ライセンス確定、正式計測・通信遮断再現を次のゲートとする。全Issueは未完了。

## スライスEで観測した進捗・残存条件
- #2/#3/#4: community対象15004語義の独立parser比較、502回収・別ローカル16187語義、159件除外維持。正式辞書採用/配布許諾/独立負例・対応runtimeは未完。
- #5/#9: 両Bekkoの502件増分推論、同一宛先の協調排他、検索・候補選択CLI。独立物理offline・正式性能は未達。
- #6/#7: choice-detail関係仮説・根拠付き項仮説/例文テンプレート、明示候補選択、0.6B実推論。1.7B固定重み取得・timeout、4B未実行。意味/項/構文の正式評価は未達。
- #8: 16概念の5検索arm探索、96開発草案と露出登録簿、live評価契約。固定test144・専門家gold/独立盲検・正式Paretoは未達。全Issue open。

## スライスFで観測した進捗・残存条件
- #2/#4: engine要求を満たす固定Node26.14.0でLLG1342/1342、community15004の監査SHAを再現。合成非正規表記/種別負例11/12、構文parserの必要モジュール欠落。正式形態・裁定・許諾は未達。
- #5/#8: 16探索概念のWilson区間/paired bootstrapと99固有開発入力の露出監査。正式モデル採用、全露出/意味的漏洩、独立固定test、人間評価は未達。
- #6/#9: 異常時最新baseline、索引不正時非LLM、明示選択拒否の強化、実辞書CLI回帰。1.7B/4B/OpenVINO、正式資源・通信遮断・配布は未達。

## スライスGで観測した進捗・残存条件

- Bekko a8m/a25mのORT/OpenVINO同一入力FP32比較を資源条件確認後に実測。限定サンプルで数値一致、正式cold/warm性能評価・全索引比較・品質制約付き選定は未完了。
- 開発96群の人間裁定入出力、語義ID・根拠・重複・露出検査、独立提出と暫定裁定の構造を実装。人間提出0件、全96群未裁定。固定test144・freeze未実施。
- 文脈再順位付けCLI、実辞書6例、111開発露出、159形態裁定packetを検証。品質改善・形態適法性・許諾を断定しない。
- WSL Linux network namespace内の裁定CLI限定再現を確認。全Rust/モデル/Windows通信隔離は未完了。1.7B/4Bの資源preflightは不許可、低資源推論未実証。
- [スライスG](SLICE_G.md)の検証と残件を参照。正式受入基準は変更せず、全Issue openを維持。

## スライスHで観測した進捗・残存条件

- dev96群の実辞書read-only検索runner、裁定改訂の外部SHAアンカーと履歴、公開事前登録commitmentの構造/変更検査。96群1884候補、全ambiguous、正式gold0、文脈未裁定、正式指標欠測。test144未生成/未閲覧、freeze禁止。
- 159形態裁定提出・裁定経路、独立Rust構文参照6文、項marker根拠。専門家/許諾/独立build未確認。
- G ELFで通信隔離実辞書backup E2E21チェック、fixture登録/編集/取消/再検索、既存embedding検索。全機能/LLMのformal offline未達。開発露出117（追加合成6）。
- lexical cold独立起動8/20後資源条件で停止、集計欠測。GのORT/OV実測維持、正式品質・性能Pareto選定未達。1.7B/4B新規推論なし。
- [スライスH](SLICE_H.md) の詳細と残件。正式受入基準不変更、全Issue open。

## スライスIで観測した進捗・残存条件

- 公開集計schema 2、分母/欠測/eligibility外部commitment、改訂祖先連鎖、群bootstrap参照、開発裁定履歴を強化。正式gold0、固定test144未生成/未閲覧、freeze不可。
- 最新RustソースからWSL native通信隔離build、fmt/Clippy、Rust20/20・CLI1/1、実辞書E2E40チェック成功。2〜6成分合成候補342件、各先頭逆分解一致5/5。意味・項はunknown。
- dev96群1884候補、全ambiguous。露出v5 460固有、参照準備を含むv6 467固有。独立参照実行はCPU制限で停止。人間裁定、許諾、正式品質・資源・全機能offline・Pareto選定は未達。
- [スライスI](SLICE_I.md) の再現と残件を参照。上位受入基準不変、全Issue open。

## スライスJで観測した進捗・残存条件

- 管理者群統計から公開schema 2・改訂CLIへの合成往復、外部群eligibility/overlay anchor、Recall/Hit/MRR整合検査を実装。実test未実施。
- 固定開発証拠r3+v6 commitment v2、裁定全祖先再検証。未裁定96群、形態不足レビュー318/裁定159。正式gold0、freeze不可。
- 最新Rust隔離ビルド・fmt/Clippy、単体21/21・CLI1/1、実辞書E2E50チェック（合成suite含む）、dev r4 96群1884候補。新規推論・独立構文形態比較・全機能offline未達。
- [スライスJ](SLICE_J.md) の証拠と残件参照。正式受入不変、全Issue open。

## スライスKで観測した進捗・残存条件

- 私有匿名query契約SHA・全arm共通母数、順位から群十分統計を導出し、適切回答・誤採用/造語判定の矛盾を拒否。合成のみ、正式MRR cutoffの明確化・実test・専門家未達。
- 開発r4+露出v6 commitment v3を実DB照合、旧v2を保持。正式gold0、freeze不可。
- Python意味CLIのbounded JSON・固定native ELF経路、Jソース15/15一致、実辞書通信隔離7チェック。新規モデル推論・全機能offline・正式資源比較は未達。
- 独立参照はCPU50%制約で起動前拒否、欠測維持。[スライスK](SLICE_K.md)参照。上位受入不変、全Issue open。

## スライスLで観測した進捗・残存条件

- 管理者観測からschema2公開結果・改訂への合成接続、適切回答の必要条件を群・層・全体に適用。相関・裁定・独立保管の真正性は未認証。正式gold0、freeze不可。
- 変更Python意味workerの要求SHA・候補事前検証。J Rust source/ELF同一、実辞書通信隔離で保存要求4件144候補、改変要求の起動前拒否。新規推論・Rust再実行なし。
- [独立管理者引渡し](CUSTODIAN_HANDOFF.md) の必要提出物・事前登録・公開範囲。正式人間裁定・許諾・固定test・性能・全機能offline・release未達。上位受入不変、全Issue open。

## スライスMで観測した進捗・残存条件

- native推論入口と共通metrics/JSON契約、実行試行と有効結果取得の分離、独立P1解消。J source15/15・ELF固定、通信隔離実CLI拒否9件、保存済みmetrics正例と負例6件、IPv4/IPv6到達不能。新規実推論・timeout実機終了は未達。
- 保存済み決定の実辞書CLI再生21チェック、a8m一致・a25m stale/両無効候補拒否、合成承認fixture CRUD。15,685/16,187語義・入力23pin、原本不変。限定再生であって新規推論・正式品質・全機能offlineではない。
- 固定Cargo.lock全48 registry項目中46 checksum/宣言確認、通知候補45、2欠測。LLG宣言とQwen LICENSE 2件照合、Bekkoローカル文書・プロジェクトLICENSE未確定。[リリース準備](RELEASE_READINESS.md)。
- 正式gold0、freeze/品質ゲートfalse、独立test・専門家・許諾・性能Pareto・全機能offline・release未達。上位受入不変、全Issue open。

## スライスNで観測した進捗・残存条件

- native lexical cold v1 4/20、CPU70%停止。v2未実行、独立事前査読P1（不正候補/計測値の受理）をv3で修正、厳密JSON/DB行/固定stdout・receipt検査、全20有効試行のみ集計。v3はCPU74.9%、RAM2,788,286,464 Bで起動前拒否、0/20、集計null、原本保持。修正版実計測完遂・warm resident未達。
- 保存済みGの同一3入力×warm3、a8m/a25m ORT/OV、索引2件を固定照合。OV rawからwarm各9件の集計再計算、ORTは保存集計のみ。新規embedding/実推論なし。異なるcold/embedding/CLI測定を合算しない。正式gold0、Pareto未確定。
- Linux Qwen依存のwheelhouse固定契約・準備判定。実wheelhouse/lock・完全依存閉包・venv/ABI・実推論は未達。正式test144、専門家、形態/構文、許諾、全機能offline/release未達。全Issue open、閾値不変。

## スライスOで観測した進捗・残存条件

- 固定Linux pip-only venvと隔離実辞書CLI5経路。v2子成功/host errno拒否を保持し、v3でLinux errno明示・厳密receipt監査。新規LLM/embeddingなし。
- 公開metadata graph35、実wheel35/35・241,117,600 B・固定lock、実v2閉包拒否のsetuptools vendor原因とv3限定修正。v3実閉包はWSL RAM2,931,359,744 Bで拒否。実license/NOTICE inventory、外部権利receipt、導入/ABI、native推論未達。次は資源が満たされる別の機会に新規出力で実閉包・通知監査、外部権利確認後のみ隔離導入、6,120,513,720 B以上のhost/WSL RAMで固定0.6B native推論。連続再試行なし。
- 正式cold20/warm全test3反復・品質Pareto・正式240群と専門家・独立形態/構文・許諾・全機能offline/release未達。gold0、freeze/正式gate false、全Issue open、閾値不変。

## スライスPで観測した進捗・残存条件

- 35実wheel固定原本を用いる実閉包/RECORD/通知/SBOM監査を実装。host CPU90.5%、RAM1,929,834,496 Bで実起動前拒否、独立receipt検証成功。再試行なし、実閉包/RECORD/通知/ABI未達。
- 実取得35件の固定権利worksheetを生成、全承認null、外部local execution rights未提出。公開宣言と実archive通知・外部許諾を分離。次の独立した資源回復機会に監査、真正権利確認後のみ導入。
- Python resident SQLite限定診断を追加、固定J実lookupとのordered候補一致を要求。実計測なし、Rust resident/正式warmでない。独立管理者の補助評価（成分・日英・日日・hard negative・反義・項方向）を別schemaで実装、正式受入閾値・主schema2・paired bootstrap不変、合成のみ、gold0。全Issue OPEN。

## スライスQの実装・残存条件

- 製品Rust resident JSONLを追加し単発検索と根拠を共通化。新Q sourceを旧固定J実行証拠から分離。合成回帰と正式性能を区別する。資源回復後の新隔離buildと新ELF固定実辞書計測が残る。
- 35合成component完全成功receiptで実validatorを検査、公開主/補助/改訂の整合validatorと公開合成pipelineを追加。実archive監査・権利receipt・導入/ABI・専門家・正式評価は未達。正式閾値、gold0、freeze false、全Issue openを維持。

## スライスRの実装・残存条件

- 新Qの固定16 sourceから専用隔離locked offline jobs1 build、厳密な成功receipt再検証、外部固定build SHAを用いた製品lookup限定計測入口を追加。実build/実計測は未実施。旧J/Pの固定証拠を上書きしない。独立資源回復時のみ実行。
- 実wheel監査、外部権利、導入/ABI、新規推論、正式cold/warm全query・性能/品質・専門家・正式gold/releaseは未達。正式閾値・freeze false・全Issue OPENを維持。

## スライスSの実装・残存条件

- 独立host観測CPU11.7%、空きRAM1,406,349,312 Bで実行不可。Q実製品のbuild/lookup成功後に固定証拠を用いる21操作の横断再生入口を追加。旧J/M/R証拠を保持する。
- audit-v5/v2成功と真正外部権利receiptの両方を要求する導入入口、公開評価の全改訂対応原本再検証を追加。実監査・導入/ABI・推論・専門家・正式評価・配布は未達。再試行禁止、正式閾値不変、gold0/freeze false。

## スライスTの実装・残存条件

- Sの21操作を新規T領域で実行する親生出力・全子ファイル・最終辞書/出典/FTS照合付き受入入口、全21操作の公開合成回帰を追加。実Q build/lookup/21操作未達。
- S監査済み導入・O導入・audit-v5・外部権利の4 SHAを必須とするnative推論入口、主/補助全改訂の独立索引結合を追加。実監査、真正権利、実導入/ABI、新規推論、独立評価・正式性能/配布は未達。独立資源回復を確認できず再probe/実処理なし。全正式閾値、gold0、freeze false、全Issue OPEN維持。

## スライスUの実装・残存条件

- Tの最終DB照合から、承認前・登録後・編集後・取消後の4状態と21操作のhash連鎖・実CLI形態証拠/出典・FTS MATCHを独立再検証する専用実行入口へ拡張。公開fixtureは実Rust CLIによる検索・索引・編集/取消/履歴/再検索・本番pin拒否と、別のtest-only Rustハーネスによる形態依存の意味/造語/承認を区別。初回CIの本番pin拒否による失敗は保持。ローカル実Q・正式性能は未達。新規実機資源probeなし。
- T推論成功の外部固定5 SHA・全outer raw・S/O/v5/rights来歴を再検証するAPI追加。旧Oはinner worker rawを保存しないため全モデル結果再生は未達。真正外部権利、実監査/導入/ABI/推論、独立専門家・正式品質/性能/配布未達。gold0/freeze false、正式閾値不変、全Issue OPEN。

## スライスVの実装・残存条件

- UはPR #34・独立再査読6193893224、PR/main CI各110/110、Issue #1〜#9同期9/9（全OPEN）。公開合成の本番CLI33回、別test-only Rust29回、ハーネス15/15。本番形態辞書成功や実Q全21操作ではない。
- Vの別schemaで固定J baseline→実worker request/response file→Rust replayの生原本・各実プロセス両streamを保存する入口と外部5 SHAの親再検証を追加。OS隔離・固定pin・資源gate・外部権利が前提。失敗時非採用、上書き/再実行なし。旧T/Uの欠測は変更しない。技術的worker_response_chain_verifiedとfull_model_result_acceptanceを区別、後者はfalse。生tokenなし。真正実行は未達。
- 独立資源回復を未確認。実Q build/21操作/正式性能、真正wheel監査・権利・導入/ABI・実推論、独立専門家・正式評価・配布は未達。正式閾値、gold0、freeze false、全Issue OPENを維持。

## スライスWの実装・残存条件

- VはPR #35、独立再査読6194492465、PR/main CI各114/114、Issue #1〜#9同期9/9（全OPEN）。初回指摘6194404988と修正履歴を保持。
- Wは真正R build/lookup、U全21操作、V原本、S/O/v5/rightsを外部8 SHAで結合する新規Q決定再生入口。既露出lexical要求1件、原本決定bytes不変、同一固定DB・形態辞書、J/Q baselineとreplay全値比較。新規推論・承認・DB書込は行わない。公開合成回帰と本番CLIの合成DB readonly URI試験を分離。実R固定ELFによる再生は未達。
- 独立資源回復と真正権利の確認を待つ。実監査・導入/ABI・V実推論・W実再生・正式品質/性能/配布を合成成功から推定しない。正式閾値不変、gold0、freeze false、全Issue OPEN。

## スライスXの実装・残存条件

- WはPR #36、独立正式承認6194703101、PR/main CI各117/117、main 235a659e861911e3b8bbe08746c235b15110de01、Issue #1〜#9同期9/9（全OPEN）。
- XはWの真正な候補を対象に、確認用packetと利用者の別途明示承認を結合する実製品登録入口。既存候補がないcompose/proposedに限定し、元DB不変の専用copyに再生・逆分解・登録・検索・履歴・exportを実行、全DB差分とFTSを検証する。承認前・直前・後段の原本pinを照合し、失敗は未受入の隔離領域に保持する。利用者の本人性や意味・項・構文を自動認定しない。
- 本番形態pinと旧source/成果は変更しない。公開CIでは本番CLIの拒否・読み取りとtest-only形態依存登録を区別。真正W成功、外部利用者承認、資源回復が揃うまではX実登録未達。汎用対話入力、実測、独立専門家評価・正式品質/配布は未達。

## 後続候補（未着手・未起票）
v0.2 GUI、辞書編集UX、多言語、バッチ提案、エクスポート。v0.3 追加学習、意味論連携強化、ドメイン辞書。v0.1の品質実証後に優先順位を決める。実装や成果のない段階でリリース日を約束しない。


## スライスYの実装・残存条件

- 製品CLIのDB open modeを分離。明示的なimportだけが新規DBを作成し、検索/提案/構成/分析/履歴/export/索引/検索融合は既存version 1 DBのreadonly接続、承認/編集/取消は既存DBへのREAD_WRITE接続（CREATEなし）を使用する。評価DB検証はapproved overlayを拒否する既存evaluation-readonly経路へ統一。
- 公開CLI回帰で、DBを読む/変更する全非importコマンドがmissing pathを作成しないこと、version 0 DBがreadonly lookupでbyte-for-byte不変であることを検査。既存importによる新規DB作成は維持。
- 公開合成CIのみ。実辞書/実Q/実モデル、権利、正式品質/性能、全機能offline、配布受入は未達。全Issue OPEN、gold0、freeze false、正式release gate false。


### スライスYの固定ソースpin移行

- Yは歴史的J/Q固定source setに含まれるsrc/main.rsとsrc/store.rsを変更する。旧J/Q ELF/source hashとR/V/W/X pin bundleは上書きせず歴史的証拠として保持し、新revisionへ流用しない。実製品再生には新Q source revision・R build/lookup・新しい下流pin束が必要。現在の資源制限下ではprobe/build/実Qを行わない。


- Y follow-up regression uses a portable relative immutable file URI with an explicit subprocess working directory and compares plain-path versus URI lookup/history/export output while checking DB bytes unchanged. The public Linux CLI E2E exercises the production absolute file: URI built from the POSIX DB path; the Python parent-side read-only check uses Path.as_uri(). URI input is guaranteed for W/X lookup/history/export only; context-candidates and dev-retrieve keep filesystem-path prechecks. Direct Windows UNC paths remain unverified and are not claimed.


### R source-pin follow-up after Y

- New Q source manifest `tools/native_product_q_source.sha256` fixes the 16-file source set at main `3b3bdb5b27ec34d0ee71f11e508e8b9b5f78c71a` (manifest SHA256 `4a03adc6267b30e37478c4fb87ed2ef702af1759407337e28adcdfacd6ae4946`). R copies only this pinned public source set into its exclusive staging tree.
- Historical J source and ELF are now checked from `.local-slice-j/build-source` and the fixed J ELF, not by requiring the changed main root to equal old J. The old Q staging tree and old J evidence remain untouched. R build/lookup are still not executed; no resource probe or WSL launch is permitted before an independent resource-recovery event.


### V/W/X compatibility after the Y source revision

- V validates the old J manifest and exact source census under `.local-slice-j/build-source`; the old `offline_qwen_native.py` remains unchanged.
- W accepts exactly `src/main.rs`, `src/store.rs`, and `tests/cli.rs` changes, plus `tests/resident_lookup.rs` addition, with 12 shared files unchanged. X's fixed W hash is updated to the revised W validator.
- These code/pin changes do not constitute real V/W/X replay or adoption. New Q build/R lookup receipts, resource admission, rights decisions, and external approvals remain required.


## Y後のS/T/U製品経路の修正

Sの実入口 `pins()` は、旧M `m.pins()` と旧cold `cold.pins()` が現在rootのJ15等値を強制するため、新Qに対して停止していた。Rの `verify_historical_reference()` を再利用し、MのJ manifest/ELF pinをRの固定Jとcross-bind、Mの残る全固定原本・旧replay原本・現行tool SHAを検証する。旧M/cold/J/R runner・Q16 source・本番形態pinを変更しない。TのS固定SHAは `8b3cfdd28985c5b4cb92d675160348c80d87f90a5f300e462aca6d1f1e529dde`、UのT固定SHAは `84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1` へ更新。W/Xの外部pin・既存source mapは現行Uを結合するため、そのコードは変更しない。

公開回帰は合成J15 snapshotと異なる現在root、合成ELF/保存trial/M原本で実validatorを通し、旧検証器の拒否、新入口の成功、manifest/ELF cross-bind・歴史source改変/extra・M原本/trial/旧receipt改変拒否を確認する構成。既存の公開実CLI/4 checkpoint/21操作合成回帰を維持。実Q/R/Uは未実施であり、S/O導入→T/Vには別途旧J root照合が残る。真正外部権利・資源回復・実推論・X人間承認・正式品質/性能/配布は未達。全正式gate false、gold0、freeze false、全Issue OPEN。


### Current-Q導入からV/W/Xへの接続

旧S/OのJ current-root照合は固定旧証拠を変更せず、新current-Q専用導入・受入モジュールへ分離。現Q16、歴史J15、旧venv/N、監査v5/rights、再検査closure/RECORD、実ABI/venv、親子rawを新receiptに結合しV/W/X固定pinを更新する。公開CIの合成receipt/小さなsubprocess、実CLI、真正導入/実モデル/実Qは別。外部権利、資源回復、実行原本、独立評価、配布受入は未達。


### Current-Q 承認後ライフサイクル（追加境界）

`tools/product_native_user_lifecycle.py` / `.sh` は、X の受入済み候補 DB を起点とする限定された追補経路。旧 X とその証拠を変更しない。ステップ1は revision 1 から編集または取消（revision 2）、ステップ2は受入済み編集から別承認による取消（revision 3）のみ。任意の再編集・分岐・自動公開は対象外。

- `--inspect --attempt N --step 1 --operation edit --new-definition ...` または `--operation revoke` は X の9外部SHAに X packet/approval/evidence の3外部SHAを加えた12個を要求。ステップ2は `--step 2 --operation revoke` と、先行 lifecycle packet/approval/evidence の追加3外部SHA（計15個）を要求する。後者は同一attemptの完全受入済み編集だけを再検証する。
- inspect は排他的 review ディレクトリへ packet を出すだけ。利用者本人が独立に確認・作成した canonical approval JSON（scope、attempt、step、packet_sha256、prior_evidence_sha256、base_db_sha256、operation、current、history_prefix、new_definition、confirm_local_lifecycle=true）を別経路で取得し、step1 は `approval-vN.json`、step2 は `approval-revoke-vN.json` として `.local-slice-user-lifecycle/` に配置する。プログラムは真正な本人性を認証せず、承認を代行しない。
- `--apply` は同一step/外部SHAに加え `--packet-sha256` と `--approval-sha256` を要求し、操作の再指定を拒否する。元DBと受入済み先行候補を変更せず、新規の排他的コピーだけを操作する。承認直前再照合、履歴prefix、対象行・形態証拠、全非対象行・FTS・schema、完全lookup/history/export、親子rawおよびDB hash chainを検証し、不一致・取消済み起点・旧承認・欠落・timeoutは受入しない。Unicode/FTS正規化の差異も安全側に拒否し得る。
- 公開CIは合成DB/模擬上流・資源・captureの自己試験に加え、テスト専用形態fixtureの初回登録から実Rust CLIの編集・取消・lookup/history/exportの出力と実SQLite checkpointを独立validatorで照合する。本番辞書pin成功、真正X承認、実機性能・権利・評価・配布の証明ではない。独立資源回復・真正利用者承認・全外部証拠が揃うまで実行不可。正式各gate=falseを維持。


### 利用者入力の非LLM分析入口

[PRODUCT_USER_QUERY](PRODUCT_USER_QUERY.md) は固定W/X実験と分離した任意入力の現行Q読み取り専用分析・明示候補選択入口。R build外部SHA、利用者request/baseline/selection SHAと原本を結合し、lexical/hybridと非採用fallback、既存語優先、候補ID制約、意味・項構造・構文unknownを維持する。一般化された採用・編集・取消への接続、実Q/モデル/資源/権利/独立品質/配布は未達。公開fixtureはtest-only形態を使用し、実製品・正式評価を代替しない。


一般入力のresolve→別途承認→専用DB登録→限定編集/取消を、[PRODUCT_USER_QUERY](PRODUCT_USER_QUERY.md) の専用版付き経路で接続する。固定W/X/lifecycleを変更せず、その独立SQL/FTS/CLI validatorを再利用。非LLMで1件の未公開snapshot、step1 edit/revoke・step2 revokeのみ。真正資源・権利・人間承認・実Q/実性能・正式品質/配布は未達。

## 計画改訂 r28: 戦略C（2026-12-05）
[STRATEGY_C.md](STRATEGY_C.md) に #50〜#63 の機能別依存・受入を定義。#50/#51/#53 を優先し、#8の独立評価準備と並行。#55/#57の公開fixture/契約設計、依存成立後に#52/#54/#56/#58/#59/#60/#61。#62/#63はP2。現行実行・正式受入ゲート、旧J/Q原本、gold0/freeze false、全Issue OPENを維持する。代替backendは比較結果により採用しない場合もある。正式実機受入・独立品質評価・権利・配布を優先し、不要な拡張でv0.1を遅延させない。

## 計画改訂 r29: マイルストーン管理（2026-12-05）
[MILESTONES.md](MILESTONES.md) に管理ゲートG0〜G6、トラッカー #65〜#71、主所属、着手・終了条件、並行作業、G5正式受入との共同判定を定義した。従来のM0〜M4は技術段階として維持。G6はv0.1必須外、#1は上位Epic。ネイティブMilestone未作成、期限未設定、正式ゲート不変。


## 計画改訂 r30: G0のHTTPX/NumPy公開配布証拠とPR #75統合（2026-12-05）

- PR #75は独立正式APPROVE（metasquare-jp review 6202461473）後にsquash merge。main `691bf54c5becb559d91993b4640ef26383aabb06`、tree `a8ab8a0407a8175776d43e9e9a57aa162d8c81ef`、PR CI 47510625979 135/135、main push CI 47511030999 135/135。#74後の全体push CI 47509900319も135/135。
- HTTPX 0.28.1とNumPy 2.3.5の固定wheelについて、PyPI公開SHA256と既存lockの一致を確認。NumPyはTrusted PublishingありのPyPI Publish Attestation（PyPI検証表示）だが、SLSA build provenanceではなく、source ref `maintenance/2.3.x` の解決commitやwheel内部構成を証明しない。HTTPXはPyPI provenanceなし。
- NumPy release recipe固定commitのbuild設定4ファイルをraw SHA256/Git blobで照合。OpenBLAS供給要求版、Linux通知テンプレート、mutable `maintenance/2.3.x` source refを記録。これらはwheel payload・同梱版・リンクSBOM・権利の証明ではない。
- 詳細は [G0 source audit](G0_SOURCE_AUDIT.md) と [machine-readable public artifact evidence](evidence/g0-httpx-numpy-public-artifacts.json)。
- 正式受入条件は変更しない。35 wheel実archive監査・local execution・redistributionは各0/35。private Rust許諾、辞書/モデル原本と権利、選択依存閉包、許諾済み共通snapshot差分、資源回復・真正性能はBLOCKED。全Issue OPEN、gold0、freeze=false、正式release gate=false。

## 計画改訂 r31 — 2026-12-05 公開provenanceとG0残存ゲート

### 今回確定した実証

- 固定35 wheelについて、34件のPyPI artifact filename/SHA256とlockの一致を確認。新規32件ではPyPI release JSONのbyte size・既存source URLも全件一致。torchはPyTorch CPU simple indexで別管理。
- PyPI Publish Attestationは34件中15件。19件にはPyPI Integrity API上のprovenanceがない。15件のattestation subjectはfilenameとlock digestに一致するが、独立暗号検証は未実施で、SLSA Build Provenanceも確認されていない。
- HTTPX/NumPyの固定原文4件をworkspaceに保存。新規2件をraw SHA256/Git blobで検証。既存2件は再ハッシュしない。
- NumPy 2.3.5はpublisher workflow commit 6003b1...を特定。source v2.3.5 tagの候補commitはc3d60fc...だが、実build checkoutは可変maintenance/2.3.xで、run metadata/logsが404のため未確定。Linux notice templateは実wheel構成の証明ではなく、release READMEはwheel SBOM未実装と明記。
- 現在のhost RAM 4.116 GiBはbuild/audit用3 GiB閾値を満たすが、native inference用6,120,513,720 bytesに1,700,462,776 bytes不足。WSLメモリ未取得。実行許可なし。

### G0の次の実行順

1. 固定filename・SHA・source URLに対し、既に公開された公式ライセンス原文、固定source revision、公開Provenance、配布metadataだけを照合する。権利者・publisher・maintainerへの問い合わせ、メール作成/送信、許諾依頼資料の準備は行わない。公開証拠で確定できない権利は未確定のまま維持する。
2. 許諾済み配布物のみ、独立権利レビュー後にarchive/RECORD/NOTICE/native library/SBOMを監査する。既存の未許諾payloadを開かない。
3. NumPyを含むpublisher workflowについて、実build checkout SHAをSLSAまたはrun logsでartifact digestに結び付ける。Publish Attestationのみの場合はsource revision unknownとして保持する。
4. project root LICENSE、private Rust資産、辞書raw snapshot、モデルweights/tokenizer/configは公開原文・公開metadata・既存manifestから権利境界を記録する。非公開資産やpayloadへアクセスせず、公開証拠が不足する利用・変更・実行・再配布権は未確定のまま残す。
5. 選択依存閉包、共通辞書の真正差分、資源回復、個別実行許可、固定評価・真正性能測定を独立ゲートとして進める。

### 不変の終了条件

Issue #1/#65はOPEN/BLOCKED。gold0=true（0件）、freeze=false、formal gate=false、formal_g0_accepted=false。実archive監査0/35、実行許諾0/35、再配布許諾0/35を維持する。公開metadata・合成fixture・CI成功を実物/権利/性能証拠に格上げしない。

CIのNumPy wheel install/reference self-testは、権利・実行許可が0/35であるためfail-closedで無効化した。新規PR CIではNumPy wheelを取得しない。監査ツールのpy_compileは継続する。NumPy reference self-testのskipはruntime受入ではなく、権利受領後に別途復帰させる。


## 計画改訂 r32 — 2026-12-06 G0 runtime・依存・性能受入

PR #78統合後の正本 `e3570bf2991884792cea2e0818e702121c6193b7` を基準に、次の公開証拠と実装を追加した。

- [公開権利補完](evidence/g0-source-rights-supplement-20261206.json): SymPy AUTHORS固定、CPython最終1.6 CNRIライセンス原文の識別、NumPy/Torch native build・notice境界。CPythonの最終ソースrevisionと実artifact対応は未確定。
- [選択依存グラフ](evidence/g0-selected-dependency-graph-20261206.json): Cargo.lock 49ノード/75辺、Python 35候補。target/features/選択runtime closure/linkはunknown。
- [runtime構成](evidence/g0-runtime-configuration-20261206.json): lexical-only既定、任意Qwen/Bekko、caller-supplied SQLite DB、LLG/community辞書の権利境界を固定。
- [性能受入契約](evidence/g0-performance-acceptance-contract-20261206.json): cold20/warm3、240群dev96/test144、paired bootstrap 10,000回。p50/p95等の数値予算はdev基準線前のため未承認。
- [資源snapshot](evidence/g0-runtime-resource-snapshot-20261206T005209Z.json): Windows/WSL RAMはQwen 0.6B CPU FP32 admission未達。モデル実行・正式性能測定なし。
- [G0残存ゲート](evidence/g0-residual-gates-20261206.json): 8系統を個別にBLOCKEDとして記録。

以前の計画にある権利者・publisher・maintainerへの許諾問い合わせ手順は本改訂で置換する。今後も問い合わせ・メール・許諾依頼資料の準備は行わず、公開証拠だけで判定し、不明は未確定とする。未許諾wheel/model/dictionary/private資産の取得・展開・実行は禁止。

G0は依然OPEN/BLOCKED。実archive通知監査・実行許諾・再配布許諾0/35、正式独立暗号検証0、gold0=true、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=falseを維持する。

### G0 validator再強化・Python依存manifest census（2026-12-06）

- PR #79の検証器に10固定JSONのraw/canonical SHA-256二重pin、duplicate key/NaN/Infinity拒否、unknown field・parse後mutation拒否を追加。workflowはvalidator・graph analyzer・AST inventory generator・独立test harnessのsource hashを固定する。
- main固定tree `e3570bf2991884792cea2e0818e702121c6193b7` の完全証拠を追加。root tree SHA `0e023ec10b521805838957179a24d9f02b72f4f5`、229 entries/221 blobs、truncated=false。全entryからGit tree rootを再構築し、21種類のPython依存manifest patternの一致0件を検証。
- 3つの固定公開Python sourceから87 AST import rowsを再生成。これは限定source import inventoryであり、実行時依存閉包ではない。35 wheel candidates、必須候補不足3件（charset_normalizer/requests/urllib3）、selected closure・native/link/runtime・SBOM unknownを維持。
- ローカルstdlib検証はinventory 8/8、graph 7/7、validator 42/42、独立mutation tests 23/23、integrated evidence PASS。CI run 47608633959は139 steps SUCCESS、権利ゲートのNumPy install/testは1件skip。CIは固定main commit `e3570bf2991884792cea2e0818e702121c6193b7` をfetchし、runtime source 18件のraw SHA/Git blobを`git show`でそのrevisionから検証する。変更されたPR checkout文書と歴史的base pinを誤比較しない。
- hf-xet/huggingface-hub/safetensors/tokenizers/torchの25 public source path pinsを、5つの固定revisionの完全Git treeと照合し全件一致。これはsource tree identityであり、wheel build-source・archive inclusion・実行/再配布権の証明ではない。

この増分によってG0の正式受入状態は変更しない。8ゲート全てBLOCKED、archive notice/execution/redistribution 0/35、formal independent crypto 0、formal performance 0、gold_set_count=0、freeze_allowed=false、formal_g0_accepted=false。test144・payload・権利者問い合わせなし。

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
- 次の優先：全サービス再起動/耐久nonce、真正な認証と実行許可、旧直接経路の全体強制、実DB前任bindingとnative形態/FTS互換、G0残証拠。合成fixtureから正式品質/性能/権利へ昇格しない。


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

Remaining path: authenticated purpose-specific dictionary rights and independent projections, selected dependency closure, external execution identity/trust, full offline distribution, independent evaluation and measurement gates. No formal promotion.


### 2026-12-07 — joint synthetic lineage and staged review lifecycle bridge

PR #108 merged at `7174b03bf57bd89bd6685d51d87534ff85b51060`, independent APPROVE 6212185305; PR CI 47681008133/job146181794448 SUCCESS (159 success, one intentional rights skip, 0 failure, new 9/9 in 1.990s); [evidence](evidence/g0-synthetic-joint-lineage-v3-20261207.md). Main push 47681666916 started; success not claimed at authorship. Same fixed projection artifact rows now execute actual pure normalization with a per-ID ordered parent/selected receipt and independent counts; no actual comparison or rights. New stage-to-v4 bridge executes the actual isolated read-only review and actual separate v4 synthetic service workflow with fixed source capture, ordered display parity and separate consent/execute per operation. Final local 12/12 in 73.485s. [Evidence and exact pins](evidence/g0-synthetic-stage-bridge-lifecycle-v1-20261207.md). New hosted CI/review not claimed yet. G0 0/8, formal and freeze flags false, gold_set_count=0; #1/#65/#61 OPEN.

Remaining route: authorized real corpus and independent projections, complete selected dependencies, authenticated trust and persistent recovery, native/OS isolation and full distribution, independent evaluation and real measurement.

### 2026-12-07 — known-root partial projection, not complete closure

PR #108/#109 merged and main CI SUCCESS (159/160 success respectively; one intentional rights skip each). Fixed Bekko known-root reconstruction now covers 25 reachable metadata nodes including psutil; zero unreachable nodes, missing onnxruntime only; its unknown transitive closure remains unverified. Local 6/6 worker and prime; [fixed evidence](evidence/g0-bekko-known-root-projection-v1-20261207.md). No old fixture change, no full closure or rights/runtime/quality acceptance, G0 0/8 and all formal/freeze flags false. Hosted CI/review for this new change not claimed at authorship.

### 2026-12-07 — operation-bound input and v5 synthetic service boundary

#111 merged at `7a9e6513ce6ddd382a984a61cab34d2a69868abf` after independent APPROVED 6212446538 and PR CI 47685991582 (162 successes, one intentional rights skip); main CI started. Its real two-role metadata preflight binds operation/request/packet/approval and validates external dictionary claim metadata without granting permission. New v5 private indexed derivative + fixed isolated stage and actual disposable custodian connect adoption/edit/revoke/history/lookup to operation-specific #111 G0 denial manifests. Local 11/11 in 210.831s, including actual service crash, ACK loss, duplicate command, journal/FTS tamper and custodian-loss refusal. [Evidence and exact pins](evidence/product-synthetic-operation-boundary-v5-20261207.md). No new hosted CI/review claim at authorship. G0 0/8, all formal/freeze flags false, gold_set_count=0. No production, historical receipt authentication, real dictionary/model, durable recovery, global old-entrypoint enforcement, quality/performance or distribution acceptance. #1/#65/#61 OPEN; criteria unchanged.

## スライスZ — 2026-12-08 オフライン概念提案と日本語連続一致

- `experiments/concept`（独立 crate、実行ファイル `concept DB GISMU RAFSI QUERY [ROOT...]`）を追加。1要求で既存語優先→固定gismu/rafsiによる決定論的生成と一意逆分解→層（基礎形態/取込snapshot/ローカル承認/生成候補）と軸別状態（形態・逆分解・構文・意味・項・承認）→出典を返す。日本語の1文字FTS一致は候補扱いせず、連続部分一致のみを候補とする。
- 実固定辞書15,685語義で 走る→bajra（連続一致1・1文字一致19は非候補）、イケメン melbi nanmu→6候補（全件一意逆分解、項/例文の未検証草案18）、未知gismuは形態拒否、承認後はlocal_approved層・履歴revision 1・再提案除外。読み取り専用呼出し前後でDB bytes不変。
- ローカル単発レイテンシ median 78.714ms（既存語）/89.525ms（提案）、p95 100.790/111.904ms、n=20。プロセス起動と層集計を含む探索値で、正式性能・cold/warm分離ではない。
- 全46テスト・fmt・clippy成功。CI・独立査読・正式評価は未実施。gold_set_count=0、freeze_allowed=false、formal_g0_accepted=false、G0 8ゲート・独立dev96/test144・専門家評価・配布受入は未達。#1はOPENのまま。
