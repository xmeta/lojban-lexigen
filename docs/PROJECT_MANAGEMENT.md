# プロジェクト管理方針 v0.1
基準日: 2026-12-04。これは計画であり、実装・実測・査読済みを意味しない。

## ミッション
上位ゴールとv0.1の終了条件は [PROJECT_GOAL.md](PROJECT_GOAL.md) を参照する。
自然言語の概念を、語義・由来・項構造・検証結果を説明できるロジバン述語に変換する。既存語優先、必要な場合のみ造語。利用者が承認した語義を蓄積し、再利用可能な独自辞書を形成する。

## 初期リリースの範囲
日本語の動詞・名詞・形容詞・句から、既存brivlaまたは新規lujvo候補を返すローカルCLI。複数の語義、近似候補、複数語表現、保留を許容する。GUI、多言語全面展開、LoRA、クラウドサービス、完全な形式意味論はv0.1の必須範囲外。
優先順位: P0=前提/重大リスク解消、P1=v0.1必須、P2=後続。現行Issueではタイトルの接頭辞で管理する。

## アカウントとGitHub Flow
- xmeta: 実装、ブランチ、コミット、PR、Issue、進捗、マージ。
- metasquare-jp: 独立査読および査読結果投稿のみ。
- 初期README作成のみmainへのbootstrapを許容。以後はIssue→作業ブランチ→PR→独立査読→修正→最新HEAD再査読→CI・受入証拠確認→xmetaによるマージ→Issue完了。
- 開発者自身の承認を独立査読とみなさない。レビュー権限・ブランチ保護・CI設定は実際に確認する。CIなし/skip/未完/失敗を成功とみなさない。
- 同一Issueに並行PRを乱立させない。依存未解決の実装は限定的な独立fixtureまたは契約設計に留める。
- GitHub上の操作はGitHub MCPを優先。秘密情報、ローカル辞書、利用者入力を公開リポジトリへコミットしない。

## Definition of Ready / Done
Ready: Issueに目的、範囲外、依存、受入基準、再現方法または検証計画があり、依存が満たされている。
Done: 実装がmainに入り、各受入基準の証拠が紐付く。最新HEADで独立査読・必要CI/ローカルテスト成功を確認。README/仕様/テストを同期。未検証や外部依存を明記。受入チェックは証拠があるものだけ更新する。
初期管理文書には実行可能コードが存在しないため、コードCIは未整備と記録し、独立文書査読を要求する。実装PRでCIゲートを導入する。

## 品質と証拠
- 形態検証・構文検証・意味評価・ユーザー承認は互いに独立した状態。
- 辞書とモデルを固定し、出典URL/版/hash/ライセンス/帰属と実行設定を記録。
- 不正語形・未知rafsi・衝突は棄却または保留。類似度だけで語義一致を断定しない。
- 固定dev/test分離。測定対象、分母、失敗、保留、coverage、条件、実行時間を公開可能な範囲で保存。
- 目標値は実測値ではない。評価セットで0件でも一般的な完全性を主張しない。
- コード/データ/モデルのライセンスは別に判断。未確認データを配布しない。
- LLMへの入力は不信データ扱い、辞書IDのallowlistを検証し、ファイル操作・外部送信・自動承認を認めない。

## リスク台帳
| ID | リスク | 対策 / 所管 |
|---|---|---|
| R1 | 辞書のライセンス不明・定義衝突 | #2 #3、出典台帳、隔離 |
| R2 | rafsi捏造・形態不正 | #4 #6、決定論的生成と検証 |
| R3 | 既存語の誤採用 | #5 #8、語義単位の評価と保留 |
| R4 | 項の誤対応・省略 | #7 #8、出典・根拠・人手評価 |
| R5 | 軽量LLMの精度不足 | #6 #8、基準線とモデル比較 |
| R6 | 全保留で指標を水増し | #8、coverageと誤採用率を併記 |
| R7 | 既存Rust資産のAPI/ライセンス不適合 | #2、代替実装はADRと根拠付き |
| R8 | 査読権限/CI未整備 | PM、権限確認、実装CIを#3で整備 |
| R9 | 公開辞書への個人入力・未承認語の混入 | #3 #9、ローカル保存・明示承認 |
| R10 | 一般検索ベンチマークとロジバン短語義検索の乖離 | #5 #8、固定gold、近義/反義/項方向の負例、実測採用ADR |
| R11 | embedding backend非互換・CPU/LLM資源競合 | #5 #8 #9、互換性試験、単一クエリ/併用時の実測、縮退経路 |
| R12 | モデル変更・辞書編集後の古い索引混用 | #3 #5、manifest、版整合・失効/再索引・回帰検証 |

## モデル選定と最適化の管理
Bekko a25mは意味検索の第一候補、a8mは省資源候補。採用確定ではない。#5/#8に基づき同一データ・ハードで比較し、意味検索と生成LLMの品質/資源は別測定してから統合する。採用判断は品質ゲートを満たす候補のPareto比較、再現証拠、独立査読を要する。未達や実行不可を成功に含めない。速度の追加最適化は基準計測のボトルネックと受入目標に紐付け、根拠のない依存追加や全面書き換えは行わない。固定testへの過適合は禁止。Issue #5/#8とロードマップを同期する。

## 進捗運用
ロードマップとGitHub Issueを正本とする。PMはマージの都度、Issue受入証拠、依存、リスク、評価結果を確認する。実装進捗と検証進捗を分離し、根拠のない完了率を報告しない。仕様変更は理由・比較案・影響範囲をADRまたはPRに記録。

## 戦略Cの実行管理（2026-12-05）
[STRATEGY_C.md](STRATEGY_C.md) を分割タスクと依存の対応表、[ADR 0002](adr/0002-selective-jbotci-reuse.md) を方針記録とする。#50〜#61 は既存親課題の範囲内、#62〜#63 はP2。外部API変更/方言差/依存膨張/権利未確認/評価漏洩を追加リスクとして #50/#53/#56 で管理。1 Issueごとに比較・採否・再現証拠を残し、現行正式ゲートを緩和しない。外部実装の採用は必須ではない。実行不可はblocked/欠測とし、形式的な監査追加を実機実証の代替にしない。

## マイルストーン管理（2026-12-05）
[MILESTONES.md](MILESTONES.md) を工程管理の正本とし、#65〜#71 の受入トラッカーと同期する。各機能Issueの主所属は一意、横断依存は別記。実装準備と正式受入を区別し、G2〜G4とG5の循環閉鎖条件を避ける。予定日は資源・権利・独立評価者の確保と見積もり後に設定。件数による完成率や欠測の合格扱いは禁止。ネイティブMilestone利用可能時は同名の工程に移行し、既存トラッカーを保持する。

## G0 continuation record — 2026-12-05

The PR #73–#76 merged results and successful CI are inherited; none was rerun. The current baseline before this evidence PR is main 8212ff875f8c1b64ad554dc069d85616f5457536 (tree 46da9e9e89acf85c726ad0b889a3fc5177b1bd0f).

This continuation adds four kinds of substantive evidence: (1) raw HTTPX/NumPy license-source persistence completed 4/4, with only the two previously missing files newly hashed; (2) a complete 35-wheel public provenance survey, including 32 new PyPI JSON/Integrity queries and the PyTorch external-index record; (3) a deeper NumPy publisher/source/build-linkage analysis; and (4) a new read-only host resource snapshot. New machine-readable manifests and two standard-library audit tools are included in the evidence PR.

The provenance survey does not grant rights or complete actual archive review. Keep per-wheel execution and redistribution permission separate. The historical acquire-v1 digest receipt has permission_verified=false and cannot authorize opening or executing those files. The NumPy Linux notice template and build configuration do not prove actual wheel components; the release repository states SBOM shipping is not implemented.

Current resource observation: host available RAM 4.116 GiB passes the build/audit sub-gate but fails native inference RAM by 1,700,462,776 bytes; WSL resource data is unavailable. No build/model was run and no execution permission was assumed.

Role separation remains mandatory: xmeta implements and owns development writes; metasquare-jp independently reviews and alone posts formal reviews. G0 Issue #65 and parent Epic #1 stay OPEN/BLOCKED until all external rights, real artifacts, authorized tests, independent quality evaluation, and release conditions are satisfied. The user-only operation ur_971vxj45tb7p is not a merge prerequisite and must not be proxy-completed.

CI safety change: the prior automated NumPy wheel download/install and reference self-tests are now fail-closed until exact per-wheel execution permission and explicit attempt authorization exist. The new audit scripts are compiled by CI. A skipped NumPy step must remain visible as skipped and must not be counted as a completed runtime gate.
