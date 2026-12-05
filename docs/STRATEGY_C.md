# 戦略C — 選択的再利用・比較採用計画

2026-12-05、ユーザーが戦略Cを選択。比較対象は [jbotci a331d2d](https://github.com/int19h/jbotci/commit/a331d2de77b4346393243434b4f9cfe40fb16864) と [lexigen dcadafa](https://github.com/xmeta/lojban-lexigen/commit/dcadafa1155cdef3cd6986cd2093162852c888db)。静的調査に基づく方針決定であり、外部コード・モデルの採用承認、実測優位性、権利確認、実機受入ではない。

## 責務と境界

lexigenの中核は日本語概念・文脈、語義ID単位の完全一致/BM25/dense/RRF、既存語優先、制約付きLLM候補選択、意味関係・項構造・例文の根拠と不確実性、別途明示承認、SQLite登録/編集/取消/履歴/FTSである。これらを維持する。jbotciは形態生成/分解・辞書情報・埋め込み・索引管理・構文/参照解析の独立比較対象とし、有効な部分だけ交換可能な境界に導入する。全面fork、全依存の取り込み、jbotciへの書込み、汎用パーサ/LSP/Discord/gismu新造の複製は行わない。

```mermaid
flowchart TD
  Q[日本語概念・文脈] --> R[Lexigen検索: 完全一致/BM25/RRF]
  E[EmbeddingProvider: Bekko / F2LLM候補] --> R
  R --> D[Lexigen意味判断・許可ID・保留]
  D --> M[形態adapter: 現行 / jvozba候補]
  M --> V[独立逆分解・語形衝突検査]
  V --> S[意味・項・例文・出典・unknown]
  S --> A[別途明示承認]
  A --> DB[SQLite独自辞書・履歴・FTS]
  DB --> R
```

外部エンジンは固定commit、依存閉包、規範CLL版/方言、権利、API、失敗時の挙動を調べ、既存backendとの同条件比較・ADR・独立査読を経て採否を決める。外部実装をgoldとみなさず、規範・辞書版・ポリシー・実装差を区別する。現行形態のgismu-only 2〜6構成、一意逆分解、衝突拒否、探索上限は維持し、範囲外はunknown/unsupported。辞書は語義キーと出典・履歴を維持し、投稿者情報は取り込まない。F2LLM候補は80M/160M/330M/0.6B、Bekko既存候補と同じ語義集合で比較する。モデルごとの入力/正規化・次元・量子化・vector spaceを固定し、別空間を混用しない。native jbotci文書形式は別armとする。

## 実装単位と依存

各行は原則1 Issue・1 独立変更単位。必要ならさらに小分割し、重複PRを避ける。P0は調査・重大リスク、P1は既存v0.1親課題を支える比較/改善（代替実装の採用を強制しない）、P2は後続。比較の結果現行方式を維持する場合は理由・証拠・ADRで判定し、採用しない実装を無条件に必須化しない。既存の正式受入条件は削除しない。

| ID | Issue | 親 | 依存 | 成果物・受入 |
|---|---|---|---|---|
| C01 | #50 P0 | #2 | なし | 固定版/API/依存閉包・権利台帳・再利用ADR |
| C02 | #51 P0 | #2 #3 | #50 | 語義・rafsi・メタデータ対応、欠落/衝突/除外理由 |
| C03 | #52 P1 | #3 | #51 | 必要フィールドのみ移行、旧DB/履歴/FTS回帰 |
| C04 | #53 P0 | #4 #8 | #50 | 共通形態正負例・候補/逆分解差分、未裁定記録 |
| C05 | #54 P1 | #4 | #50 #53、試作範囲のADR | 選択的adapter、独立検証、依存/性能比較、比較後の採否ADR |
| C06 | #55 P1 | #5 | #50 | F2LLM provider、固定vector space、offline/fallback |
| C07 | #56 P1 | #5 #8 | #55、独立評価契約 | 共通日本語検索arm、精度/資源Pareto |
| C08 | #57 P1 | #5 #9 | 現行索引基準、資源許可 | resident走査の同等性と改善実測 |
| C09 | #58 P1 | #5 #3 | #57の契約または既存基準 | 中断再開、原子的切替、CRUD後の失効 |
| C10 | #59 P1 | #6 #9 | #50、個別権利・資源 | GGUF生成LLM比較、既存ID制約維持 |
| C11 | #60 P1 | #7 | #50、項/パーサ契約 | 項番号・構文の独立adapter、unknown保持 |
| C12 | #61 P1 | #9 | #49経路の公開契約、実機実行時は資源・権利・原本条件 | CLI操作層、明示承認・独立validator維持 |
| C13 | #62 P2 | #4 | #54、v0.1実証 | fu'ivla/実験rafsi等の拡張可否 |
| C14 | #63 P2 | #5 #9 | #55 #56、v0.1実証後 | WebGPU/IndexedDB適合性・別空間の評価 |

## 実行順序・停止条件

- #50・#8の独立評価準備を並行し、次いで#51/#53、#55/#57の公開fixture/契約設計を先行できる。真正資源・権利・独立データ管理者などが必要な実行は当該ゲートを満たしてから行う。
- #52/#54/#56/#58/#59/#60/#61は各依存の証拠に従う。#54は試作前に範囲・権利・比較方法を記録し、採否ADRは比較後に確定する。#61の設計・公開fixture試験は#9完了を待たず、真正実行のみ適用される個別ゲートを満たす。#61の成果は#9の受入証拠を支えるが、単独で正式受入を認定しない。#62/#63はv0.1必須外。権利、資源、実機受入等が阻害している場合は理由と欠測を記録し、形式的な追加監査だけで完了扱いにしない。
- #8のdev96/test144、専門家2名以上、裁定、既存閾値、全arm報告、cold20/warm全test3反復、paired bootstrap、test前freezeを変更しない。新規armは事前登録し、既存armの黙示除外やtestの開発露出を禁止。合成fixture/過去実測は正式分母に含めない。
- 実測で同品質・同整合性の改善を確認できない変更は採用しない。公開fixtureのみの実装、静的監査、CI成功を正式実機・権利・意味品質・配布の代替にしない。
- #1〜#9は引き続きOPEN。歴史的なJ/Q source/ELF/receiptの固定値と正式gate=false、gold0、freeze=falseを変更しない。新しい本番ソースは別版の固定・実機再検証を要する。
- xmetaが実装・Issue・PR・マージ、metasquare-jpは独立査読のみ。最新HEADの独立査読と必要CI/受入証拠前にマージ・完了しない。

## 参照する一次実装

- [jbotci-jvozba](https://github.com/int19h/jbotci/tree/a331d2de77b4346393243434b4f9cfe40fb16864/crates/jbotci-jvozba), [dictionary](https://github.com/int19h/jbotci/tree/a331d2de77b4346393243434b4f9cfe40fb16864/crates/jbotci-dictionary), [embeddings](https://github.com/int19h/jbotci/tree/a331d2de77b4346393243434b4f9cfe40fb16864/crates/jbotci-embeddings), [権利通知](https://github.com/int19h/jbotci/blob/a331d2de77b4346393243434b4f9cfe40fb16864/THIRD-PARTY-NOTICES.md)
- [現行実績](IMPLEMENTATION_STATUS.md)、[正式受入](RELEASE_READINESS.md)、[一般入力](PRODUCT_USER_QUERY.md)、[評価契約](EVALUATION_PROTOCOL.md)

## マイルストーン管理
[MILESTONES.md](MILESTONES.md) のG0〜G6、#65〜#71を工程管理に使用する。C01〜C14の実装単位・着手条件・既存正式ゲートは不変。#62/#63はG6（v0.2以降）。G5の独立品質・性能・配布を既存親課題の最終受入と共同で判定する。
