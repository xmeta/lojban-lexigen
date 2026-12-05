# lojban-lexigen

自然言語の概念を入力し、根拠付きのロジバン brivla を提案するオフライン優先の語彙拡張システム。

## 目的
既存の gismu / lujvo / fu'ivla を検索し、語義が十分一致する候補を優先する。適切な既存語がない場合、辞書で裏付けられた gismu と rafsi から lujvo を生成する。生成語の語義、項構造、由来、例文、検証結果を提示し、承認された語義だけを独自辞書に登録する。

入力例: イケメン → melnau (melbi + nanmu; 既存語義の確認が必要)。項構造は出典付き既存定義と新規提案を区別する。

## 原則
- 自然言語の動詞・名詞・形容詞・句を対象とし、最初は日本語を優先。
- LLMは意味解析と候補選択を担当し、形態生成・検証は決定論的に実施。
- 語形・出典・語義・項構造・構文の検証状態を独立に管理。
- 曖昧・不十分・衝突時は保留や複数語表現を返す。未検証語を確定語として出力しない。
- オフライン優先。外部LLMへの送信は既定で無効。
- ソース辞書のライセンス確認前に原データを再配布しない。

## 開発
Rustをコアの第一候補とし、軽量ローカルLLMは比較評価で決める。既存の lojban_peg_rs / lojban-verified-logic は API・ライセンス・機能適合性を確認してから統合する。

初期段階: 設計・評価計画の整備。実装済み機能、性能、ライセンスについて未確認の主張をしない。

GitHub Flow: xmeta が実装・Issue・PR・マージ、metasquare-jp が独立査読。初期コミット以後、変更はPRで進める。

進捗: [Issues](https://github.com/xmeta/lojban-lexigen/issues) / [Pull requests](https://github.com/xmeta/lojban-lexigen/pulls)

## 開発戦略C（2026-12-05）
日本語検索・意味判断・承認辞書を中核に維持し、jbotciの形態・検索・索引・推論技術を固定版で比較し選択的に再利用する。詳細は [戦略C計画](docs/STRATEGY_C.md) と [ADR 0002](docs/adr/0002-selective-jbotci-reuse.md)。採用は実測・権利・独立査読に基づく。正式v0.1の受入条件は変更しない。

工程・受入管理: [マイルストーン計画](docs/MILESTONES.md)（G0〜G6、Issue #65〜#71）。
