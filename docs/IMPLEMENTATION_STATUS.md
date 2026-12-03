# v0.1 実装スライス A（#3 #4 #5 #8 #9）
状態: 部分実装。全Issueは未完了。固定評価や専門家による意味評価を実施したとは主張しない。

## 再現
Rust stable と Cargo を用意し、初回だけ依存を取得（cargo fetch --locked）。
以後は cargo test --locked --offline、cargo clippy --locked --offline --all-targets -- -D warnings。
合成fixtureはテストで生成し、実辞書・個人入力・モデルは含めない。
公式 gismu.txt/rafsi.txt は SOURCES.md の固定ハッシュと照合して利用する。
```
cargo run --locked --offline -- import local.sqlite manifest.json rows.json
cargo run --locked --offline -- propose local.sqlite "走る"
cargo run --locked --offline -- compose local.sqlite gismu.txt rafsi.txt "イケメン" melbi nanmu
cargo run --locked --offline -- decompose gismu.txt rafsi.txt melnau
cargo run --locked --offline -- approve local.sqlite gismu.txt rafsi.txt melnau "美男子" local-1 melbi nanmu --approve
cargo run --locked --offline -- lookup local.sqlite melnau
```
承認は個人辞書への採用であり、意味や項の専門家検証ではない。検索候補がある場合は保守的に造語を止める。語義一致の自動確定は行わない。

## ロードマップ実績
- M0 #2: 出典調査文書は main に存在。データの利用・再配布条件、固定版、参照実装適合性は未完。
- M1 #3 / M2a #5: 語義ID、固定manifest・SHA、SQLiteトランザクション、FTS5文字トークン基準線。実辞書の正規化変換・許諾確定、完全な来歴・移行は未完。
- M2 #4: 公式ファイルの固定ハッシュ、二つのgismuを対象に選択・連結・採点・逆分解。多成分、cmavo由来、参照実装との全範囲比較は未完。形態の完全性は主張しない。
- M2b #5: 正規化済みベクトル、索引identity/key整合、正確な内積・RRFの独立基盤。実モデル、SQLiteベクトル永続化、CLI統合、モデル比較は未完。
- M3 #6/#7: 実LLM・項合成・例文検証は未実装。unknown を明示する。
- #8: 評価データ契約検証の基盤。実240群の専門家評価・固定・漏洩の意味的監査・事前登録・実測は未完。
- M4 #9: オフラインCLIと明示承認・再検索の一部。編集/履歴/エクスポート、全機能統合、リリースは未完。
- #1: 品質ゲートは未測定、未達を合格扱いしない。

## 非公開資産
ローカルで生成されたSQLite、辞書raw、モデル、評価goldはコミット対象外。ファイルのハッシュは真正性やライセンスの証明ではない。
