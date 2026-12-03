# スライス C — 複数成分形態・独自辞書ライフサイクル・コミュニティ辞書
部分実装。#2/#3/#4/#5/#9は未完了。専門家評価・固定評価ではない。

## 形態
CLL 4.11/4.12/4.13（SOURCES.md の取得ハッシュを参照）の gismu 由来 rafsi 2〜6成分を対象とする。初頭CVVのr/n、長形式や許されない子音連続のy、tosmabru、採点を実装。探索状態100,000を共有上限とし、超過時はエラー、部分結果は採用しない。逆分解の一意性はこの範囲に限る。旧二成分APIも同じコアを使う。cmavo由来・拡張rafsi・fu'ivlaを含む全形態体系・独立パーサ比較は未完了。語形判定を意味妥当性としない。
CLL掲載6採点例、logji/bangu/girzuの12形態、27の合成三成分組合せの往復、負例と上限拒否をテスト。実固定辞書で同じ三成分から12候補、先頭lojbaugriを逆分解・隔離DBに承認・編集・取消・履歴取得した。これは合成利用シナリオであり、正式語彙の採用ではない。

## 独自辞書
schema user_version=1 の追加移行。旧承認は元の形態根拠を保持した legacy_baseline（過去の承認日時や新スコープでの再検証を捏造しない）。新規は2〜6成分の根拠を保存。定義編集に期待版と明示 --approve、取消に期待版と --revoke が必要。編集は語形や構成を変更しない。履歴、FTS、活性語義の変更は同一トランザクション。取消後は通常検索/現行exportから除外し履歴は残す。ID再利用を拒否する。既存辞書の語義は編集不可。索引は現行row digestと照合するため編集・取消後は旧索引を拒否し、再構築が必要。旧スコープの証拠はそのまま表示し、自動昇格しない。同じ新スコープの承認内容と証拠の再登録は冪等。未承認候補の保存・reject履歴、物理消去、完全な項構造編集は未実装。exportは明示的ローカル利用のみで公開許可を意味しない。

実行例（固定ファイルは SOURCES.md に従い別途取得、隔離した新規DBを使用）:
```
cargo run --locked --offline -- compose-multi .local-demo-c.sqlite .local-source-audit/gismu.txt .local-source-audit/rafsi.txt "synthetic concept 000" logji bangu girzu
cargo run --locked --offline -- decompose-multi .local-source-audit/gismu.txt .local-source-audit/rafsi.txt lojbaugri
cargo run --locked --offline -- approve-multi .local-demo-c.sqlite .local-source-audit/gismu.txt .local-source-audit/rafsi.txt lojbaugri "synthetic first" smoke logji bangu girzu --approve
cargo run --locked --offline -- edit-approved .local-demo-c.sqlite smoke 1 "synthetic revised" --approve
cargo run --locked --offline -- history .local-demo-c.sqlite smoke
cargo run --locked --offline -- export-approved .local-demo-c.sqlite --local-export
cargo run --locked --offline -- revoke-approved .local-demo-c.sqlite smoke 2 --revoke
```

## コミュニティ辞書のローカル取り込み
固定 LS-JA/LL-EN raw hashを検証。LensiskuとJbovlasteの投稿条件にpublic domain表記があることを参照（https://lensisku.lojban.org/valsi/jaudje および https://jbovlaste.lojban.org/）。全exportフィールドや二次配布の許可を意味しない。英語dumpの元export時刻・データライセンス適用範囲は未確定、リポジトリコードISCをデータへ適用しない。ローカル処理限定の明示確認で実行。日本語cache revision不明、英語固定repository commitはSOURCES.mdに記録済み。原本・正規化辞書・DBはGitHubへ含めない。
word / word_type / definition_id / definition の許可リストから語義を生成。user、notes、keywords、rafsi等を除外。自由記述定義の偶発的個人情報は完全除去を保証しない。公式形態検証とは別の保守的な語形フィルタ（初頭子音・末尾母音・5文字以上・ASCIIロジバン文字）であり、合法な語形も除外し得る。除外は不存在の証明ではない。
| 出典 | 原件数 | gismu | lujvo | fu'ivla | 取込 | 除外（種別 / 保守的語形） |
|---|---:|---:|---:|---:|---:|---:|
| LS-JA | 2493 | 1338 | 182 | 28 | 1548 | 942 / 3 |
| LL-EN | 17056 | 1342 | 8017 | 3436 | 12795 | 3603 / 658 |

正規化SHA256:
- JA d246081a343cd7753d0f420ac7de75885fa34ea9907c889d22060147c323a0f5
- EN dc555f48ea1a9de6a5e3b80612ad1aac90c14731aff0d3871a301768ceb0d41f

```
python tools/normalize_community.py --self-test
python tools/normalize_community.py --source ja --confirm-local-use
python tools/normalize_community.py --source en --confirm-local-use
cargo run --locked --offline -- import .local-community-demo.sqlite .local-community-ja/manifest.json .local-community-ja/rows.json
cargo run --locked --offline -- import .local-community-demo.sqlite .local-community-en/manifest.json .local-community-en/rows.json
```
実機では LLG-G 1342 + LS-JA 1548 + LL-EN 12795 = 15685 source-local rowsを新規DBに取り込み、DB 8577024 bytes、日本語「美しい」のlookupで20件（LS-JA、ambiguous）を確認。異なる出典間で語義の同一性を仮定せず、語形数や独立概念数とは区別する。実測時間は単回debug CLI（0.204/0.275/1.788秒）で、正式性能評価ではない。dense索引は全15,685語義に対して未構築（現行4096件/64MiB上限）。次工程で分割・永続索引、モデル比較、意味/項契約を実装する。
