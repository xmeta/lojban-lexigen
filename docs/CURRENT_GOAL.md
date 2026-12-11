# 現行開発ゴール（2026-12-11 開発責任者設定）

上位ゴールは [PROJECT_GOAL.md](PROJECT_GOAL.md)、工程は [MILESTONES.md](MILESTONES.md) を正本とする。本書は直近の実行目標のみを定め、受入基準や gate を緩和しない。

## D1 期間の直近到達点（v0.1 の部分集合。正式範囲と達成基準は PROJECT_GOAL.md）
日本語の語・句を入力すると、オフラインのローカルCLI 1回で「既存語（出典付き）／検証済み形態の lujvo 候補／保留」のいずれかが、軸別の検証状態付きで返る。承認語は完全一致で再検索できる。

## 直近ゴール（次の2〜3 PR 単位）
状況は 2026-12-12 時点（#138 は main に統合済み、#142 で ADR 0006 を main に統合（移行ステップ1。ADR 本文の Status は proposal のまま））。
1. **ADR 0006 の移行ステップ2を実装する。** FREEZE_REF、凍結 workflow、frozen-lineage-v1.json、lineage verifier、live workflow、live closure v2、ガード、ステップ分類表、CODEOWNERS とレビューテンプレート、各要素の否定テスト、frozen/live の実行時間・flake 実測（required 化の前）を、src 変更なしの1 PRで入れる。その後、所有者が branch protection（live, guard, frozen-gate）を有効化する（ADR 0006 移行ステップ3、設定変更は所有者操作）。
2. **#139 の原子的 snapshot 保護を上記の上に載せ替える。** #139 は #137 のブランチ上に積まれている（3ファイル共通）。#137 の扱い（先行統合するか #139 に取り込むか）を決め、#139 を移行ステップ2の後に main 上へ rebase する（ADR 0006 ステップ4）。
3. **concept（experiments/concept）を製品CLIに統合する。** live ジョブの下で行う。

## 完了判定
- 各PR: 最新HEADで CI 全成功、metasquare-jp の独立査読、受入証拠の紐付け。
- 数値の主張は実測のみ。未実施の測定・査読・CI を成功と書かない。gold_set_count=0 等の既存制約は維持。

## やらないこと
固定証拠の無断 repin、テスト緩和、権利未確認データの配布、開発者自身の承認による査読代替。
