# dev96 独立レビュー記入フォーム

既存の公開露出済み開発96概念群（6層×16）の人間による裁定入力を、オフラインのブラウザ画面で編集するための開発用ツール。
既存 `dev-review-submission-v1` を出力し、正式な言語品質評価・gold生成・権利判定・独立性認証は行わない。
既存 `curation_workflow.py`、`dev_evaluation.py`、評価契約及びtest144隔離を変更しない。

## 使用（既存入力を合法的に利用できる担当者のみ）

```powershell
python -B -S tools/dev_review_form.py --intake .local-slice-g/dev-curation-intake.json --exposures .local-slice-i/e2e-i-v1/exposures-v6.json --output dev96-review.html
```

固定intake SHA256 `283e266d35276507d25024f3a67ce53195dbb0324ac6a547cd71a2cbae697e3d` と既存露出v6 SHA256 `2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791` に限定する。新しい露出registryに更新された場合は、旧ファイルを正式な提出に流用せず、独立管理者の手順に従う。
生成HTMLには開発用query/既存curator noteと公開契約上のcommitmentだけを含む。辞書行・実モデル・候補結果・露出registry本文・test144・評価者個人情報を自動取得しない。HTML、草稿、提出JSONの配布・共有可否は別途確認する。GitHubに生成HTML・実dev入力・実提出は入れない。

HTMLをローカルブラウザで開く。評価者のIDと証拠参照を本人が記入し、ケースごとに必要な語義・根拠・判定を入力する。空欄は未判定、明示した `[]` は空集合。状態を指定せずに残したケースは提出に含めない。草稿は自己端末内で保存・復元し、他の評価者の草稿や判定を閲覧しない。
入力した `submitted` / `defer` と理由に基づいて提出JSONを生成する。出力は既存の提出処理へ渡す形式に限る。辞書参照の実在性・入力形式・二名の独立性・専門能力・盲検・別裁定者は従来の正式手続きで確認する。構造的に受理できることを真正な専門家判定とみなさない。

既存dev curationの5軸（形態、出典、意味、項、構文）を保持する。語彙選択・語用論上の注意は理由欄に記入できるが、正式な候補単位評価の全軸・分母・固定test144を代替しない。評価者は固定スナップショットと許諾済み資料を別途管理者から受け取る必要がある。

## 公開テスト

```sh
node --check tools/dev_review_form.js
python3 -I -B -S tools/test_dev_review_form.py
```

既存公開consumer 5ファイルを固定し、合成メモリDBと同じJavaScript出力で実際の `curation_workflow.run` に接続する。テストは専門家の実提出・実辞書・実推論ではない。Node.jsは開発試験のみ。フォーム生成はPython標準ライブラリ、生成HTMLはブラウザ標準APIだけで動作する。新しいPython wheel、Cargo依存、ネットワークAPIは追加しない。

現行の独立管理者手順: [CUSTODIAN_HANDOFF.md](CUSTODIAN_HANDOFF.md)。正式品質基準: [EVALUATION_PROTOCOL.md](EVALUATION_PROTOCOL.md)。
