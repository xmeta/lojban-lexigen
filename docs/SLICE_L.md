# スライスL — 観測から公開評価までの統合・意味worker要求検証

## 評価経路

`custodian_evaluation_runner.evaluate` は独立管理者内で K adapter→J builder→canonical schema2 bytes を構成する。外部固定 query/arm/group/overlay/manifest/開発/露出/評価契約anchorとseedを引き継ぐ。CLIは合成 `--self-test` のみ。実CLI validatorと公開改訂r1/r2へ渡す合成往復、10,000回paired bootstrap、8件の公開JSON負例を実行した。

`appropriate_consistency` は適切回答成功数の上限として、既存語の観測済み正採用数＋min(造語回答数、観測済み意味成功候補数、観測済み形態適格候補数、観測済み既知rafsi候補数)を検査する。項評価対象でない正解可能query数＋観測済み妥当項query数も上限。群・層・全体で適用し、欠測を成功の根拠にしない。Kの個別観測契約における必要条件のみ。同一候補への各軸成功の結合、選択候補、評価者の真正性は周辺集計から証明できない。`appropriate_answer_joint_evidence_verified=false`。正式ゲート・freezeはfalseのまま。MRRはtop20限定で正式契約r1のcutoff確定が必要。旧schema1は構造検証のみ。

初回担当試験: validator15/15、builder7/7、runner2/2。独立事前査読では合成23,328観測を列挙、K有効2,224全てL受理、誤拒否0、8負例を意図した上限で拒否（重いbootstrapは再実行せず）。実testは未生成・未閲覧。

## 意味workerの実用経路

`local_semantic.validate_worker_request` はモデル依存import前にRust Request v1 / Allowed / Rowの順序でSHA-256を再計算し、schema、query/hints、辞書/provenance、検索mode、候補数・連番ID・語義重複・gismu種別を検査する。既存worker出力先もモデルロード前に拒否。SHAは内容同一性であって外部認証ではない。最終決定はRustの最新要求に対する検証を維持する。自己試験13/13。

`offline_slice_l_request.py/.sh` は軽量なPythonのみの通信隔離経路。J Rust source SHA15/15一致、J ELF SHA `5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726`。固定7原本の前後pin、保存済みE/F実要求4件・候補延べ144件を実辞書15,685語義のreadonly snapshotと照合。既存露出内のquery/hintsのみ。改変digestの実infer-worker subprocessは依存import前にValueErrorで拒否、出力なし。親子namespace相違、loのみ、IPv4経路0。新規モデル推論・Rust実行なし。追加露出0・外部LLM API0。保存済み成功推論を新規実推論と混同しない。

実証原本 `.local-slice-l/request-v1/evidence.json` SHA `9461a1de096be0b36c9ca23377b350e3b3ef94b57e54bb43644f25ad0ce626a3`。実行runner SHA `e4faf05cb3af45509f7ef759caeab4000fdeacb754ccb8335a0ff57de5db2b7f`。J/Kの原本を改変しない。新規実行は固定出力未作成時のみ。公開はコード・合成fixture・集計・SHAのみ。

## 資源と残件

今回観測RAM 1,248,063,488 B、CPU39.2%、disk16,062,644,224 B、GPU空き4261/8192 MiB。重い実行は最低RAM3GiB未達のため起動せず。前回WSL標準Pythonにはtorch/transformers/ORT/OV等なし。独立参照v4 RAM不足、v3 CPU超過、形態0/6・構文0/7欠測維持。1.7B timeout240秒、4B未取得、cold8/20維持。正式比較、全機能offline、gold、専門家、許諾、release未達。[管理者引渡し](CUSTODIAN_HANDOFF.md)。

```
python -B -S tools/custodian_evaluation_runner.py --self-test
python -B tools/local_semantic.py self-test
wsl -d Ubuntu -- bash /mnt/d/Codex/lojban-lexigen/tools/offline_slice_l_request.sh
```

最後のコマンドは固定原本があり未使用出力先の場合のみ。既存結果を削除して再試験しない。
