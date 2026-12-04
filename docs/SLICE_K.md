# スライスK — 匿名観測変換と実用意味CLI隔離経路

## 管理者側参照実装（#8）

`custodian_observation_reference.adapt` は数値のみの匿名query観測を、Jの `custodian_result_builder.build` が利用する群eligibility・arm十分統計へ変換する純粋関数。6層各24群、群・queryの共通宇宙、固定gold件数・項rubricを外部canonical SHAで拘束し、arm registryは事前登録manifestのmodel configuration SHAに対応する。群内件数が同じでもquery交換やgold件数変更を拒否する。私有群ID、query ID、私有anchorは公開集計に含めない。CLIは合成 `--self-test` のみ。

取得gold件数・総gold数・初回正解順位からRecall@1/5/20、Hit、MRRを別々に導出。J契約に対応するMRRはtop20限定（正式評価契約r1はcutoffを明示していないため正式比較前に確定が必要）。21,168通りの順位/累積件数境界と追加負例を検証。保留と未実行、採用0と誤採用0、実候補数と固定query数を区別。項の一部未裁定はquery rubric全体を欠測として扱う。overlay membership 0/1はadapter内規約で、正式独立overlay観測を代替しない。

独立事前査読P1（誤採用と適切回答の同時成功、唯一の造語候補が形態・rafsi不正でも適切成功）を修正。適切existingには誤採用0、適切novelには同一候補の意味1/形態違反0/未知rafsi0が必要。項rubricが対象なら完全な妥当判定が必要。これらは必要条件であって、選択候補との実際の結合・人間裁定の真正性を証明しない。その他回答の成功は根拠のない状態では認めない。補助指標未実装はnull、正式gate false。合成7/7（J builderへの全arm接続含む）。実test144は未生成・未閲覧。

## 開発証拠r4（#8）

`development_commitment_r4.py` はJのv2内容を固定原本から再構成し、r4→r3→r2→r1→Gの履歴、実辞書上の裁定記録、r4のsummary再計算、E2E証拠とELF/露出v6の結合を検査する。原本v1/v2を変更せず、固定 `.local-slice-k/commitment-v3/development-commitment.json` に排他的生成。合成3/3、実生成成功。SHA-256 `996ace706de9cfb7ab65877aaa606395730c21affc4135f05ef684fe58c25396`。r4 96群1884候補、全ambiguous、正式gold0、露出467。公開は件数とSHAのみ。旧v2が必要であり、独立保管・許諾・人間裁定を認証しない。

## 意味CLIの実用改善（#5/#6/#9）

`local_semantic.py` のinfer requestおよびworker responseを、通常ファイル・8MiB上限・bounded read・重複JSONキー/非有限値拒否に統一。異常requestはモデル依存import/ロード前に拒否。異常responseは最新baselineに戻す。Linuxで明示した `.local-*` ELFとSHA-256を検証して使う `--native-elf` / `--native-elf-sha256` を追加。既定のtarget経路は維持。明示SHAは外部固定値と照合する利用者の責任であり、OS隔離や実行中の改変耐性を単独で保証しない。Python自己試験12/12。

Rustソース変更なし。Jの15ソースSHAを全照合し同一ELF `5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726` を使用。WSL `unshare -Urn`、親子namespace相違、loのみ、IPv4経路0。実辞書15,685語義、既存露出query、a8m保存済みvector/index等の8原本pinを前後照合。ホストRAM 5,950,676,992 B、CPU45.0%、disk 16,071,254,016 B、GPU空き4181/8192MiB。初回のroute行数検査は空行の扱いで起動前拒否、Jと同じ非空route行判定に訂正して新規出力先に実行成功。

| 実CLIチェック | 結果 |
|---|---|
| lexical baseline | 成功、未承認 |
| a8m hybrid | validated_index、未承認 |
| 4Bモデル不在 | 非LLM fallback、未承認 |
| 不正索引 | 非LLM lexical fallback、request SHA一致 |
| ELF SHA不一致 | 拒否 |
| stale明示選択 | 拒否 |
| 8MiB超過request | モデルロード前拒否、出力なし |

実証原本 `.local-slice-k/semantic-v1/evidence.json` SHA-256 `14cd25c7676836a0991684bc3d564fda53ae5230d44a4de7653ef92fda7b0096`。runner source SHA-256 `d6f0d9aaf4c0a55e0cc43e0c550fda3c1eac6f4b01f5e45d4ec96306c68792a1`。scopeは限定7チェック。新規露出・新規モデル推論・外部LLM API呼出なし。単発実行時間は正式cold/warm性能計測ではない。

## 独立参照と残件

固定独立参照のK v3はCPU56.2% > 50%で起動前拒否。証拠 `.local-slice-k/reference-attempt-v3.json` SHA-256 `f523ccf5ccf6777c4379e1930388e0c035f3813b1948b055e3b45c230b24a792`。形態0/6・構文0/7観測は欠測であり成功ではない。資源上限不変更。正式gold0、独立管理者・専門家2名以上・別裁定・許諾、固定test、全機能offline、cold20/warm3、品質制約付きPareto、リリースは未達。1.7B timeout240秒、4B未取得、cold8/20を保持。全Issue open。

## 再現（新規出力先のみ、原本非公開）

```
python -B -S tools/custodian_observation_reference.py --self-test
python -B -S tools/development_commitment_r4.py --self-test
python -B -S tools/development_commitment_r4.py
python -B tools/local_semantic.py self-test
# 固定原本・J ELF・ホストCPU/RAM/disk/GPU条件確認後のみ
wsl -d Ubuntu -- bash /mnt/d/Codex/lojban-lexigen/tools/offline_slice_k_semantic.sh
```

固定出力が既に存在する場合は拒否する。既存証拠を削除して再実行しない。開発側に私有testを渡さない。公開差分はコード・合成fixture・集計・SHAのみ。
