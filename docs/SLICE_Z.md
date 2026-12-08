# スライスZ：オフライン単一要求の概念提案（既存語優先・辞書層分離・軸別状態）

## 目的と位置付け

Epic #1 の製品目標は「日本語の概念を入力し、既存語優先で、必要な場合のみ形態検証済み lujvo 候補を提示し、語義・構成語・項構造・例文・出典・検証状態を出力、利用者承認で独自辞書に登録」である。従来の CLI は `lookup`・`compose-multi`・`analyze`・`approve-multi` が別要求で、次の欠落があった。

- 逐語検索の結果を常に `ambiguous` と表現し、完全一致か弱い候補かを区別しなかった。
- 日本語の FTS は 1 文字単位のため、単一文字の偶発一致も「既存候補」として造語を止めていた。実データで「イケメン」は無関係な語義 20 件を返し、合成候補を提示できなかった。
- 基礎形態・既存 snapshot・独自承認辞書・生成候補を一つの応答で区別する層情報がなかった。
- 形態・構文・意味・項・承認を独立軸として同時に返す単一 envelope がなかった。

本スライスは製品側の欠落のみを埋める。正式評価・独立査読・性能受入・配布を主張しない。

## 契約

```sh
cargo run --locked --offline --release -- concept DB GISMU RAFSI QUERY [ROOT...]
```

- 辞書は `open_lookup_readonly`（既存 version 1 のみ、作成・移行なし）。`concept` は読み取り専用で、DB bytes を変更しない。
- 候補探索は 1 つの snapshot 内で行う。
  - 非 CJK 入力: 既存の語形・gloss 完全一致と FTS token 検索（従来の順序）。
  - CJK 入力: 語形または gloss に**入力全体が連続部分文字列として現れる**行のみを候補とする。1 文字だけの FTS 一致は `retrieval.weak_character_match_count` として件数のみ報告し、候補・造語抑止の根拠にしない。部分一致は構文解析でも意味同定でもない。
- `outcome`:
  - `existing`: 完全一致（語形または gloss）が 1 件。`selected_existing` と `definition_hypotheses`（出典付き項・例文の未検証草案）を返す。
  - `ambiguous`: 完全一致が複数、または連続部分一致が 1 件以上。候補を全件返し、選択しない。
  - `proposed`: 候補ゼロかつ ROOT 指定時。固定 gismu/rafsi から決定論的に生成し、`generate_multi` の結果を語形の辞書衝突で除外し、各候補を再度 `decompose_multi` して**一意逆分解**を確認したものだけを返す。
  - `abstain`: 候補なし・ROOT なし、全候補が辞書衝突、逆分解不一致、または形態拒否。未知 gismu・rafsi は候補を出さず `validation.morphology=rejected`。

`dictionary_layers` は次の 4 層を実データから分離する。編集上の「公式」「共同体」といった権威ラベルは推測せず、`imported_snapshot.sources` の manifest（source_id、canonical_url、revision、license_status、snapshot SHA256、row_count）で出典を特定する。

| 層 | 内容 |
|---|---|
| `base_morphology` | 固定 gismu/rafsi と SHA256、`MULTI_MORPHOLOGY_SCOPE` |
| `imported_snapshot` | 取込済み語義の件数と全 manifest |
| `local_approved` | 利用者が承認したローカル語義の件数 |
| `generated_candidate` | 生成候補。`stored=false` で、承認まで辞書に存在しない |

`validation` は `morphology`（pass/rejected/not_applicable）、`round_trip`（unique_verified/partial_unique_verified/round_trip_failed/not_applicable）、`syntax`・`semantic`・`place`（いずれも `unknown`）、`approval`（`unapproved`）、`quality`（`unmeasured`）を独立に返す。項・例文は `semantic_detail` の既存 conservative 草案（marker 抜粋、head 仮説、existential テンプレート）を再利用し、`unverified` のまま返す。末尾根を head とするのは仮説であり、複数辞書が同語を定義する場合は最大 3 語義分を並記して 1 つを暗黙選択しない。

## ローカル観測（2026-12-08、開発用・正式評価ではない）

固定済み辞書 `.local-slice-c-dictionary/store.sqlite`（LLG-G 1,342 / LL-EN 12,795 / LS-JA 1,548 = 15,685 語義、SHA256 `a44da37f42865ba7a112bbcbe52e98603f4a7dee1912b32d6cc6da84aa6ca17a`）と固定 gismu/rafsi（`f2fc4cff…` / `31b90a85…`）を使用。release build、Windows。

| 操作 | 結果 |
|---|---|
| `concept … 走る` | `ambiguous`。連続部分一致 1 件 `bajra`（LS-JA `ja:39239`、`$x_1$…走る` の項 marker 付き）、1 文字のみの一致 19 件は非候補。 |
| `concept … イケメン melbi nanmu` | `proposed`。生成 6 件・辞書衝突 0、全件 `unique_verified`（`melnau`、`mlenau` など）。項・例文草案 18 件（候補 6 × head 語義 3）。 |
| `concept … 未知語xyz` | `abstain`。 |
| `concept … 未知 melbi bogus` | `abstain`、`morphology=rejected`（未知 gismu）。 |
| `approve-multi … melnau 美男子 local-1 melbi nanmu --approve` 後の `concept … 美男子` | `existing`、`layer=local_approved`、履歴 revision 1、候補除外（衝突 1）。 |

- 読み取り専用 `concept` 呼出し前後の DB SHA256 は一致（`a44da37f…`）。承認後のみ変化（`ff1b6f2c…`）。
- 単発レイテンシ（プロセス起動・15,685 語義の層集計・SHA 計算を含む、n=20、同一機・同一 build）: 既存語経路 median 78.714 ms / p95 100.790 ms、提案経路 median 89.525 ms / p95 111.904 ms。実行間のばらつきがあり、正式性能・cold/warm 分離・競合条件の測定ではない。
- ローカル証拠 `.local-runtime/concept-demo/evidence.json`、SHA256 `5a45be550ffa9111e2b996688ea46f6d5036be898260d529d2fdefd9f3ce87bd`。辞書・証拠は非公開のローカル資産で、リポジトリに同梱しない。

## 固定 source pin の更新

`concept.rs` は製品バイナリのソース集合に含まれるため、`tools/native_product_build.py` の Q source manifest を 16 ファイルから 17 ファイルへ更新した。新 manifest `tools/native_product_q_source.sha256` の SHA256 は `82ad17cc1476f8c5befb4d6df1318d41f94f61e659ca0f972044d0f53a5eb9b8`（commit 済み LF blob から生成）。レビュー後の `src/concept.rs` 差分に合わせて再固定し、現在は `6f219f4592a6072610f91c1688af129623db9e8b59aa088b38dfcb60f7fef199`。旧 16 ファイル manifest（`4a03adc6…`、main `3b3bdb5`）と R/V/W/X の既存外部 pin は履歴として保持し、変更しない。これは source-pin の再固定であり、実 build・lookup・receipt・性能の証明ではない。

新しい source module の追加と `src/lib.rs` の変更に伴い、J→Q の source差分を検証する `product_native_decision_replay.source_delta` の期待集合（changed に `src/lib.rs`、added に `src/concept.rs`）を更新し、その runner blob を固定している CI 対象層（`product_user_query` / `product_native_user_adoption` / `product_user_query_adoption` / `product_native_user_lifecycle` / `product_user_query_lifecycle`）の pin を現在の LF blob へ更新した。`product_user_adoption_v2` / `product_user_query_resolve_v2` / `product_user_query_dismissal_v2` と `docs/evidence/` の記録済み receipt pin は過去 bundle の証拠であり、書き換えない。self-test を持たない層の pin は CI では検証されない。

## 検証

```sh
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
```

- `src/concept.rs` の 4 テスト: 既存優先・1 文字一致の非候補化・連続部分一致・保留、決定論と一意逆分解・未知 gismu 拒否・辞書衝突除外、読み取り専用と入力拒否、`local_approved` 層と承認証拠。
- 既存 suite を含め全 46 テスト成功（lib 25〔うち concept 4〕、CLI 2、product_public_fixture 15、resident 4）。fmt/clippy 成功。
- レビュー整理: トップレベルの `morphology_scope` / `gismu_sha256` / `rafsi_sha256` は `dictionary_layers.base_morphology` と同一だったため削除し、`source_hashes()` の二重呼出しも解消。`new_candidate_count`（`new_candidates.len()` と同値）を削除。`round_trip` の分岐内二重代入を1箇所に統合し、exact 一致行の探索を1回にまとめた。CJK の弱一致除外は `HashSet` 化。JSON の `outcome` / `existing_candidates` / `existing_evidence` / `new_candidates` / `validation` などの契約キーは変更しない。
- `src/store.rs` の `search_substring` は `search_scoped` と同じ行マッピングを持つが、共通化は `src/store.rs` の digest を埋め込む合成系ツール群（`native_lexical_resident.py`、`product_synthetic_indexed_core_v5.py`、`run_product_synthetic_*`、`run_product_managed_entry_v1.py`）の一斉再ピンを要求するため、本スライスでは見送り。同様に `compose-multi` の既存優先フローとの統合は `compose` の出力契約を変えるため対象外。
- 実データ確認は上記ローカル手順のみ。CI・独立査読・正式評価は本スライス作成時点で未実施。

## 限界と残存条件

- 部分一致は文字列包含であり、形態素解析・語義同定・kana 正規化・活用仮説を含まない（別経路の `tools/product_ja_ranking_v1.py` は持つが、本 Rust 入口には未統合）。1 文字概念や表記ゆれは未対応。
- `existing` は snapshot 内の表層一致であり、意味的同値の証明ではない。snapshot 欠落は言語的不在ではない。
- 項構造・例文は未検証草案で、head 仮説・marker 抜粋のみ。構文・意味・項の正式判定、モデル推論、候補選択は未実装（`analyze` 経路は別）。
- 承認はローカル辞書への採用であり、標準辞書への登録でも専門家認定でもない。複数候補の比較・差分提示、却下理由の保存、一括登録は未実装。
- 正式受入は未達のまま: 独立 dev96/test144、専門家 2 名以上、固定閾値（Recall@5 ≥95% 等）、正式性能・資源、完全オフライン（モデル経路）、G0 8 ゲート（現状 1/8 成立）、配布条件。gold_set_count=0、freeze_allowed=false、formal_g0_accepted=false。
- Epic #1 は未完了のまま。本スライスは #1・#9・#69 の製品機能（単一のオフライン概念提案と層・軸の明示）を前進させるが、#1 の残りの受入基準（固定評価・独立査読・実測・配布）を満たさない。
