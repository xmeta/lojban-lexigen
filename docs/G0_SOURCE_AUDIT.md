# G0 基盤調査・権利・実行準備（#65）

## 2026-12-07 — G0権利方針の版付き追補（PR #128）

所有者確定方針は [G0_POLICY_DECISIONS_20261207.md](G0_POLICY_DECISIONS_20261207.md)、現在の受入判定は [G0 admission ledger v2](evidence/g0-admission-ledger-v2-20261207.json) を参照する。以下の従前記録は観測時点の履歴として保持し、現在の方針に優先させない。

- Project License Gate は独自コードに限定して成立（MIT、Copyright (c) 2026 xmeta）。root LICENSE を適用し、Cargo.toml の固定バイト列は変更しない（Cargo license metadata は未設定）。第三者・ファイル単位の通知調査は未完で、リポジトリ全体の配布許可を意味しない。
- [モデル成果物権利マトリクス v1](evidence/g0-model-artifact-rights-matrix-v1-20261207.json) は Qwen 3候補・Bekko 2候補、91件のファイルメタデータ（うち76件のモデルpayloadメタデータ）を固定公開証拠から投影する。実payloadの検証・実行許可・再配布許可はいずれも0。LFS pointer digest は実物検証ではない。宣言ライセンスと実成果物への適用確認、base checkpoint、変換・量子化来歴は別に扱う。
- 学習データは公開・再配布しない。再配布許諾が未確認という理由だけでモデル公開を一律禁止しない。派生モデルへの個別制約、契約、privacy/confidentiality は個別評価し、未評価を制約なしとみなさない。preflight は最終許諾ではない。
- 残り7ゲートは blocked。旧監査証拠・固定値・過去の成功/未達履歴は不変。正式G0受入、freeze、freeze_allowed、正式配布は未成立。旧台帳からの引継ぎ記録は各観測時点の記録であり、今回の新規実測ではない。

マトリクス SHA-256: `d62910e16d962b893ee9755167ea3aeb2f83debcdea112c30b1fcc3f828866ef`。台帳 SHA-256: `ac8d038939f904c3a3fb0577c7b09df1d719d893610f5ed999d75602c468e965`。

Independent review P2 (6217742374): whole-inventory synthetic preflight now requires per-payload applicable-license status, nonblank expression and evidence SHA-256 shape for both operations. A fixture digest is not authenticated permission; no authorization is granted. The historical pinned v3 synthetic fixture still reports eight blocked gates; the current versioned ledger reports seven blocked gates and only the scoped project-license gate satisfied. Prior unmerged projection hashes remain in commit ece9a0be6a381690c16223098f357b737f479b11.


2026-12-05。状態: **blocked / 静的調査部分完了**。親 #1、対象 #2 #50 #51、戦略C。正式受入・依存追加・資産取得・配布の承認ではない。比較版は [jbotci a331d2de77b4346393243434b4f9cfe40fb16864](https://github.com/int19h/jbotci/tree/a331d2de77b4346393243434b4f9cfe40fb16864) と観測時の [lexigen main 0b9d19d4959ff8d5b4de21143168a5fb4e7eb0d7](https://github.com/xmeta/lojban-lexigen/tree/0b9d19d4959ff8d5b4de21143168a5fb4e7eb0d7)。戦略Cの元比較版 dcadafa1155cdef3cd6986cd2093162852c888db は変更しない。

## C01 / 固定ソース調査 (#50)

以下のパスは全て上記jbotci commit相対。GitHub Contents APIによるUTF-8公開ソース取得、blob SHAを記録。Git blob SHAは配布物SHA-256ではない。

| パス | blob SHA |
|---|---|
| Cargo.toml | 8ac0fb147510bccbcb6556d6448672fb499ff632 |
| Cargo.lock | f56c905dd07440fd50fb411a4d1e590f556d1d1c |
| rust-toolchain.toml | 02b6208685177843e1582d2ae7d6e3bfdd84770d |
| LICENSE.md | b0c7ef8b981af27b07b67e1d7f3081728694a14c |
| THIRD-PARTY-NOTICES.md | 9ec6bcbbd778793d9daedd64d1d610d9e61acb71 |
| crates/jbotci-jvozba/Cargo.toml | 048a4171d3f4d5398ae399edce9398aac7ef9d85 |
| crates/jbotci-jvozba/src/lib.rs | 0062b77a3a7ccff70fe3572913535df09dc0d01a |
| crates/jbotci-morphology/Cargo.toml | c519bc74a396139f79670cb25c30ffff1c60feef |
| crates/jbotci-morphology/src/lib.rs | e0e04174b974466b58591028f9a611d1c153c2de |
| crates/jbotci-dictionary/Cargo.toml | 60bf995123c45451de0ad4c25d0281138a85baf1 |
| crates/jbotci-dictionary/src/lib.rs | b3f5cf477342ced60b6084bbb5caf2af72b7c1a8 |
| crates/jbotci-dictionary/src/import.rs | fbf321a011c5c44ab8a6fdb27d31ea356b59e19d |
| crates/jbotci-dictionary-data/Cargo.toml | 815088d606e5ba765c07aecadec76b6f636c29a2 |
| crates/jbotci-embeddings/Cargo.toml | e26cfbc95537546bc5b6371b3dd8f83572ed7459 |
| crates/jbotci-embeddings/src/lib.rs | 0ac0b3276ea9b01cca99b6daa0bcae4702b24747 |
| crates/jbotci-embedding-inputs/src/lib.rs | d794d3095a06975d253519fb707bfd622e1d1578 |
| crates/jbotci-f2llm-core/Cargo.toml | a46c9dcdec202629e15b4aba0a9a83861e47dd2c |
| crates/jbotci-f2llm-runtime/Cargo.toml | e816a4147a9f92b212df29d2190126dfb525e173 |

workspace 0.3.0 / edition 2024 / rust-version 1.96、toolchain指定1.100.0。実際のコンパイラ取得可能性・MSRV・nativeビルド・ABIは未検証。lexigen固定版は edition 2021 / rusqlite 0.32 bundled / serde / serde_json / sha2 0.10。移行コストは未測定。

### APIとfeature境界

- jvozba: `build_best_jvozba_detailed_within(mode, dictionary, raw_inputs, limits, cancellation)` → Result<JvozbaBuildResult,JvozbaError>。Lujvo/Cmevla、Word/DictionaryWord/FixedRafsi、rafsi/hyphen segments、max_pieces/max_placements/max_spelling_letters。無制限版もあるがlexigenでは使用候補外。 `decompose_lujvo_like` は Result<Option<LujvoDecomposition>,JvozbaError>。現行gismu-only 2〜6成分・未知rafsi拒否・独立逆分解・衝突検査を外側で保持。外部結果は規範goldではない。
- morphology: `lex_single_word`、`lex_single_word_shape`、`parse_lujvo_word_parts`、`analyze_valsi_with_options`、MorphologyOptions、方言/正規化/回復経路。native stacker、wasm別条件。回復解析を厳密合格として扱わない。
- dictionary: 借用Dictionary/DictionaryEntry、DefinitionId(u64)、EntryIndex(usize)、WordType、RafsiClaimKind、RafsiSource、`build_owned_indexes`。import featureはserde_json。dictionary-dataは別crateで埋込データ・build-time生成を伴う。語義IDと一時配列indexを混同しない。
- embeddings: default=[]、native-llamaはoptional llama-cpp-4 / llama-cpp-sys-4、metal/native-cpuは追加feature。デフォルトでもCLL/dictionary-data/embedding-inputs/f2llm-core/ureqを依存に含む。モデル・packの取得関数があるため、既存資産だけを利用するオフラインadapterに限定する必要がある。
- f2llm-coreはwindow/pooling規則、f2llm-runtimeはdefault=[]、native featureでwgpu等を選択（Linux Vulkan/GLES、Windows DX12/Vulkan/GLES、macOS Metal/GLES、wasm WebGPU）。本製品のP2ブラウザarmとnative-llama armを混同しない。
- rootにvendor版 annotate-snippets/llama-cpp-4/llama-cpp-sys-4 patch。llama.cppソース版 b8533、llama-cpp-4 0.3.0が固定ソースに記載。C/C++・build toolchain・native linkは別に監査する。

### 依存グラフの静的観測

Cargo.lock v4の878個のpackage tableを読み、各dependency文字列をname / version / sourceで一意解決し、指定rootから到達集合を計算（root自身を含む）。以下は各rootの**lock上の保守的到達集合**。feature/target/dev/buildの別をlockだけで解決できない。dictionary-data ↔ jvozbaのdev/build循環も含まれる。全行解決不能辺0。最小実行閉包や実リンク済みSBOMではない。

| root | 全 | registry | source未記載（workspace/vendor） |
|---|---:|---:|---:|
| jbotci-jvozba | 98 | 83 | 15 |
| jbotci-morphology | 76 | 66 | 10 |
| jbotci-dictionary | 80 | 67 | 13 |
| jbotci-dictionary-data | 98 | 83 | 15 |
| jbotci-embeddings | 312 | 282 | 30 |
| jbotci-f2llm-core | 34 | 30 | 4 |
| jbotci-f2llm-runtime | 182 | 177 | 5 |
| jbotci (CLI) | 434 | 399 | 35 |

再現: 固定Cargo.lockのGit blobを検証し、Python 3.11+標準tomllibでpackage配列を読む。各packageのdependenciesを上記3形式で照合し、DFS/BFSで訪問済みpackageを一度だけ数える。欠落/多重解決は失敗。次の段階では権利・資源成立後に対象targetとfeatureを固定し、隔離環境でcargo metadata --locked --offline / cargo tree --locked --offlineを取得、normal/build/devを分離し、実ビルドのSBOM・通知へ結合する。現在は実行していない。

### モデルpin（ソース宣言、原本未取得）

F2LLM-v2 upstreamはcodefuse-ai、GGUFはmradermacher。すべてQ4_K_M。出典はembeddings/src/lib.rsとembedding-inputs/src/lib.rs。

| モデル | upstream revision | GGUF revision | 次元 | 宣言bytes |
|---|---|---|---:|---:|
| 80M | f4a16a11c9f5c8c7e22694653de6ce75430f4538 | f39be191bbbd6d6f13894d53d63c8291d7b31182 | 320 | 79111968 |
| 160M | 60229594f9498ae44c553f1f8cebf32559bc8577 | a1f45469b2b9b3a2d0df7150fad56f65a37b8937 | 640 | 151808704 |
| 330M | e76f54804b54782f5bed93c09f63201e38a1a99b | 03158c3a78ea1c7a7eea2d6829c49e3f1d63f85f | 896 | 286198400 |
| 0.6B | 2b4159091278275a3b00d2c39095754d59d7d7de | 641cb8859b59035469cb7d93fbd96f61cd5be4a7 | 1024 | 396706560 |

宣言SHA256順: 46e6279206856868adf680ce25f23f6d4846610d0f54f6c527647ab48478a813 / 19db6aebaacc6d4f496cfa6226c31fca84e8f72935ee6444a3e25dc1dcc90645 / 7f3c03769de1436ad1f9014cb2872d2f7b5d8aa5f2322796c5070867c84dc254 / 6f106cf54671f2aadf32c5f0da600c5a7ac430404b6ccda097cb7c7a45021f4b。native vector space jbotci-native-f2llm-q4-k-m-windowed-2048-v3、最大window 2048、辞書文書コーパス vlacku-en と cukta-cll を区別。英語ベースの入力テンプレートは日本語armの品質証拠ではない。model/tokenizer/pooling/window/dtype/input format/辞書・文書hashを分離し、Bekko空間に混ぜない。

### 権利台帳・採否候補

| 資産 | 観測 | 判定・残件 |
|---|---|---|
| jbotci本体 | LICENSE.md MIT | 通知保持。第三者部分を自動MIT扱いしない |
| CLL | notices: colojban 1.3.7、UnCLL 1.2.16、公式1.1の系譜 | 公式CLL 1.1をlexigen規範維持。本文派生条件、PEG camxes MIT、付録の別権利を区別。方言差は#53で裁定 |
| Lensisku/Jbovlaste | noticesのpublic-domain宣言 | snapshot版/生成条件/全フィールドの適用範囲と個人情報除外が未確認 |
| フォント | notices SIL OFL 1.1 | 形態比較には不要、取り込まない |
| vendor native | notices MIT/Apache-2.0、llama.cpp/ggml等別通知 | 実選択feature、C++依存、組込み範囲、通知を別監査 |
| Rust推移依存 | lockのversion/checksum、noticesに配布用ライセンス一覧 | 対象閉包ごとの全件原本・選択式・通知・実リンク検証未達。noticesのみで許諾認定しない |
| F2LLM 80M upstream/GGUF | [upstream固定版](https://huggingface.co/codefuse-ai/F2LLM-v2-80M/tree/f4a16a11c9f5c8c7e22694653de6ce75430f4538)、[GGUF固定版](https://huggingface.co/mradermacher/F2LLM-v2-80M-GGUF/tree/f39be191bbbd6d6f13894d53d63c8291d7b31182) とも表示Apache-2.0 | 宣言確認のみ。実ファイル・変換来歴・通知・配布判断未達 |
| F2LLM 160M/330M/0.6B upstream/GGUF | GGUF固定版 [160M](https://huggingface.co/mradermacher/F2LLM-v2-160M-GGUF/tree/a1f45469b2b9b3a2d0df7150fad56f65a37b8937)、[330M](https://huggingface.co/mradermacher/F2LLM-v2-330M-GGUF/tree/03158c3a78ea1c7a7eea2d6829c49e3f1d63f85f)、[0.6B](https://huggingface.co/mradermacher/F2LLM-v2-0.6B-GGUF/tree/641cb8859b59035469cb7d93fbd96f61cd5be4a7) のカードはApache-2.0表示 | 3件の固定upstreamページは今回閲覧不可。実原本・変換来歴・通知・配布判断未達 |

採否候補（ADR 0002に従う）: まず現行独自実装を基準線に維持。CLI比較はプロセス隔離が容易だが、全依存・辞書の同梱/入出力・起動費用が大きくなり得る。jvozbaライブラリ比較は狭いAPIでキャンセル/上限を指定できるが、borrowed dictionary構築・方言・依存/ABIの整合が必要。独自維持は軽量・制約/来歴の管理が容易だが規則保守と独立照合が必要。価格・性能は未測定。#53で公開fixtureを用いる比較を設計し、#54の試作前ADRと実測後の採否を別に決める。F2LLMは#55/#56の独立候補、現時点で依存導入なし。候補を無条件に必須化しない。

## C02 / 辞書差分監査契約 (#51)

jbotci dictionary/src/import.rsはLensiskuRowを厳格deserializeし、公式rafsi/experimental_rafsiを区別する一方、null notes→空文字、規則的universal short rafsiを列から除く、wiki行除外、投稿者構造を保持する。したがってimport後構造だけで原フィールドの完全可逆性は得られない。lexigen src/store.rs（blob 30c27039c2b355726fb66e9bc4e9cd1e65d55d15）はRowとUNIQUE(source_id,sense_id)、snapshots/snapshot_sensesで出典を分離する。現辞書を変更しない。#52で移行判断を行う。

| Lensisku field | 現行/候補対応 | 方針 |
|---|---|---|
| definition_id | (source_id, sense_id) の出典ID対応 | u64を10進文字列として保持。配列EntryIndexやwordだけを主キーにしない |
| word / word_type | word / kind | 原値を保持し正規化語形と区別。brivla以外・experimental/obsoleteを明示 |
| definition / language | gloss / language | definition原文と派生glossを区別、言語はsnapshot manifestから付与 |
| notes | 別メタデータ候補 | null/欠落/空文字を区別。権利・個人情報を検査してから採用 |
| score | 別メタデータ候補 | 有限数、元の値を保持。意味信頼度へ読み替えない |
| gloss_keywords / place_keywords | 順序つき語・meaningの候補 | place番号は別根拠がなければunknown。欠落/null/空配列を区別 |
| etymology / jargon / selmaho | 別メタデータ候補 | 根拠つきの補助情報。索引への採否は#52 |
| rafsi / experimental_rafsi | (form, owner, standing, source) | 公式LLGとLensiskuを別比較、派生universal formsは規則由来と区別。両列・異所有者の衝突を報告 |
| user / username / realname | なし | 除外。原個人情報・識別hashを保存、ログ、索引、公開しない |
| wiki/未知field | 非語彙または未確認 | 集計/隔離。暗黙採用しない |

可逆性は許諾された非個人情報の投影に限定する。原本manifest (source_id, language, revision, raw_sha256, schema)、行ID、field presence、原値、変換版、除外理由を別に保持し、原値の復元は投影内のみ可能。元のJSON全体/投稿者情報は復元対象外。原本と比較対象のsnapshot SHAが同じ場合だけ実差分集計を行う。

公開合成ケースの仕様（実データではない）: source=fixture-ja, snapshot=fixture-A、definition_id 1/2は同じwordを持つ別語義、3は別word。比較側で1のdefinition同一、2欠落、3のdefinition異なる、4のみ存在、5は出典未確認。期待: 一致1、比較側欠落1、内容衝突1、比較側のみ1、出典不明1（出典不明は照合対象外、各行一分類）。rafsi fixtureでは同一owner/standing 1、片側欠落1、同一form異owner 1、同一form両standing 1を別集計。この合成ケースを tools/g0_dictionary_fixture.py に実装し、固定blob c7e48e558a33525b93bd77b6122cad09eed92884 と一致する隔離コピーで python -B -S g0-public-check-f14142c.py -v を実行、5/5成功（SHA256 11a11abac1797f7749f7d1b147d04773a296cd6a39672da05d0c8d2a76a1b5a2）。リポジトリでは python -B -S tools/g0_dictionary_fixture.py -v で再現する。実snapshot未照合につき、これらの数を実集計に使わない。

## G0の未達・安全な次工程

既存 [SOURCES](SOURCES.md)、[RELEASE_READINESS](RELEASE_READINESS.md)、[SLICE_S](SLICE_S.md) の証拠を正本とする。GitHub repository metadata上、`xmeta/lojban_peg_rs` と `xmeta/lojban-verified-logic` はprivate、`xmeta/lojban-lexigen` はpublic。非公開ソース/APIは未閲覧。private資産の提供主体は各repo owner/maintainer（現行所有者xmeta）であり、再利用・実行・改変・統合・公開範囲を個別に書面許可する必要がある。lexigenの固定mainにはroot LICENSEがなく、project owner xmetaのライセンス選択・範囲・通知・公開許可が必要。LLG公式宣言とmelnau/na'u回帰の既存確認は保持。

| 終了条件 | 現状・次の必要証拠 |
|---|---|
| #2 | LLG/CLL/歴史的取得hashあり。Lensisku全フィールド・英語dump権利、モデル実ファイルとの許諾結合、非公開Rust資産所有者の許可/API、所有者ライセンス、実依存監査未達。Cargo 48中46の既存監査、欠測2、通知候補欠落を保持 |
| #50 | 上記公開固定ソース、宣言モデルpin、API/保守的グラフ、採否候補。固定lock到達434件の機械可読台帳あり。全選択依存の権利・最小feature閉包・独立査読未達 |
| #51 | 対応契約と合成ケース仕様。許諾済み同一snapshot原本、実差分、合成fixture 5/5成功、独立査読未達 |
| 資源・真正実行 | 歴史的S host RAM 1406349312 Bで拒否、Q build/監査の3 GiB条件、native推論host/WSL最低6120513720 Bを保持。現在値は未測定。35 wheel/241117600 Bの実RECORD/通知/SBOM・外部権利35件全未判定。独立資源回復・原本固定後に既存audit入口→外部権利SHA→現Q専用導入→ABI、別資源gate後に推論 |
| 管理・受入 | #65/#2/#50/#51はOPEN。#72は観測時点未マージ・レビュー0件、関連文書の統合と最新HEADの独立査読/CIを要する。親Epic #1の正式条件不変 |

現在のlocal checkoutはGitコミットなし・多数の未追跡ファイルがあったため編集しない。公開GitHub固定版からの調査に限定した。実資産取得、依存導入、WSL起動、再probe、モデル実行、私有データ読取、権利承認代行を行っていない。実機証拠なし、gold0、freeze=false、正式gate=false。G0の完了には上記の真正証拠と独立査読/CI、ロードマップ・#1への同期が必要。

### 追加: lock到達集合と通知の照合

[evidence/g0-jbotci-lock-audit.json](evidence/g0-jbotci-lock-audit.json) に8 rootの到達和集合434件のversion/source/checksum/依存辺/上流通知のライセンス分類を保存した。固定THIRD-PARTY-NOTICESの生成付録635種類のname/versionを照合し、registry到達件数に対する通知掲載数はjvozba 71/83、morphology 55/66、dictionary 56/67、dictionary-data 71/83、embeddings 203/282、f2llm-core 26/30、f2llm-runtime 128/177、CLI 313/399。付録は配布物向けであり、dev/optional/別targetを含むlock到達集合との不足差は権利違反の証明ではない。全434件の実archive/権利は未確認。実選択閉包を確定してから通知・適用式・実原本を照合する。

F2LLMの固定ソース内のモデルpinは確認済みだが、実GGUFのSHA照合および変換・再配布権利は未達。モデルカードの宣言を正式な原本検証・許諾判断に算入しない。

## G0追加検証と実データ受入手順（2026-12-05）

### 公開lock台帳の再現

Python 3.11以上の標準ライブラリのみで [g0_lock_audit.py](../tools/g0_lock_audit.py) を実行する。固定jbotciの公開Cargo.lockとTHIRD-PARTY-NOTICES.md、既存JSONの3件を隔離コピーし、Git blobをそれぞれ f56c905dd07440fd50fb411a4d1e590f556d1d1c / 9ec6bcbbd778793d9daedd64d1d610d9e61acb71 / 72454b0d4792b879a2e38c2565df956b6ed95b51 と実照合した。Python 3.13.12で全878 lock項目・635通知名/version・8 root・434到達項目（全項目・全辺・通知分類・checksum）のJSON再計算が既存台帳と完全一致し、self-test 5/5成功。実archive/権利はfalseのまま。

```sh
python -B -S tools/g0_lock_audit.py --self-test
python -B -S tools/g0_lock_audit.py --ledger docs/evidence/g0-jbotci-lock-audit.json
# 固定commitの公開テキスト2ファイルを別途取得した場合のみ
python -B -S tools/g0_lock_audit.py --ledger docs/evidence/g0-jbotci-lock-audit.json --lock PATH_TO_PUBLIC_CARGO_LOCK --notices PATH_TO_PUBLIC_NOTICES
```

CIは固定JSONのGit blob、構造・到達数・権利未確認フラグを検証する。ネットワークで外部sourceを取得せず、原本との照合は上記別手順。lockは保守的上限であり最小実行閉包とは異なる。固定manifestの直接依存からjvozbaの実行候補はbityzba/dictionary/interrupt/morphology/serde/thiserror、dictionary-dataはdevのみ、bityzba contract_scannerはbuild依存。jvozbaを最初の狭い比較候補とし、dictionary-dataの埋込取得は必須にしない。morphologyにはnative stacker、dictionaryにはphoneticとoptional serde_json(import)がある。embeddingsはnative-llamaを外してもureq・CLL・dictionary-data等をnormal依存に含む。f2llm-core単体はdevice実行を行わないため、独自EmbeddingProviderと固定runtimeの候補を別に比較する。CLI全体434件・embeddings312件・jvozba98件のlock上限は導入費用の指標に限る。時間・RAM・性能は未測定。

実際の選択閉包は許可済み環境の隔離wrapper（固定commit/lock/target/feature）で記録する。まずx86_64-unknown-linux-gnu、jvozbaのdefault feature無し・辞書入力を外部で構成するarmと、CLI armを分離する。cargo metadata --locked --offline --format-version 1 --filter-platform x86_64-unknown-linux-gnu と cargo tree --locked --offline -e normal,build --target x86_64-unknown-linux-gnu を用い、実際に選んだroot/feature、normal/buildの区別、dev除外、workspace feature統合、vendor/native linkを確認する。metadata/treeの解決グラフと実buildのSBOMを別記する。未キャッシュ依存・権利・資源不足の場合は拒否して欠測を記録し、自動取得しない。#54の試作範囲ADR・#53の差分と比較後の採否ADRへ接続する。現時点で採用・ビルド成功は主張しない。

### 許諾済み共通snapshot比較入口

[g0_snapshot_audit.py](../tools/g0_snapshot_audit.py) は独立に作成・検査した二つの非個人情報投影を、各投影SHA256、各producer Git revision、共通source ID/言語/原本SHA256、真正な権利receipt参照SHA256、外部固定原本行数で照合し、集計JSONだけをstdoutへ返す。原辞書・DB・ネットワークを自動探索せず、出力ファイルも作成しない。入力は32MiB/100,000行上限。公開合成self-test 7/7成功。別途合成ファイルで実CLI正常集計1件、明示確認欠落/投影SHA不一致の拒否2件、入力byte同一と語彙非出力を確認。既存fixture 5/5を保持しCIに追加する。

投影schema 2: top-level keysは schema, arm (lexigen/jbotci), projection_stage (raw-import / selected-definition), producer_revision, source_id, language, snapshot_sha256, rights_receipt_sha256, source_row_count, excluded_counts, unknown_count, rows。各rowは正のu64のcanonical十進文字列 definition_id、word、word_type、definitionを必須とし、上表の許可された補助fieldのみを受ける。keywordsはword必須、meaningは欠落/null/文字列を区別し、その他のキーを拒否する。rafsi列は文字列配列、scoreは有限数（数値同値で比較）、欠落/null/空は別。未知field・nested contributor field・重複ID・異なるarm/原本/版/権利pin・不正censusを拒否。excluded_countsは non_word / unsupported_kind / malformed / rights_excluded の正整数集計のみ（selected-definition 段階に限り undefined / not_selected を追加し、未定義除外と順位選択除外を分離）で、known + unknown + excluded = 外部固定原本行数。両armの既知ID和集合も外部固定原本行数を超えた場合は拒否する。known ID unionで一致/欠落/衝突、unknownは照合対象外。provenance_unknown は両armの観測件数の和であり、原本の一意なunknown行数ではない。rafsiは同一word/form/standingの重複を集合化し、所有語とstandingの両方が衝突する場合はboth_conflict。欠落列/nullを別集計し、known行に列があることを原本全体の完全性とみなさない。除外・unknownの件数照合は個別の対応の真正性を証明しない。自由記述からの個人情報自動除去は行わないため、許諾済み・個人情報検査済みの投影以外は入力不可。

lexigenの既存normalize_community.pyは (source_id, sense_id=language:definition_id) とgloss=definition.strip()を生成し、補助fieldを省略する。固定原本のsource/languageとIDを対応させ、欠落した補助fieldは欠落のまま報告する。jbotci parse_lensisku_jsonはuser構造を要求するため、権利者の許可済み環境でのみ真正な原本を入力し、投影では投稿者情報を除く。許可がない場合、ダミーuserで真正実験の代替をせずBLOCKED。規則的rafsi除外・null notes変換などは実差分として観測し、仕様による差と不具合を別途裁定する。

```sh
python -B -S tools/g0_snapshot_audit.py --self-test
# 下記は独立した権利・プライバシー確認と2 armの真正投影作成後のみ
python -B -S tools/g0_snapshot_audit.py --confirm-authorized-local-projections \
  --left LEFT_PROJECTION --right RIGHT_PROJECTION \
  --left-sha256 LEFT_SHA --right-sha256 RIGHT_SHA \
  --left-revision LEXIGEN_COMMIT --right-revision JBOTCI_COMMIT \
  --source SOURCE_ID --language LANGUAGE --snapshot-sha256 RAW_SHA \
  --source-row-count ORIGINAL_ROW_COUNT --rights-receipt-sha256 EXTERNAL_RIGHTS_SHA \
  --stage raw-import
```

schema 2は両投影・CLIの比較段階を固定し、出力にstage・source ID・language・schema・既知ID和集合件数を含める。選択後比較は `--stage selected-definition` とする。schema 1は受け付けない。開発側の追加合成検証: 旧HEADでは同一原本census 4に対し相異なる既知ID 8を受理できることを再現。修正後self-test 9/9（既存7件、和集合上限・段階/選択除外の追加2件）、メモリ上の合成投影でCLI main呼出の出力bindingも確認。独立技術査読の再現指摘3件に対し、jbotci固定版のWordType 16種のみを両段階で許可し（wiki/未知種別拒否）、selected-definitionでは空定義および同一の正確な語形の重複を拒否する。raw-importでは空定義と同一語形の別IDを許容する。undefined / not_selectedを別集計し、keyword meaningの欠落と明示nullを区別する。上流ImportedKeyword.meaningはOption<String>で欠落とnullを同一化するため、取込後の投影からその違いを復元したとはみなさない。追加合成テスト3件で境界を検証する。段階と除外理由、順位選択勝者、原本でのfield presenceの真正性は外部custodianの証拠を要する。

このCLIは原本・権利receipt本体を読み込まず、外部の担当者が認証済みのハッシュを受け取る。合成receiptやハッシュの一致を許諾・真正性・G0受入としない。実データについては現在両armの適法な同一原本由来投影未提出、実差分欠測。原本取得・私有データへのアクセス・実行/配布承認を行っていない。

独立正式査読 #6201598428 の追加指摘への対応: 固定jbotci importerの語種別rafsi standing上限に従い、experimental/obsolete/nalvlaの公式列を拒否する。同一jbotci行における公式・実験列の重複は、両段階で拒否する。照合用キーは固定上流のLatin lookupで確認した範囲（ASCII、対応するアクセント、apostrophe alias、comma/period/空白）に限定し、両列がある場合の未対応表記は拒否してcustodian確認に戻す。原文を改変せず、別行・別armの衝突は従来どおり集計する。Cyrillic/Zbalermorna等の全上流converter互換性や実原本のrafsi整合性は未証明。投影は上流のderived rafsi除外後のstructured列を要求する。固定lock台帳だけにtext eol=lfを指定し、core.autocrlf=trueでcheckout-indexしたbytesも固定Git blobで照合する。入力bytesの一律改行正規化は行わない。開発側合成self-test 13/13、旧CLI受理から修正CLI拒否への回帰6/6、隔離Git checkoutでの台帳byte同一性と固定hash検証を確認した。修正後の正式独立再査読は別途必要である。

### 外部証拠と既存監査の引継ぎ

[evidence/g0-admission-blockers.json](evidence/g0-admission-blockers.json) は観測時点の未達・必要証拠・提供主体の台帳であり、権利receiptではない。既存native_runtime_rights_handoff.pyの35行権利worksheetやnative_runtime_audit_resume.pyの実監査入口を置換しない。権利判断者はwheel filename/SHA/source URLごとに実archive/通知とlicense_expression/approval_referenceを照合し、local_execution_authorizedとredistribution_authorizedを別判断する。既存のlocal-install-only receiptは局所的導入判断のみ。手続は [SLICE_S](SLICE_S.md)・[RELEASE_READINESS](RELEASE_READINESS.md) の資源・原本・失敗保持を維持する。プロジェクト所有者の本体ライセンス決定、非公開Rust API調査・公開可能範囲の許可、辞書/モデル/推移依存の真正な証拠は外部提出が必要。PR #73・#74は独立正式承認（metasquare-jp、review 6201892048 / 6202375609）とxmetaによるsquash merge、main push回帰まで完了した。観測main `330a0a9c219edbe94bb20623849428ace0408cbc`、tree `6f4f183556f928deba48df5017c10f7b3df020f1`。#73 main CI 47504891314 135/135、#74 main CI 47509900336 7/7・47509900319 135/135成功。詳細は[外部証拠台帳](evidence/g0-admission-blockers.json)。これはPR統合の実績であり、真正外部証拠・正式G0/v0.1受入は未達。G0外部証拠は未達のため #65/#2/#50/#51 はOPENを維持する。

追加の公開metadata照会ではF2LLM 160M/330M/0.6BおよびBekko a8m/a25mの各固定版tree/READMEを閲覧できなかった。既知のカード宣言を実ファイルの権利確認へ昇格させない。Bekko固定版はa8m c721113d59a1d91b447450324f51c4b3332c924a、a25m 44f0b8af0f487acd0ccf1a7cb7ae7a29a6dfc09c（BEKKO_REFERENCE.md）。

### 共通英語snapshotの具体的候補（公開メタデータのみ）

固定jbotci commitの `crates/jbotci-dictionary-data/data/dictionary-en.metadata.toml` (blob 5aeae07a05ac629808fe9e1a31a4b2904510db50) と同README (blob ce172ceda02ae4acfd2384a7570f4573b720b4a6)、build.rs (blob 3429d658d1bd2d7bb43ab71418c0d880f58d06d3) を照合した。原本JSONは取得していない。GitHub directory metadata上の原本blob c6987ba676a9b081456dc842806c667ff84588c0、19,116,612 bytes。上流manifestの宣言: Lensisku 2026-10-30T17:00:44Z、en / source jbo / positive_scores_only=false、SHA256 dbc9f4955001c4f42b2dd8258f1e9c6e2d0a789026fb50b7dd9ef3f90d605a8c、34,316定義→31,504埋込語。従来LL-EN 17,056行・SHA861e71...とは別原本であり、現行lexigen原本を置換しない。上流の取得経路は認証が必要で、匿名cached経路は同一exportを提供しないとのREADME説明。既存vendored原本を権利・個人情報処理の許可が得られたときのみ候補として扱う。

jbotci build.rs は全行のstructured rafsiを収集後、wiki/未定義行を除外し、score最大・definition_id最小の選択規則で1語1定義に縮約し、別来歴の抽出rafsiを合流する。upstream宣言差2,812は除外理由別の実測値ではない。比較前に同じ原本を両armに供給し、全行import段階とbest-definition選択後を別々に監査する。既存投影集計器は単一段階ずつ適用し、選択・未定義・非語彙・権利除外の理由別対応表をcustodianが外部提出する。抽出・規則導出rafsiは原本structured列に混入させず別来歴で監査する。上流manifestは真正な公開固定ソース観測であるが、原本bytes、実import、配布許諾、個人情報除外、lexigenとの実差分は未検証。G0受入はBLOCKEDのまま。


## 最新統合・公開manifest検証状況（2026-12-05）

### PR統合状態

- PR #73: metasquare-jp正式APPROVE review `6201892048`（対象HEAD `79100865a274f37b012ebdf25f417c562ab737d7`）。xmetaがexpected-head指定squash merge。merge SHA / main HEAD `5b1f272312ecef187e5616b6ea01a6aeb7409c0c`、main tree `9475a280b1864f997558f9514ea0066d3aa28225`。main push CI [47504891314](https://github.com/xmeta/lojban-lexigen/actions/runs/47504891314) 135/135成功。
- PR #74: #73統合後のmain `5b1f272312ecef187e5616b6ea01a6aeb7409c0c` をbaseとする。最初の統合候補HEAD `21f34660774559acdb97cf0a7cdcb0cb0f4184e2`（5ファイル差分）はCI成功後、PR #74の管理文書・G0証拠台帳を同一ブランチ上で追加同期した。現在の正確なHEAD/tree、最終差分件数、CI run、thread状態はPR #74の最新本文・GitHub checksを正本とする。最新HEADへの独立正式APPROVE成立前に統合しない。
- PR #74 review `6202027368` はGitHub上のstateがAPPROVEDだが、レビュー本文が旧HEAD `3d3b469e55d3006a07c4e5626c06bc97ebdac087` / 旧base `778500e9013416a537aed0c8f469efda0987676c` を明示している。従って新base統合後の現HEADへの独立承認としては扱わない。新HEADへの実装非関与者の正式再査読が必要。
- 利用者の明示指示により、COS専用操作 `ur_971vxj45tb7p` の完了登録はPRマージ条件から除外した。完了済みとは扱わない。GitHub上の独立正式承認・HEAD一致・CI・thread・base・mergeabilityの技術条件は維持する。

### PR #74の公開固定manifest出典照合

GitHub MCPで固定upstream `int19h/jbotci@a331d2de77b4346393243434b4f9cfe40fb16864` のworkspace親および8 root Cargo.tomlの9件を取得し、各Git blob SHAを台帳と照合、9/9一致を確認した。比較対象 `xmeta/lojban-lexigen@dcadafa1155cdef3cd6986cd2093162852c888db` のCargo.tomlもblob `4bf15c62c23ea84860e426ceee0dcd840c8962bd` が一致（1/1）。
- jbotci自身の `LICENSE.md` はblob `b0c7ef8b981af27b07b67e1d7f3081728694a14c` でMITを明示。
- `THIRD-PARTY-NOTICES.md` はblob `9ec6bcbbd778793d9daedd64d1d610d9e61acb71`。第三者データ、フォント、vendor native code、Rust依存は個別ライセンスと通知対象であり、jbotci本体MITだけで一括許諾されたとは扱えない。
- これらは公開manifestと公開ライセンス宣言の出典確認であり、35 wheel実archive、実選択依存閉包・リンクSBOM、辞書/モデル原本、個別再配布権、非公開Rust資産許諾、実性能の証拠ではない。
- 固定10 manifestを正確なupstream/comparison revisionから一時ディレクトリに再配置し、Python 3.13.12で `--self-test` 4/4成功、`--derive --sources` を実行。生成JSONのSHA256 `d9ff92d77a0cd692f0d6f5904d3b6020c5d5a82eadc3439656f78a036991737e` が固定台帳と完全一致した。再現用一時ファイルは検証後に削除し、Cargo・ネットワーク依存取得・private資産・payloadは使用していない。

### 現在のG0判定

この段落はPR #74時点の履歴観測である。後続PR #75までの現行統合・main観測点と独立統合記録は本書後段の「PR #75統合後の補足」および最新の `docs/evidence/g0-admission-blockers.json` を正本とする。G0の外部権利、実archive、実選択依存閉包、真正共通snapshot差分、資源回復はBLOCKEDのまま。


### wheel上流ライセンス原文の固定照合（2026-12-05）

sidecarでライセンス宣言の不足していた5パッケージについて、公開リリースタグの解決先commitからライセンス原文6ファイル（異なるblob 5件）を取得し、Git blob SHA-1と生byte SHA256を再計算した。上記台帳の `native-wheel-rights.public_source_license_evidence` に固定commit・path・blob・bytes・SHA256・原文種別を記録。Jinja2はBSD-3-Clause、markdown-it-pyは本体と移植元のMIT文書2件、mdurlはMIT文書内のJoyent/Node由来通知も保持、safetensorsとtokenizersは同一Apache-2.0原文を確認。固定タグとソース原文は実wheelのビルド来歴・archive全member・RECORD・NOTICEの完全性を証明しない。PyPI公開metadataとの対応は[Issue #65の先行記録](https://github.com/xmeta/lojban-lexigen/issues/65#issuecomment-7436467322)を参照。35件の実archive監査・真正なlocal execution/redistribution個別許諾はいずれも0/35のまま。公開ライセンス文書のみ取得し、wheel payload・モデル・辞書・private資産の取得や実行なし。


## PR #75統合後の補足: HTTPX/NumPy原文・PyPI artifact digest・release recipe（2026-12-05）

この節は、上記のPR #73/#74時点の統合記録を後続のPR #75まで更新する。PR #75は実装非関与のmetasquare-jpによる正式APPROVE review `6202461473`（対象HEAD `1e37ff3284a2da2848a592d8fd6c0e6f558cb725`、base `330a0a9c219edbe94bb20623849428ace0408cbc`、thread 0）後、xmetaがsquash merge。merge/main `691bf54c5becb559d91993b4640ef26383aabb06`、tree `a8ab8a0407a8175776d43e9e9a57aa162d8c81ef`。PR CI `47510625979` 135/135、main push CI `47511030999` 135/135成功。#74後のmain push CI `47509900319` も135/135成功。これは文書統合・回帰の実績であり、G0正式受入ではない。

### 追加の固定上流ライセンス原文4件

実装非関与worker-8が、固定upstream revision/path、raw byte size、Git blob SHA-1、raw SHA256を独立に照合し4/4一致を報告。先行6原文の照合は再実行していない。

| package/version | 固定revision / path | bytes | Git blob SHA-1 | raw SHA256 | raw保存状態 |
|---|---|---:|---|---|---|
| HTTPX 0.28.1 | [encode/httpx@26d48e0 LICENSE.md](https://github.com/encode/httpx/blob/26d48e0634e6ee9cdc0533996db289ce4b430177/LICENSE.md) | 1508 | `ab79d16a3f4c6c894c028d1f7431811e8711b42b` | `4ec59d544f12b5f539a3a716fd321ac58ccd8030b465221f2c880200cdf28d8d` | worker-8が固定GitHub base64から検証。workspace raw未保存 |
| NumPy 2.3.5 | [numpy/numpy@c3d60fc LICENSE.txt](https://github.com/numpy/numpy/blob/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/LICENSE.txt) | 1543 | `f37a12cc4cccf83af4517809791777e71c1df2a9` | `1be1df33863f97a7bc1c4d67980bd6c69c9a6fef0a5ee76e6ad6cb91e56e8491` | worker-8が固定GitHub base64から検証。workspace raw未保存 |
| NumPy 2.3.5 | [LICENSES_bundled.txt](https://github.com/numpy/numpy/blob/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/LICENSES_bundled.txt) | 974 | `b3d8aa8bed06eb259663551a13223bd851771b26` | `7fe52683ce840a3103e9cc82fe92252b2c533061ca4f9b8d6f3d4d835f7c32f9` | worker-8独立照合。workspace raw/base64保存済み |
| NumPy 2.3.5 | [tools/wheels/LICENSE_linux.txt](https://github.com/numpy/numpy/blob/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/tools/wheels/LICENSE_linux.txt) | 45244 | `db488c6cff47c30c2504069251d554963e27dfbd` | `a8683fdcd75a8dbd2cf7f638e5b77ada6c61a31f4cb1c8a77e7bfa9f40560442` | worker-8独立照合。workspace raw/base64保存済み |

保存先はCOS workspaceの `.g0-public-license-evidence-691bf54c/`。このうち上記2ファイルだけがraw/base64の両方で存在し、残り2件は独立検証報告と固定公開出典/hashのみ。全4件のrawが保存済みとは扱わない。worker-8のHTTPX確認ではhash/size/blobの値が出力された後、後続copyright文字列のCP932表示でUnicodeEncodeError（process exit 1）が起きたとの報告がある。hash不一致ではなく、workerは4/4一致と明示したため、出力エラーも証拠境界として記録する。原文はupstream sourceのライセンス/通知証拠であり、wheel内の同一文書・同梱・適用許諾を直接証明しない。

### NumPy release repositoryのbuild設定4件（ライセンス原文とは別種）

PyPIのNumPy 2.3.5対象wheelに表示されるpublisher commit `6003b1fd946d18026b4811d97478e02c70208c52` のrelease repository `numpy/numpy-release` から4設定ファイルを固定取得。xmetaがGitHub base64をrawへ復号し、Git blob SHA-1とraw SHA256を照合した。worker-8による独立検証の対象は上記原文4件であり、以下4設定ファイルはxmeta検証である。

| 固定source | bytes | Git blob SHA-1 | raw SHA256 |
|---|---:|---|---|
| [requirements/openblas_requirements.txt](https://github.com/numpy/numpy-release/blob/6003b1fd946d18026b4811d97478e02c70208c52/requirements/openblas_requirements.txt) | 59 | `c470bfa8f6add25129abe328dd5ab66e76e46c6e` | `03405a93d821dfad0b43dd9006e3cbfeb7cc5bd730a5141e10d3cf06f790ff73` |
| [cibuildwheel.toml](https://github.com/numpy/numpy-release/blob/6003b1fd946d18026b4811d97478e02c70208c52/cibuildwheel.toml) | 2146 | `2f389155aef2945e994227cfdf3e41880cc3d58e` | `b88418048bb3e2fcbca46c298494d8e03b54208e11dd12479bda21dcd942ba10` |
| [tools/wheels/cibw_before_build.sh](https://github.com/numpy/numpy-release/blob/6003b1fd946d18026b4811d97478e02c70208c52/tools/wheels/cibw_before_build.sh) | 2642 | `9a53282714bcbb562577e42e31d8e3efe8cb5205` | `4b576d1f8672715300e67e718d8abfa1bbc2cc2c15c69e6228bef642c7c85faa` |
| [.github/workflows/wheels.yml](https://github.com/numpy/numpy-release/blob/6003b1fd946d18026b4811d97478e02c70208c52/.github/workflows/wheels.yml) | 11917 | `e097f07ee3574b77cc069c6f5cbcc6d76be87c58` | `c8b9ffec0040406d3ebcd701cb741a59e4545424f5c7446aeca9d86672e95f4c` |

raw/base64は同じCOS workspaceフォルダの `numpy-release-*` と `.b64` に保存。これらはbuild recipe・workflow設定であり、ライセンス原文やwheel実物ではない。requirementsはscipy-openblas32/64双方 `0.3.30.0.7` を宣言し、通常のLinux x86_64経路はopenblas64、ILP64、manylinux_2_28、cp312 matrixを指定する。before-buildはNumPy source LICENSEへLICENSES_bundled.txtとLinux別通知を追記する。

Linux通知テンプレートはOpenBLAS BSD-3-Clause、LAPACK BSD-3-Clause-Open-MPI、GCC runtime GPL-3.0-or-later WITH GCC-exception-3.1、libquadmath LGPL-2.1-or-laterを列挙する。これはLinux通知テンプレートの宣言に限る。実wheel内の同梱、版、リンク、NOTICE完全性、対応する実バイナリは未確認。他OS・他配布物へ一般化しない。

### PyPIの対象wheel digestとprovenance表示

固定lock/worksheetの対象2行だけを照合し、PyPI release pageの表示を確認した。下表のbytesはlockの正確な値であり、PyPI画面のサイズ表示はHTTPX 73.5 kB、NumPy 16.6 MBに丸められている。PyPI側の正確なbyte数は別途取得していない。wheel payloadはダウンロードしていない。

| 配布物 | lock SHA256 | PyPI SHA256 | PyPI表示 |
|---|---|---|---|
| HTTPX `httpx-0.28.1-py3-none-any.whl`（73517 bytes） | `d909fcccc110f8c7faf814ca82a9a4d816bc5a6dbfea25d6591d6985b8ba59ad` | 一致 | provenanceなし、Trusted Publishingなし、twine/6.0.1 CPython/3.8.18 |
| NumPy `numpy-2.3.5-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl`（16606086 bytes） | `0d8163f43acde9a73c2a33605353a4f1bc4798745a8b1d73183b28e5b435ae28` | 一致 | Trusted Publishingあり。PyPI Publish AttestationはGitHub Actions署名、PyPIが2025-11-16に検証した表示。twine/6.1.0 CPython/3.12.9 |

NumPyの対象wheel attestationはpublisher repository `numpy/numpy-release`、publisher commit `6003b1fd946d18026b4811d97478e02c70208c52`、workflow `.github/workflows/wheels.yml`、run `19411238591` attempt 2、subject SHA256はlockと同一。PyPIは対象wheelをTrusted Publishingあり、GitHub Actions署名の**PyPI Publish Attestation**として2025-11-16に検証したと表示し、upload clientはtwine/6.1.0 CPython/3.12.9。これはSLSA Build Provenanceではない。PyPIの公開画面によるpublisher/subject表示とPyPI側検証済み表示を記録しただけで、こちらで署名を独立暗号検証していない（検証CLIはwheelを取得するためpayload未取得の本作業では実施しない）。publisher commitはrelease repositoryのcommitであり、NumPy source commitとは異なる。

さらに固定workflowの `SOURCE_REF_TO_BUILD` は可変 `maintenance/2.3.x`。workflowにはPyPI workflow_dispatch時の `check_version` jobがあり、同じsource refのcheckoutで `git describe HEAD` を検査してtagであることを要求するが、PyPI attestation画面は解決済みNumPy source tag/commitを示さず、参照run `19411238591` attempt 2のログも今回取得できていない。従ってpublisher workflow commitとartifact digestが結合しても、ビルド時にcheckoutされたNumPy sourceの正確なcommitまでは確定しない。実wheelの実体、同梱第三者component、実リンク閉包、通知・再配布義務を確定するには、許諾された実archiveと真正build input/provenanceが必要。

機械可読な補助台帳: [g0-httpx-numpy-public-artifacts.json](evidence/g0-httpx-numpy-public-artifacts.json)。この公開metadata evidenceを追加しても、35 wheel実archive通知監査0/35、local execution許諾0/35、redistribution許諾0/35、実選択閉包未検証、G0 formal acceptance falseは不変。sidecar宣言欠測をwheel内ライセンス文書の欠如と推定しない。

## 2026-12-05: 35-wheel public provenance and G0 evidence continuation

### Locked artifact census and public index results

The fixed wheelhouse lock remains SHA256 22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab: 35 artifacts, 241,117,600 bytes. This turn reused the existing HTTPX 0.28.1 and NumPy 2.3.5 public evidence and queried the other 32 PyPI-hosted distributions. For all 32 new queries, the release-specific PyPI JSON matched the exact locked filename, SHA256, byte size, and previously recorded source URL (32/32). Across the 34 PyPI-hosted wheels, the exact filename and SHA256 match is 34/34; exact API byte size was freshly checked for 32/34 because the two reused records only had rounded display sizes. The remaining torch wheel is hosted on the PyTorch CPU index, not PyPI; its simple-index entry matches the exact filename, lock SHA256, and previously recorded PEP 658 metadata sidecar digest.

PyPI Integrity API results: 14 of the 32 new distributions returned a provenance bundle; 18 returned 404. Including the prior NumPy attestation and HTTPX's lack of provenance, 15/34 PyPI artifacts have a PyPI Publish Attestation and 19/34 have no PyPI provenance. The 14 new attested distributions are annotated_doc, anyio, certifi, click, filelock, idna, jinja2, markupsafe, networkx, packaging, sympy, tqdm, transformers, and typing_extensions. The other 18 are fsspec, h11, hf_xet, httpcore, huggingface_hub, markdown_it_py, mdurl, mpmath, psutil, pygments, pyyaml, regex, rich, safetensors, setuptools, shellingham, tokenizers, and typer. Torch is a separate external index record.

All 15 PyPI Publish Attestations have a subject filename and SHA256 matching the lock, a publisher identity, a signature field, a certificate, and one transparency entry in the retrieved bundle. This is structural inspection and subject-digest comparison, not independent cryptographic verification. No attestation signature, Fulcio trust chain, or transparency inclusion proof was independently verified. No SLSA Build Provenance predicate was present in the 15 PyPI Integrity bundles. A Publish Attestation binds a publisher identity to an artifact digest; it does not, by itself, establish the source checkout, full build provenance, wheel members, native libraries, or rights.

For the 14 new attestations, the publisher certificate contains distinct Fulcio claims: Build Signer URI/Digest (.9/.10), Source Repository URI/Digest/Ref (.12/.13/.14), Build Config URI/Digest (.18/.19), and Run Invocation URI (.21). Build Signer identifies the instructions responsible for signing and may be a reusable workflow; Build Config identifies the top-level/initiating workflow. Source Repository Digest is an OIDC claim for the source repository the build was based upon; it is not, by itself, proof of the exact checkout used by each build job, and it must not be substituted for a separately checked-out package source revision. The legacy GitHub-specific OIDs .3/.5/.6 map to source-repository digest/repository/ref claims, not Build Config. GitHub run-attempt metadata was still available for three runs; all three completed successfully and their head SHA matched the Build Config Digest. The other eleven run endpoints returned 404. Twelve publisher tag refs currently resolve to their Build Config Digest; tag signature states are mixed (four verified annotated tags, three unsigned annotated tags, one bad-cert annotated tag, and four lightweight tags). Twelve workflows use the default event-ref checkout, so their source checkout is inferred from the inspected workflow code and event ref but is not SLSA-bound. MarkupSafe checks out an explicit inputs.tag and packaging checks out an explicit inputs.ref; neither input value is present in the Publish Attestation, so the actual build source commit remains unknown for those two.

### Fulcio certificate claim semantics

The collector preserves these fields independently, following the [Sigstore Fulcio OID directory](https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md):

| OID suffix | Fulcio claim | Meaning in this audit |
|---|---|---|
| .9 / .10 | Build Signer URI / Digest | Signing instructions; may be a reusable workflow |
| .12 / .13 / .14 | Source Repository URI / Digest / Ref | OIDC source-repository claim; not proof of a specific build-job checkout |
| .18 / .19 | Build Config URI / Digest | Top-level or initiating build instructions |
| .21 | Run Invocation URI | Workflow run and attempt locator |

Legacy GitHub-specific OIDs .3/.5/.6 are retained as source-repository digest/repository/ref claims, not reinterpreted as Build Config. The certificate's Source Repository Digest is not independently cryptographically verified in this audit and does not establish the package source checkout when the publisher workflow runs in a separate repository. For NumPy, the certificate identifies the publisher repository `numpy/numpy-release`; the wheel build separately checks out `numpy/numpy` through a mutable ref. Exact build-job checkout SHA therefore remains unverified.

### NumPy 2.3.5 source/build linkage

The NumPy wheel's PyPI Publish Attestation subject matches the locked CPython 3.12 Linux x86_64 wheel digest. Its publisher is numpy/numpy-release, workflow wheels.yml, publisher workflow commit 6003b1fd946d18026b4811d97478e02c70208c52, workflow ref refs/heads/maintenance/2.3.x, run 19411238591 attempt 2, and environment pypi. The certificate validity interval is 2025-11-16 22:48:40Z to 22:58:40Z. GitHub's run and attempt metadata endpoints now return 404, so run logs and job checkout SHAs could not be recovered. The certificate's Fulcio Source Repository URI/Digest/Ref claims (.12/.13/.14) identify `numpy/numpy-release`, with digest `6003b1fd946d18026b4811d97478e02c70208c52` and ref `refs/heads/maintenance/2.3.x`. This is the publisher workflow repository claim, not the `numpy/numpy` source checkout used by the build jobs.

The fixed publisher workflow commit is the same commit used for the four previously hashed release build-configuration files. The build jobs check out numpy/numpy using the mutable SOURCE_REF_TO_BUILD=maintenance/2.3.x. A separate check_version job checks out that branch again and requires git describe HEAD to identify an exact tag, but it does not bind or publish the build job's checkout SHA. The signed NumPy v2.3.5 tag resolves to source commit c3d60fc8393f3ca3306b8ce8b6453d43737e3d90. The next observed maintenance-branch commit is dated 23:27:56Z, after the attestation certificate interval. This makes c3d60fc the best-supported candidate, but it is not verified as the exact source commit used by the wheel build because the run metadata/logs are unavailable and the build/check jobs independently resolve a mutable branch.

The release README at the fixed publisher commit states that full build reproducibility is a long-term goal and that SBOM generation/shipping inside NumPy wheels is not implemented. The pinned Linux x86_64 recipe selects OpenBLAS 0.3.30.0.7 openblas64/ILP64 and configures appending LICENSES_bundled.txt and tools/wheels/LICENSE_linux.txt to the source LICENSE.txt. The Linux notice template lists OpenBLAS (BSD-3-Clause), LAPACK (BSD-3-Clause-Open-MPI), GCC runtime (GPL-3.0-or-later WITH GCC-exception-3.1), and libquadmath (LGPL-2.1-or-later). These are template/build-recipe facts only. Actual wheel members, linked library versions, notice completeness, and SBOM contents remain unverified; the Linux template is not generalized to macOS or Windows.

### Raw license-source persistence and metadata caveats

All four fixed upstream HTTPX/NumPy license/notice source files are now present in the COS workspace. The previously missing HTTPX LICENSE.md (1,508 bytes) and NumPy LICENSE.txt (1,543 bytes) were fetched from their immutable upstream revisions and verified this turn by raw-byte SHA256 and Git blob SHA-1. The two NumPy notice files already verified in PR #76 were confirmed present and sized, but deliberately not rehashed. tools/verify_public_license_sources.py provides a reproducible ASCII-only verifier that never prints license contents. The raw source files remain in the workspace and are not committed into this repository; the repository stores the manifest and fixed-source verifier.

The 32 release-specific PyPI JSON info records have both legacy license and SPDX expression fields blank for six distributions. The prior per-wheel PEP 658 sidecar audit has both fields blank for five. hf_xet is the difference: its per-wheel sidecar declares Apache-2.0 while the release-level PyPI info fields are blank. No non-empty legacy-license-string or SPDX-expression mismatch was found. Use per-wheel sidecar metadata for the specific wheel; do not treat release-level info as a substitute or as a rights grant. Four existing sidecars still lack License-File declarations.

### Historical acquisition, resource snapshot, and formal gate

The existing acquire-v1 receipt records a historical 35/35 digest acquisition (241,117,600 bytes), but also records permission_verified=false, installed=false, dependency_closure_verified=false, and an empty license inventory. This receipt is not a permission, install, dependency closure, or archive/RECORD/NOTICE audit. No wheel payload was downloaded, opened, unpacked, installed, or executed in this turn.

A new read-only Windows host snapshot reports 4,420,050,944 bytes available RAM (4.116 GiB): the 3 GiB build/audit RAM sub-gate passes, but the native inference threshold of 6,120,513,720 bytes fails by 1,700,462,776 bytes. GPU free memory was 4,738 MiB of 8,192 MiB. WSL memory data was unavailable from this shell. No build/model was run and no separate execution authorization was supplied.

Machine-readable evidence: docs/evidence/g0-35-wheel-public-provenance.json, docs/evidence/g0-third-party-license-source-verification.json, and docs/evidence/g0-resource-snapshot-20261205.json. Raw PyPI JSON/provenance responses and the PyTorch simple-index response are retained in the COS workspace with response hashes recorded in the manifest.

G0 remains NOT ACCEPTED: actual archive/RECORD/NOTICE audit 0/35, local execution authorization 0/35, redistribution authorization 0/35, gold0 true with zero gold rows, freeze false, formal gate false, and formal_g0_accepted false. Issues #1, #2, #50, #51, and #65 remain OPEN.

### CI wheel-execution safety

The existing Rust CI workflow contained a step that created a venv, downloaded/installed NumPy 2.3.5, and ran the Bekko/OpenVINO reference self-tests. Because per-wheel execution authorization remains 0/35, that step is now fail-closed with an explicit false condition. The workflow still compiles the new metadata-only collector and fixed-license verifier. The NumPy reference self-tests are intentionally skipped; a green CI job with that skip is not evidence of NumPy runtime acceptance or G0 completion. Do not re-enable the step until the exact wheel has a traceable local-execution approval and an explicit authorized attempt.

The existing native_runtime_wheelhouse.py --self-test uses temporary synthetic wheel files only; it does not open the fixed wheelhouse and is not actual archive evidence. The CI NumPy install/reference-test step is separately fail-closed.

## Common snapshot: 外部receipt metadata preflight

`tools/g0_common_snapshot_receipt.py --check-source-pins` は固定main b91e74dcの3公開Python sourceをSHA256/Git blob照合し、比較器の13-field censusをASTで確認する。`python -B -S tools/g0_common_snapshot_receipt.py --pins PINS.json --pins-sha256 EXTERNAL_SHA256 --rights RIGHTS.json --envelope ENVELOPE.json` は最大64 KiBの3つのmetadataのみを読む。pins schema 1には purpose=`local-common-snapshot-comparison-counts-only`、rights_sha256、envelope_sha256、expected_source（source_id, language, revision, snapshot_sha256, source_row_count）、expected_producers（lexigen/jbotci各identity, revision）、expected_artifacts（両armのSHA256）、expected_issuer、expected_evidence_kind（synthetic/external-claim）、expected_stage（raw-import/selected-definition）を外部固定する。rights schema 1は同purpose/source/issuer/evidence_kindと13 field各field/purpose/decision=allow/privacy_review=cleared/evidence_sha256。envelope schema 1は同purpose/source/evidence_kind/rights_receipt_sha256/projection_stageと2 projections（arm, producer_identity, producer_revision, artifact_sha256, source, rights_receipt_sha256, projection_stage, fields）。既存g0_snapshot_auditの順序とscopeを保持する。

これはmetadataの相互整合性検証のみ。権利issuer本人性、各field証拠本体、producer独立性、source/artifact実bytes、projection header、実比較は未認証。成功も comparison_authorized=false、formal_g0_accepted=false、actual_comparison=null。既存比較器を自動起動しない。31合成試験、固定公開source 3件。実原本・実権利receipt・実projectionを取得/読取しない。G0 Common snapshot/Dictionary rightsはBLOCKED、既存のTorch/model/PyYAML/host証拠および他6ゲートも変更なし。

### 選択依存閉包・事前登録済み測定計画のmetadata preflight（2026-12-06）

`tools/g0_selected_closure_receipt.py` は固定公開source 8件をraw SHA256/Git blobで再検証し、外部pin付きtarget/profile/environmentとreceiptのroot・artifact/PEP658 identity・全宣言edge census・明示marker/version claim・到達性を照合する。unknown/missing/duplicate/unreachable、inactive無条件edge、未対応のextra/direct URL active edge、native/runtime昇格を拒否。Bekkoのonnxruntime、historical admissionのcharset_normalizer/requests/urllib3不足も拒否する。合成無条件edgeのみのfixture 33 nodes/705宣言/41 active edgesは解決済み実閉包ではない。30試験（Windowsでは実symlink試験のみ権限不足でskip、mock拒否成功）。`--check-source-pins` または `--receipt PATH --receipt-sha256 SHA --target PATH --target-sha256 SHA`。入力は2MiB以内の事前screen済みmetadataのみ。PEP440/508意味解決、環境/producer認証、実artifact/native/runtime/SBOM/権利は未検証。

`tools/g0_measurement_plan_preflight.py` は固定公開source 3件、既存preregistration validator、外部固定manifest/arm registry/dev baseline claim/plan/independent registration digestを結合。dev96（6×16）、独立test144 commitment（6×24）、同一arm設定・環境・dev結果digest、外部指定seed、10,000 paired bootstrap、cold>=20、warm全query固定順3回、batch1、全stage/別測定/環境項目、固定品質閾値、外部budget/反復/warmupの欠落・矛盾を検査する。`--check-source-pins` または `--bundle PATH --bundle-sha256 SHA --manifest PATH --registry PATH --baseline PATH --plan PATH`（各64KiB以内のpublic metadata）。29合成試験。dev結果本体・独立登録主体・query order/warmup証拠本体・予算承認は未検証で、数値は合成fixtureまたは外部宣言に限定し、正式予算/seed/反復を決定しない。正式実測0、test144アクセスなし、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false、全8 G0ゲートBLOCKED。既存台帳・v1/v2製品コードは不変。
