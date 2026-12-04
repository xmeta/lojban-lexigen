# スライスH：開発評価実行・裁定履歴・通信隔離E2E

状態: 部分実装。正式240群・人間専門家による評価・test freeze・正式性能/品質/配布・リリースは未達。PROJECT_GOALと評価閾値を変更しない。既存G測定・DB・索引・原本を保持する。

## 1. 開発評価runner・監査履歴 (#3/#5/#8)

Rust dev-retrieve DB INPUT は dev scope・96群・6層各16・case/groupの一意性・入力上限・corpus/provenanceを検査し、単一read snapshotで語義ID単位の上位20 lexical検索、文脈がある場合の同一候補内RRFを実行する。新規read-only接続はschema v1を要求し、DB初期化/移行/承認overlayを禁止。出力に自動採用・goldは含めない。単体CLIのdevラベルのみでは来歴を証明しないため、実開発評価は以下のwrapperを使用する。

tools/dev_evaluation.py は固定済みdev草案・pilot SHA、再構成された17-field intake、現DBと出典、個別提出、暫定裁定、露出を既存curation_workflowで再検証。直前のstate raw SHAを外部アンカーとして要求し、削除・露出消失を拒否、変更は理由付き新revisionへ。過去の原本は変更しない。連鎖の外部保全と正当な担当者によるanchor管理は必要で、ハッシュだけで実在・改竄防止・専門家能力を保証しない。開発側へtest/goldを渡さない。

```
python tools/dev_evaluation.py --self-test
python tools/dev_evaluation.py --intake .local-slice-g/dev-curation-intake.json --draft .local-slice-e/dev-draft96.json --pilot .local-slice-e/dev-pilot.json --exposures .local-slice-g/exposures-v3.json --db .local-slice-c-dictionary/store.sqlite --exe target/release/lexigen.exe --previous .local-slice-h/dev-evaluation-r1.json --previous-sha256 f842e8f0efc0f4a5360d0b2e81c3ae178e8e6fcdc151bdcb395c8555be3d2b80 --output .local-slice-h/dev-evaluation-new.json
```

提出は --submission PATH（反復可）、--adjudication PATH。前revisionの全記録と変更理由 --reason を維持する。現在は提出0。暫定裁定の既存語ラベル（goldと許容alternativeの和集合）が揃った場合のみ探索的Recall@5/Hit@5/MRR、同一groupのpaired差を算出。group bootstrap seed20261204/10000、完全な対象集合でのみ点推定/区間。正式指標は常に未確定。候補妥当性の人間判定、造語/項/適切回答の正式runner統合は残る。

実辞書15685語義、96/96群（6層各16）、候補1884延べ、全96 ambiguous、採用0、文脈入力0（人間未裁定）、正式gold0。検索候補が存在することと正解を得たことを区別する。予定既存語64群のRecall/Hit/MRRは64欠測、採用0の誤採用率はundefined、適切回答予定80群は80欠測、意味16群は16欠測、項80群は80欠測（草案層に基づく計画分母）。正式分母・CIなし。

同一process内1 passのlexical stage: r1 p50/p95 7.175/9.623ms、read-only接続へ変更後r2 6.161/10.484ms（負荷変動、速度改善の証明ではない）。r1 SHA f842e8f0efc0f4a5360d0b2e81c3ae178e8e6fcdc151bdcb395c8555be3d2b80、r2 SHA 08bb8f40b224a5b76f6e6b4dce5734ebf1d09b59a194fa6205a3e87cbace6522。両結果は非公開。独立cold・warm全test3反復・RSS/VRAM等は別条件。

## 2. 事前登録公開commitment検証 (#8)

tools/preregistration_preflight.py は公開用メタデータのみ（厳密schema、dev96/test144、層別16/24、uint64 seed、2名以上の宣言、異なるdev/test commitment、corpus/provenance/evaluation/model/selection digest、8種のopaque evidence参照）。--expected-sha256 / --development-sha256 / --exposure-sha256 を全て指定すると登録済みraw manifest、開発commitment、開発露出監査のdigestを照合し変更を拒否。外部アンカーは独立管理担当が保持。実際のtestデータを開かず、証跡は dereference しない。正式な公開manifest未提供、合成検証のみ。freeze_allowed=falseを維持。

独立管理者が提出すべきもの: 対象固定corpus/provenance、test144群の非公開commitment、開発96群との概念重複/翻訳/反義/項方向/露出監査、許諾証拠、専門家2名以上の能力/独立性/盲検と裁定記録、モデル/選定規則/速度閾値/seed。実testを開発側に提供しない。digestの一致は証跡の真実性ではない。既存validate-eval-dbは独立管理側の実データ契約入口、開発側では合成fixtureのみ。正式240群runnerと候補出力単位の人間評価の完成は残る。

## 3. 形態・項・構文 (#2/#4/#7)

tools/morphology_review_import.py はGの159件packetと固定原本/Node26監査を再照合。source/senseごとの accept/reject/hold、理由、別reviewer、別adjudicator、review raw digest拘束、欠測/不一致を集計。実159件未裁定、最低318評価欠測、0評価者/裁定者。初期state SHA 619e52d064d288e01cdcaa8975c8915a85491b4bcd48c8def93b6fd4765af220。全unknown、許諾未確認、辞書変更なし。人間提出仕様はCLIとschema参照。

semantic selection の項番号を連続昇順に制約し、提案項ごとに元語義の項marker有無・出典付き定義根拠を提示。role mappingはunverified、意味・項・構文unknown、承認とは分離。

tools/syntax_reference.py で対応Node26固定binary・npm lock/entryと既存 sibling Rust lojban-parse.exe 固定SHAを照合。合成6文のRust lojban_text受理4（全byte消費）、拒否2、unknown0。da melbi de は11/11、末尾不正記号は拒否。Node lexical 6成功、syntax API MODULE_NOT_FOUND 6。restricted template受理1は一般文法証明でない。Rust binaryのsource-to-binary再現/独立性/許諾は未確認、ASTなし。probe SHA 3ca56c7ae8be1467f8033b949a3a8dd8e7dd8d51b6f2faf1dc8407635533725d。parser再配布・人間意味評価はしない。

## 4. 通信隔離E2E (#9)

G後の既存実測: Linux namespace内cargo test --locked --offline 18単体+1 CLI成功。Windows既存キャッシュからCargo.lock SHA照合した46 packageを別キャッシュに複製、既存global cache変更なし。新規backupを使いLinux ELF context-candidates 6/6が保存Windows JSON完全一致。tools/offline_rust_namespace_smoke.py を統合。証跡 SHA f47acf799d0290a0c6d3b0b7237e6c5865b79072895af5572a852a74380cf727。

新規tools/offline_e2e.py は同じG時点のLinux ELFを利用し、unshare -Urn 内で15,685語義DBの新規backupを作る。21チェック成功: lexical request、明示fixture候補選択（未承認）、破損decision fallback、既存保存a8m query vectorを使うhybrid、2成分決定論的造語・逆分解、承認フラグなし拒否、明示fixture登録、完全一致再検索1/1、stale edit/revoke拒否、編集・取消・履歴3版・retired ID再利用拒否、壊れた評価入口拒否、元DBのcorpus/provenance/件数一致。これは利用者による実登録ではなく隔離fixture。最初の試行はhybridとlexicalのrequest digest違いで拒否、次の試行で別lexical fixture decisionを作成し、保存embeddingとの比較を分離した。G ELFを使った回帰でありH新機能すべてのLinux再ビルドではない。

e2e-v2/evidence.json SHA fef4069823a0c7b7c96b826ddb641d81c1e12c574d484317a12bdfcd73f0a87f、親namespaceとは異なる、loのみ、IPv4経路0、外部LLM call0、モデル起動なし。非公開fixture word/生辞書を公開しない。6個のfixture露出を既存111へ加え、17原本・243延べ・117固有・126重複、registry SHA 682411d32be066682f4aa169b3945d51554855072f5db4275dc8eaea65a05cc3、audit SHA 7565459a2dd22698d653a56f0d6aabce8f4666fa72f866bba3e11892993ac6cf。意味的漏洩/全露出の完全性は未確認。

```
unshare -Urn -- python3 -B tools/offline_e2e.py --parent-net "$(readlink /proc/self/ns/net)" --exe .local-slice-g/linux-target/debug/lexigen --directory .local-slice-h/e2e-new
```

全LLM/embedding runtimeのOS通信遮断、全2〜6成分実辞書E2E、完全固定評価、v0.1 formal offlineは未達。Qwen1.7B既知240s timeout/4B未取得維持。GのORT/OV実測を再実行せず、正式品質を満たす候補集合が空のためPareto採用なし。

## 5. 独立cold process計測の部分観測

tools/lexical_latency.py で既存露出query・実辞書backup・Windows release CLIを対象に20独立processを計画。3GiB空きRAM/CPU50%以下の開始前・各起動前gate。開始時空き8.07GB/CPU12.9%、8/20完了後CPU70.4%で中断、第9起動なし。集計p50/p95/RSSはnull、個々の8試行をローカル保存。原本DB byte SHA維持。OS cacheをclearしないcold processであり正式性能試験ではない。証跡 SHA 470fe67d8bd7409e78f68b1603ac6c70e6ee7c55419e0f0ffda38add2dd4ad43。0.6B既存測定を保持、1.7B/4B新規取得・推論なし。self-test3/3成功。

## 6. 回帰・残件

Rust fmt/clippy/19単体+1 CLI、release build成功、連続項番号拒否追加試験成功。Python preflight6、dev evaluation4、形態review5、syntax3、補助script compile。CIへ追加。実データ、モデル、DB、個別評価は非公開。全Issue open維持。
