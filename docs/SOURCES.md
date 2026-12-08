# 出典・取得監査（#2、2026-12-05 JST）

2026-12-08追補: [ADR 0004](adr/0004-product-first-minimal-rights.md) に従い、実採用・比較資産の簡潔なD0開発利用台帳とR0配布条件を分離する。未確認資産は保留・代替し、権利者への問い合わせや一律の個別receipt・高度来歴監査を要求しない。出典、実物digest、ライセンス適用条件は保持する。

2026-12-07追補: 出典別ライセンス・適用範囲と実際の採用・比較構成に基づく権利判断は [ADR 0003](adr/0003-practical-g0-rights-and-release.md) を参照。従前の取得・未確認記録を保持し、未確認資産の許可を推定しない。
状態: 調査中。取得成功は全語彙の正確性・網羅性・再配布許可を保証しない。原データはコミットしない。

## 採用候補と実取得結果
| ID | 出典 / 取得先 | 状態 / 用途 |
|---|---|---|
| LLG-G | https://www.lojban.org/publications/wordlists/gismu.txt | 取得成功、368403 bytes、ASCII、1342個の5文字語形候補（重複0）。混在する短いcmavo行とヘッダを別処理する |
| LLG-R | https://www.lojban.org/publications/wordlists/rafsi.txt | 取得成功、30883 bytes、ASCII、1545行/rafsiキー重複0。cmavo由来も含む |
| LLG-PD | https://www.lojban.org/publications/wordlists/public_domain.txt | 取得成功、1023 bytes。LLGのpublic domain宣言と由来・連絡先記載の要請 |
| CLL | https://lojban.org/publications/cll/cll_v1.1_book.pdf （閲覧用HTML: https://lojban.github.io/cll/4/11/ , /4/12/ , /4/13/） | 公式PDFの書誌情報で Version 1.1 / Generated 2016-08-26 を確認。§4.11–4.13（pp.68–70）を形態生成・採点の規範参照に固定。HTMLは閲覧用参照で、PDFとの完全な内容/バイト同一性は未検証 |
| CLL-12 | https://lojban.org/publications/cll/cll_v1.1_book.pdf §12（pp.263–281） （閲覧用HTML: https://vrici.lojban.org/~gleki/cll/xhtml_section_chunks/chapter-lujvo.html） | CLL v1.1の項構造設計指針。HTMLは閲覧補助であり、規範参照は公式PDF。形態合格から意味同値を導かない |
| JV | https://jbovlaste.lojban.org/export/xml.html | 読取専用化、後継Lensisku、public domain表示を確認。en/ja XMLはCAPTCHA画面が返り未取得。XMLとして取り込まない |
| LS-JA | https://lensisku.lojban.org/api/export/cached/ja/json | 取得成功、1307968 bytes、2493件、2493個の非空かつ一意なdefinition_id、2493個の異なるword。日本語Unicode確認。キャッシュは全定義を含むとは限らない |
| LS-EN | https://lensisku.lojban.org/api/export/cached/en/json | HTTP 404。liveキャッシュの英語カバレッジは未確定 |
| LL-EN | [La-Lojban/lojban 固定commitの英語dump](https://github.com/La-Lojban/lojban/blob/de47055c68141c283841b1035cd7425bb32bf6ca/assets/dumps/en.json) | 取得成功、7259156 bytes、17056件、語形・非空definition_idとも一意。READMEではLensisku由来と説明。現行liveキャッシュとは区別 |
| BEKKO | https://huggingface.co/hotchpotch/bekko-embedding-v1-a25m | モデルカード上MIT、384次元、query/document共通encode、prefix不要、正規化指定。実ファイル/依存/版/推論は未取得・未検証 |

公式一覧の索引: https://lojban.org/publications/wordlists/ 、https://mw.lojban.org/papri/lojban_Wordlists 。
LLGの宣言が掲示されている公式一覧を基礎辞書候補とする。公開のwordlist索引はgismu/rafsiを含む各種一覧をpublic-domain材料として説明し、public-domain declarationへのリンクを掲示している。配布時は宣言の適用範囲を確認し、出典・由来・LLGへの参照を保持する。Lensiskuは公開ページで全コンテンツをpublic domainと表示し、投稿者にも許容される法域の範囲でpublic domainへの提供を求める。ただしキャッシュの全フィールド・付帯データの再配布は別途確認し、ユーザー識別情報を含むため取り込みは許可された語彙フィールドに限定し、原JSONやユーザー情報を公開しない。コード/モデル/依存はデータと別ライセンスとして確認する。

## CLL v1.1の固定版と利用条件

公式配布PDF `cll_v1.1_book.pdf` の表紙/書誌情報に `Version 1.1, Generated 2016-08-26` とある。§4.11（lujvo-making algorithm）、§4.12（scoring algorithm）、§4.13（examples）はpp.68–70、§12（place structures）はpp.263–281を参照版として固定する。既存のCLL 4.11/4.12/4.13 SHA値は取得済みHTML節の原バイトに対するもので、公式PDFのSHAではない。HTML節と公式PDFの完全な一致は確認していないため、HTML hashをPDF hashまたはPDF同一性の証明として扱わない。

CLL §1.8（PDF pp.13–14）は Copyright ©1997 The Logical Language Group, Inc. とし、著作権・許諾通知を保持する逐語コピーの配布、変更を明示し同一の許諾通知のもとで派生物全体を配布する変更版、所定条件の翻訳を許可する。Chapter 21の内容は同節でpublic domainと明記される。したがってCLL全体をpublic domainと扱わない。本プロジェクトは規則の参照に限定し、本文・例文の転載をしない。将来、本文や例を複製・改変する場合は当該通知と派生物条件を個別に満たす必要がある。

公開参照: https://lojban.org/publications/cll/cll_v1.1_book.pdf （版情報・§1.8・§4・§12）、https://lojban.org/publications/cll/ （公式配布物一覧）、https://lojban.github.io/cll/4/11/ （閲覧用HTML）、https://mw.lojban.org/papri/lojban_Wordlists （wordlistのpublic-domain説明）、https://lensisku.lojban.org/wiki/mini-dictionary （Lensiskuのpublic-domain表示）。

## 取得バイトの固定
SHA-256（実取得バイト、改行/文字コード変換前）:
- LLG-G: f2fc4cff4f265ad02717d56733b4627ffa78c616db78dcaa44caab694e1dd5b7
- LLG-R: 31b90a8551cb3cb9f4d0c6873867af1906e9210c398bf49f20e5c21aa02d0d24
- LLG-PD: 9fb2ae1345252ba30999523a0980e1ae69795f5940d2fd9cea8a56c67be18a55
- CLL 4.11: 2434373dffa8efa3699067bc01204a331f1513e6de622fc42c8acceaa37a9325
- CLL 4.12: 2688db0b617d0f89e2562e1e4c5681190b13405fd0e836e8c6fbb64b634893db
- CLL 4.13: e85451437a43eec8900ecfc116332ab2b50e346e408632423798abc328fc69ba
- LS-JA: 9c8d8443c9506752fe6815f0e11f721367069f862df7b0435aa28c7dbbd686b5
- LL-EN: 861e71f66173b383298f6b1823e3ee1ed76db4b9c3fb97e7177de1fd7b667d35

## LS-JAの実集計
| word_type | 件数 |
|---|---:|
| gismu | 1338 |
| cmavo | 598 |
| cmavo-compound | 274 |
| lujvo | 182 |
| experimental cmavo | 39 |
| fu'ivla | 31 |
| experimental gismu | 18 |
| bu-letteral | 6 |
| obsolete fu'ivla | 4 |
| cmevla | 3 |

このキャッシュには同一語形の複数定義が含まれない観測結果だった。独自辞書のスキーマはそれを前提とせず、語義/出典IDを分離。キャッシュ言語・更新日・採録条件・意味の欠落を確認する。既知のキャッシュ設計問題の参考: https://github.com/lojban/lensisku/issues/25 （現行環境で同じバグが残存するとは断定しない）。

## LL-ENの追加実取得（2026-12-04 JST）
固定commit de47055c68141c283841b1035cd7425bb32bf6ca（commit時刻 2026-03-18T06:26:42Z）。これはソースリポジトリの版であり、辞書のエクスポート日時ではない。GitHub blob SHA 6964a2db679ca439fd7302ac8a772316ef749988。取得先: https://raw.githubusercontent.com/La-Lojban/lojban/de47055c68141c283841b1035cd7425bb32bf6ca/assets/dumps/en.json 。

| word_type | 件数 |
|---|---:|
| cmavo | 599 |
| cmavo-compound | 620 |
| fu'ivla | 4082 |
| experimental cmavo | 978 |
| cmevla | 493 |
| obsolete fu'ivla | 301 |
| bu-letteral | 40 |
| zei-lujvo | 151 |
| lujvo | 8029 |
| experimental gismu | 388 |
| gismu | 1342 |
| obsolete cmevla | 28 |
| obsolete cmavo | 2 |
| obsolete zei-lujvo | 3 |
| 合計 | 17056 |

JSONの定義ID/語形の一意性と欠落ID 0、定義のU+FFFD 0を実確認。melnau/melna'uはいずれも当該dumpに0件。JA/ENの異なるsnapshotを混同せず、同じIDを持つと仮定せず照合する。検索対象はbrivla種別と実験的/廃止状態を明示し、zei-lujvoは単一語brivlaとして無条件採用しない。
READMEが同梱辞書の由来を説明し、package.jsonの版2.0.48・license ISCを確認したが、コードのライセンスをデータへ自動適用しない。元データの版・選択条件、データ再配布の適用範囲は未確認。個人識別フィールドを取り込み・公開しない。
公開参照実装候補: 同じパッケージのREADMEで jvozba（造語と採点候補）、jvokaha（分解）、xulujvo（形態判定）を確認。実際の実行・独立比較・ライセンス適用範囲は未確認。#4で固定版との比較を検討し、参照実装の出力を唯一の正解としない。

## 回帰ケースと形態
公式rafsi一覧で mel→melbi、nau→nanmu、nak→nakni、na'u→namcu を確認。gismu側も一致。melnauは構成例、現取得LS-JA/LL-ENに存在しないが他辞書の有無は未確定。melna'uを美男子の意味として自動承認しない。語形が合法かどうかは#4で独立に検証する。
CLL 4.11のrafsi連結/ハイフン/tosmabru、4.12の採点、4.13の例を固定し、#4で独立golden・property testを用意する。割当短縮rafsiだけでなく規則的長形式も対象。cmavo派生rafsiはスコープ・位置の規則を明示し、gismuに誤分類しない。

## 取得・再現契約（#3に渡す）
各source manifestに source_id, canonical_url, retrieved_at_utc, revision/版（不明ならnull）, media_type, raw_bytes, sha256, license_status/evidence, expected_language, schema_version, import_policy, observed_counts を保持する。
- 取得時にHTTP結果/redirectとサイズ上限を確認。成功レスポンスでもHTMLログイン/CAPTCHAをデータとみなさない。XML/JSONのトップレベルと必須フィールド、Unicode、件数、ID、既知語を確認。エラーは隔離し、前の正常snapshotを維持する。
- SHA-256は元バイトの同一性を示すだけで信頼性や最新版を保証しない。ハッシュが変化したら別snapshotとして差分審査し、無断で置換しない。
- LLGの固定幅の仕様を確認し、ヘッダ、cmavo、短縮rafsi、訳・項・注記を別に扱う。1342は候補行数で正式語数ではない。raw行への参照と拒否理由を保存。ASCII厳格デコード。
- LensiskuはUTF-8 JSONとして処理し、word, word_type, definition_id, definition, notes, score, selmaho等の必要性を個別審査。ユーザー名/実名は索引・export・ログから除く。cmavo等はbrivla検索対象にしない。実験的/廃止語は明示。
- 公開に許可されたmanifestと集計のみGitHubへ。オフラインimportの再現手順とハッシュ固定を#3で実装する。

## 残作業
英語lujvo/fu'ivlaの代替dumpは取得済みだが、元の版・生成条件・再配布条件とliveとの差分は未確定。Lensiskuの版/キャッシュ生成条件・全フィールドの再配布条件、Bekko実ファイルのhash/依存/実行版、独立参照実装の固定版・比較、既存非公開Rust資産の所有者許可・ライセンス・固定API、35 Linux wheelの真正な権利判断は未完。CLL v1.1の規範版と§1.8の許諾条件は上記のとおり一次資料で確認したが、HTML節との完全一致やCLL本文/例の再配布は承認していない。#2の完了チェックは残件の解消、独立査読、証拠確認後に限る。

## 戦略Cの外部比較対象（#50 #51 #53）
[jbotci固定commit a331d2d](https://github.com/int19h/jbotci/commit/a331d2de77b4346393243434b4f9cfe40fb16864)、[MIT本体](https://github.com/int19h/jbotci/blob/a331d2de77b4346393243434b4f9cfe40fb16864/LICENSE.md)、[第三者通知](https://github.com/int19h/jbotci/blob/a331d2de77b4346393243434b4f9cfe40fb16864/THIRD-PARTY-NOTICES.md)。本体MITは付属データ・モデル・推移依存の許諾を代替しない。colojban系CLLと現行lexigen規範版を区別する。F2LLM-v2 80M/160M/330M/0.6Bの各モデル・GGUF変換・runtimeのrevision/hash/権利を別途固定する。Lensiskuフィールド対応は#51で監査し、投稿者情報や未許諾原本を取り込まない。現時点は静的比較対象であり、実資産取得・再配布・コード導入の承認ではない。

## G0受入の補助台帳 (#65 #2 #50 #51)
[固定ソース・辞書差分監査](G0_SOURCE_AUDIT.md)、[jbotci固定lock/通知照合台帳](evidence/g0-jbotci-lock-audit.json)、[外部証拠未達台帳](evidence/g0-admission-blockers.json)。公開静的監査と合成検証は真正な権利・実原本・実機受入の代替ではない。既存取得hashと原本・正式ゲートを変更しない。

## Public artifact provenance and fixed license-source evidence (2026-12-05)

- PyPI release JSON API: https://docs.pypi.org/api/json/ — release-specific filename, digest, size, and upload metadata. Project-level info license fields are not a substitute for the selected wheel's PEP 658 metadata.
- PyPI Integrity API: https://docs.pypi.org/api/integrity/ — public per-file provenance bundles. Presence of a Publish Attestation does not by itself establish SLSA build provenance or actual archive contents.
- PyPI provenance documentation: https://docs.pypi.org/using-pypi/package-security/provenance/ and PEP 740: https://peps.python.org/pep-0740/.
- NumPy release workflow at fixed commit: https://github.com/numpy/numpy-release/tree/6003b1fd946d18026b4811d97478e02c70208c52; README and wheels.yml identify the publisher workflow, SOURCE_REF_TO_BUILD behavior, and the stated absence of wheel SBOM shipping.
- NumPy source candidate: signed v2.3.5 tag https://github.com/numpy/numpy/releases/tag/v2.3.5 resolves to c3d60fc8393f3ca3306b8ce8b6453d43737e3d90. This is a candidate only, not verified as the exact wheel build checkout.
- PyTorch CPU simple index: https://download.pytorch.org/whl/cpu/torch/ — the locked torch wheel is not a PyPI-hosted artifact; its index link exposes the file digest and PEP 658 metadata digest but no data-provenance attribute.
- Fixed license source raw URLs are recorded in docs/evidence/g0-third-party-license-source-verification.json. Raw files are retained in the COS workspace at .g0-public-license-evidence-691bf54c and are not committed here.
- Full 35-wheel per-file results and response hashes: docs/evidence/g0-35-wheel-public-provenance.json. Metadata-only collection script: tools/collect_pypi_public_provenance.py. Fixed-license verifier: tools/verify_public_license_sources.py.
