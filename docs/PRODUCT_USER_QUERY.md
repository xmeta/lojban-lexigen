# Current-Q 利用者入力・非LLM分析（固定評価とは別経路）

W/X は既露出1要求の真正推論・決定再生・採用を対象とする。任意の利用者入力を固定評価資産と混同せず、現行Qの一般入力に接続するため、独立した `tools/product_user_query.py` / `.sh` を追加する。Q16と本番形態pin、旧W/X・導入・評価証拠を変更しない。

## 利用範囲・安全条件

独立した資源回復確認と適用されるローカル利用許諾を得た後にのみ実行する。Windows host→専用bash→Linux unshare -Urn、loのみ、外部routeなし、CPU/RAM/GPU/disk admission、固定R build receiptとQ16、固定辞書・形態ファイルSHA、排他的attempt、DB sidecar拒否、各stage前後原本再照合、bounded raw captureを要求。現時点のRAM拒否1406349312 Bを維持し、実行・再probeしない。

1. 利用者が開発側の非公開testではない自分の概念・文脈を、UTF-8 canonical JSON（Python json.dumps(sort_keys=True, allow_nan=False)の既定ASCII escape＋LF）で `.local-user-query/request-vN.json` に提出する。query、hints（最大6）、retrieval（lexical/hybrid）、index_sha256、embedding_sha256 の5項目。lexicalは後二者null。hybridは `input-vN/index.sqlite` と `input-vN/embedding.json` に別途用意した既存索引・当該queryの単一embeddingの外部SHAを指定する。取得・モデル起動・新規埋め込み生成は行わない。利用者由来の真正性と埋め込み生成の真正性はプログラムでは認定しない。
2. `python -B -S tools/product_user_query.py --inspect --attempt N --request-sha256 REQUEST --r-build-sha256 BUILD` は、現行Q `analyze` / `analyze-index` のread-only baselineを実行する。外部R build pinを再検証し、`inspect-vN/baseline/baseline-stdout.bin` に候補・根拠・request IDを保存する。hostの成功receipt SHAを表示する。分析は非採用、全検証軸unknown。hybridのCLI内部lexical fallbackは表示のみ、後続選択に使用不可。欠落・改変した入力artifactは開始前拒否。
3. 利用者がbaselineと候補IDを確認し、別途 `selection-vN.json` を同canonical形式で作る。scopeは `current-Q explicit user query v1; non-LLM; no adoption`、request_sha256、baseline_evidence_sha256、baseline_request_sha256、mode（existing/compose/abstain）、ids、relation、definition。existingは候補ID1個（完全一致優先）、composeは既存候補ゼロの場合のみ許可ID2〜6、relation/definitionは明示、abstainは空ID。これは候補選択であって承認ではない。
4. `--resolve --attempt N --request-sha256 REQUEST --r-build-sha256 BUILD --baseline-evidence-sha256 BASELINE --selection-sha256 SELECTION` は旧baselineを独立再検証し、同じ入力でfresh baselineを再実行・raw SHA一致確認し、選択を決定JSONへ変換してQで再分析する。未知ID・旧receipt・source/DB/embedding変更・fallback・exact候補に反する選択・不正出力・namespace/timeoutを拒否。意味・項構造・構文はunknownのまま、Qの候補・構成根拠・grounded draft/例文templateを保持。結果は `resolve-vN/replay/baseline-stdout.bin`。自動採用・登録・公開しない。

## 証拠と限界

成功は親の厳密schema/namespace/資源/全raw process/command digest/原本/外部selection検証後だけ。独立SQLでの全検索順位再計算や利用者本人性の認証を主張しない。任意入力の候補を登録・編集・取消する一般化X経路、真正user embedding/LLM、実性能・正式品質・権利・配布は別途未達。既存W/X/lifecycleは変更しない。公開CIは小型合成receiptの検証、公開fixtureでの日本語文脈・候補選択・造語・逆分解・hybrid・fallback・stale選択・非破壊を試験する。本番形態SHAを緩めず、合成形態はtest-only Rust bridgeである。実Q/モデル/私有データを起動・読取しない。正式評価分母に加えない。gold0、freeze false、全正式gate false、全Issue OPEN。


## 任意入力からの別途承認・登録・限定ライフサイクル

`tools/product_user_query_adoption.py` / `.sh` は上記resolve成功を独立再検証し、5外部SHA（request、R build、baseline、selection、resolve evidence）と現行Q/原本/候補/構成根拠を結合する。Wの固定実験承認は受入しない。既存候補なしのcompose/proposed、非fallback、非空候補だけを対象にする。

- `--inspect --attempt N` と5外部SHAで `.local-user-query-adoption/review-vN/packet.json` を排他生成する。本人が別途確認してcanonical JSON `approval-vN.json` を同base直下に用意する。scopeは `current-Q explicit user query adoption v1; unpublished candidate snapshot`。packet_sha256、base_db_sha256、candidate（完全な候補object）、definition、sense_id、confirm_local_adoption=trueを明示する。作成者の真正性は外部確認事項であり、プログラムは承認を代行しない。
- `--apply --attempt N` と5外部SHA、`--packet-sha256`、`--approval-sha256` を要求。元DBを変更せず排他的コピーで同一query/hints/index/embeddingのbaselineと決定をfresh replayし、raw SHA同一、逆分解一意、承認直前再照合、実Q approve-multi、lookup/history/exportを実行する。Xの固定独立SQL/FTS差分validator、全非対象行、履歴、原本、DB hash chain、親子raw、exclusive output censusを再利用。失敗はquarantine、公開なし。
- `tools/product_user_query_lifecycle.py` / `.sh` は同一attemptの受入済み一般入力採用を起点とする。step1はeditまたはrevoke、step2は受入済みeditからrevokeのみ。5外部SHAにadoption_packet_sha256/adoption_approval_sha256/adoption_evidence_sha256を加える。step2はさらにprior_lifecycle_packet_sha256/prior_lifecycle_approval_sha256/prior_lifecycle_evidence_sha256。inspect時にoperationとeditの新定義を指定、apply時はpacket/approval SHAだけで操作を再指定しない。
- `.local-user-query-lifecycle/` のreview-vN（step2はreview-revoke-vN）packetに対し、別途canonical approval-vN.json（step2はapproval-revoke-vN.json）を用意。scope=`current-Q general user query bounded lifecycle v1; unpublished snapshot`、attempt、step、packet_sha256、prior_evidence_sha256、base_db_sha256、operation、current、history_prefix、new_definition、confirm_local_lifecycle=true。旧W/Xまたは先行承認の再利用を拒否。元採用DBと先行編集DBは不変。独立SQL/FTS/history/lookup/export検証を維持。

この経路は非LLM、固定原本からの1件の独立候補snapshotと限定edit→revokeを対象とする。任意の複数語連続登録や任意分岐・再編集、自動公開は未実装。実行は外部の真正な資源回復・権利・利用者承認が前提。公開CIは小型合成親子receiptと実CLIのedit/revoke/lookup/history/export、test-only初回形態からの任意入力compose→登録→編集→取消を検証する。真の利用者入力・本番Q・実辞書・実性能・権利・正式評価/配布の証明ではない。gold0、freeze false、全正式gate false、全Issue OPENを維持。

## v2: 非完全一致候補の明示的な全件除外と合成候補の再分析（resolve-only）

v1のsource/receipt/adoption/lifecycle契約は変更しない。v2は、v1 inspectの既存候補が非空かつ全て非完全一致の場合のみ利用者が別途全候補IDを明示除外できる。完全一致（wordまたはgloss）・fallback・欠落/重複ID・旧baseline・改変を拒否する。除外は候補の消去や承認ではない。

1. v1 inspect成功receiptを利用者が確認する。`.local-user-query-dismissal-v2/selection-vN.json` をcanonical JSONで明示作成する。scope=`current-Q explicit user query nonexact dismissal v2; no adoption`、request_sha256、baseline_evidence_sha256、baseline_request_sha256、baseline_stdout_sha256、mode=`compose`、dismissed_existing_ids（全既存候補ID）、ids（2〜6の許可根ID）、relation、definition。
2. `python -B -S tools/product_user_query_resolve_v2.py --resolve --attempt N --request-sha256 REQUEST --r-build-sha256 BUILD --baseline-evidence-sha256 BASELINE --selection-sha256 SELECTION`。実行はv1と同じ外部資源・権利の独立承認が前提であり、ここでは実行しない。v1 inspect receiptを再検証し、fresh baselineのprocess receiptと全raw bytes同一性をreplay前後で照合。新候補は空でなく、既存候補との語形衝突を拒否。既存候補全件と構成根拠を保持しoutcome=`ambiguous`、全意味/項構造/構文軸unknown。
3. 別namespace `.local-user-query-dismissal-v2/resolve-vN/` のreceiptはapproval=false、adoption_eligible=false、auto_published=false。v1採用・lifecycleに渡せない。v2採用は下記の別承認経路で扱う。v2編集・取消は下記の限定ライフサイクルで扱う。v1固定ピンを緩めない。

合成policy 15試験、合成resolve receipt 17試験。実Q/WSL/DB/モデル/権利/正式評価の証明ではない。G0全ゲート、gold、freezeの状態は不変。

## v2: 別途明示承認による限定ローカル登録

`tools/product_user_adoption_v2.py` / `.sh` はv2 resolveを検証し、非完全一致候補全件の棄却証拠と新候補・構成根拠を保持する。resolve receipt自体の `adoption_eligible=false` は変更しない。v1の登録・ライフサイクルを変更せず、別scope `current-Q nonexact dismissal local adoption v2; unpublished candidate snapshot` を使用する。

- `--inspect --attempt N` と5外部SHA（request、R build、baseline evidence、selection、resolve evidence）で `.local-user-adoption-v2/review-vN/packet.json` を排他作成する。利用者本人が別途canonical JSON `approval-vN.json` を同base直下に作成する。承認はscope、packet_sha256、resolve_evidence_sha256、base_db_sha256、完全なcandidate object、definition、sense_id、confirm_local_adoption=trueを含む。候補棄却は承認ではない。
- `--apply` は上記5外部SHAに `--packet-sha256` と `--approval-sha256` を要求する。23固定source pin、全raw baseline/replay SHA、原本/ELF/形態、同一attempt、非完全一致全件、fresh replay・一意逆分解、承認直前再検証、排他コピー、DB hash chain、独立SQL/FTS/history/lookup/exportを結合する。原本を変更せず、失敗snapshotはquarantine。非LLM資源条件・初期4 GiB disk・コピー用余裕、ネットnamespaceを検証する。意味・項構造・構文はunknown、本人性や権利は外部確認事項、自動公開なし。
- 合成試験11/11成功（実SQLiteは一時合成fixtureのみ、CLI/hostはmock）。既存固定source/receipt不変。実Q、実辞書・本番DB、モデル、正式性能・品質・G0の実証ではない。v2編集・取消は下記の限定ライフサイクルで扱う。hash/attempt/fresh replayによる失効・改変拒否は実装するが、独立した時刻認証や壁時計ベースの有効期限契約は未実装。正式gate=false、freeze=false、gold0、Issue OPEN維持。

## v2: 別途明示承認による限定編集・取消

`tools/product_user_lifecycle_v2.py` / `.sh` は上記v2採用の受入済みreceiptを起点とする。scope=`current-Q nonexact dismissal bounded lifecycle v2; unpublished snapshot`。5外部SHAに採用packet/approval/evidenceの3 SHAを加え、step2はさらに受入済みstep1のpacket/approval/evidenceの3 SHAを必要とする。step1は1回のeditまたは直接revoke、step2は受入済みedit後のrevokeのみ。任意分岐・再編集は対象外。

`--inspect` でattempt、step、operation、edit時の新定義、必要な外部SHAを指定し、`.local-user-lifecycle-v2/review-vN/packet.json`（step2は`review-revoke-vN`）を排他生成する。別途canonical approvalを同baseの`approval-vN.json`（step2は`approval-revoke-vN.json`）に用意する。approvalはscope、attempt、step、packet_sha256、prior_evidence_sha256、base_db_sha256、operation、current、history_prefix、dismissed_existing_ids、existing_candidates、new_definition、confirm_local_lifecycle=trueを結合する。`--apply` はoperationや新定義を再指定せず、外部SHAとpacket/approvalのSHAを要求する。

採用DB・前段編集DBは不変。前段receiptと原本・全既存候補棄却証拠を再検証し、排他候補コピー上で独立SQLite/FTS/history/lookup/export検証、承認撤回・stale状態の拒否、失敗隔離を行う。合成試験5件、採用→編集→取消の合成連鎖1件がPR #85で成功（実SQLiteは一時合成fixture、実Q/host資源・native captureはmock）。実行には別途真正な資源・権利・利用者承認が必要で、本番Q/DB/本人認証・時刻ベースの有効期限・正式評価・配布は未検証。v1固定契約および全G0ゲートは変更しない。

## v2: 受入済み選択snapshotの読取専用再検証

`python -B -S tools/verify_product_user_chain_v2.py --help` で全pin引数を確認する。`--attempt N --step 0|1|2`、共通5外部SHA、採用packet/approval/evidenceの3 SHA、step1ではさらにstep1 packet/approval/evidenceの3 SHA、step2ではさらにstep2の3 SHAを外部から指定する（8/11/14 pin）。指定した履歴末端のみを検証する。step0は採用、step1は編集または直接取消、step2は編集後取消。重複引数・欠落・未知pinや前段不一致を拒否する。

既存採用・lifecycleの `validate` 本体と独立SQL/FTS/history/lookup/export検証を再利用し、全前段receiptと承認を再検証する。現在の実行許可ゲート（GPU probeを含む）は呼ばず、Windows上の既存3 GiB RAM/4 GiB diskの読取用床条件と記録済み資源・隔離条件を確認する。CLIはPython audit hookで書込・subprocess・network・非immutable SQLite接続を拒否（OS sandbox/VFSではない）。結果はstdout JSONのみ、対象snapshotの履歴・状態・完全一致対象語・FTS term・export対象・capture SHAを返す。選択snapshotの証拠であり、全体最新性、時刻失効、本人認証、現在の実行許可、正式評価を証明しない。合成試験5件（4履歴末端、実一時SQLite、mockされたhost/native capture）、原本不変。v1/v2変異操作と固定契約は変更しない。

### v2 mixed nonexact path — 公開実CLI回帰

`tools/product_user_chain_public_e2e_v2.py` はCI内の既存locked/offline build済み公開CLIと分離されたRust test-only morphology bridgeを使用する。一時合成原本3行から非完全一致既存2語義を全件明示棄却→fresh baseline/replay→合法候補→別途v2明示承認→登録→編集→取消を結合し、実SQLiteの4 immutable snapshots、lookup/history/export/FTS差分、既存v2のpure decision/approval/SQL validator、旧・改変・欠落・完全一致棄却拒否、production morphology pin拒否を検証する。fixture digest/packet projectionは真正なoperational R/Q receiptに渡さない。既存のfull receipt合成試験と補完関係にあり、本番Q/DB、本人認証、時刻失効、正式品質・性能・権利・配布の証明ではない。G0全8ゲート、既存v1/v2製品sourceと固定証拠は不変。

### v2外部承認の信頼・鮮度preflight（2026-12-06）

`tools/preflight_approval_trust_v2.py` は独立に固定した6 canonical JSON文書 policy/context/subject/result/packet/approval を各SHA256で束縛し、既存v2 adoption/lifecycleのpure approval validatorと外部pin censusを再利用する。4 operation/step（adopt、step1 edit/direct revoke、step2 revoke）、attempt/sense/DB/lineage、subject/issuer/key ID+fingerprint/algorithm、verifier/time/revocation/replay source identity、外部署名検証結果・signature digest、失効/nonce status、外部時刻とpolicy指定の半開区間・最大有効期間・結果ageを照合。自己verifier label、未知/重複/不一致・期限切れ/未来/古い結果・撤回/nonce使用済み・改変/不正前任を拒否する。10合成試験、28固定継承source+自身（29）。

CLI `python -B -S tools/preflight_approval_trust_v2.py --help`。各6 nameについて `--document NAME=JSON_PATH --pin NAME=EXTERNAL_SHA256` を一度ずつ与える。対象は事前screen済みmetadataのみ。出力は supplied evidence の整合性であり、実署名検証、trust anchor、本人/独立発行主体認証、信頼時刻の取得、ライブ失効確認、nonce予約/消費、実DB/前任receipt検証、再生防止強制、本番変更許可ではない。全てfalse。syntheticとexternal_assertionのmodeは混在拒否するが、external-labelled合成claimの真正性は判定できない。外部policy・信頼アンカー・独立検証器・時刻/失効/replay状態と別の運用enforcementが必要。既存v1/v2変異経路・G0証拠・正式品質/性能基準は不変。

### 選択候補のjoint品質証拠と完全合成receipt接続（2026-12-06）

`tools/g0_selected_answer_preflight.py` は単一public-synthetic stratum5 novel queryに限定し、5つの外部固定metadata（observation/eligibility/selection/semantic/place）の候補順序、identity/digest、選択候補と意味/形態/rafsi/項rubricの同一対象性を結合。6固定公開Python sourceをSHA256/Git blob照合し、既存 `query_stats` を変更せず再利用する。旧数値validatorで妥当な未選択候補があれば通る反例を、選択候補のjoint claim不足として拒否する。21合成試験。固定sourceのin-memory loaderは単一threadの隔離合成試験用途のみ、実専門家/意味/実candidate payload/正式品質の認証なし。test144・goldの取得なし、freeze_allowed=false、formal_gate_pass=false、formal_g0_accepted=false。

`tools/test_full_receipt_approval_trust_v2.py` は既存の完全な採用→編集→取消の合成host/child/receipt/SQL fixtureをそのまま利用し、受入済み3段のcanonical packet/approval bytes・DB/前任pinを採取後、fixture mock解除し、PR91の実preflight/固定source mapで検証する。誤候補、旧承認、異なる前任、失効/使用済みnonce/古い結果を拒否。既存full verifierは前任承認の欠落・改変を拒否し、純粋preflight単独は実ファイル撤回を検出する機構ではない。preflight phaseのDB/subprocess/変異entryをtrap。合成統合試験1件、外部証拠は合成であり本人/時刻/crypto/本番変更認可を与えない。既存製品コード、品質契約、台帳、全8 G0 gate BLOCKEDは不変。

### v2履歴・外部信頼・選択品質・測定計画の統合読取経路（2026-12-06）

`tools/verify_product_user_trusted_chain_v2.py` は既存の選択履歴validatorをそのまま呼び、全受入stageのcanonical packet/approvalを固定パス・外部pinで読み、各stage外部policy/context/subject/resultの4文書を既存trust preflightに結合する。全stageのDB/前任/receipt/sense/operation、同一外部評価時刻・時刻source/evidence、nonce/signature/packet/approval/receipt/subject/resultの供給chain内重複を検査し、全履歴・外部claim再検証後の選択採用bindingとdigestを返す。31 source map。CLIは既存chainの--attempt/--stepと8/11/14外部SHA pinに--bundle PATH --bundle-sha256 SHAを追加（canonical JSON scope/attempt/step/chain_pins/stages、各stage documents/pins）。読取専用audit guard再利用。2合成試験（全3段の既存実受入fixture、API/CLI、意味的負例）。供給chain内の重複検査であり、全体最新性・永続nonce消費・ライブ失効・本人/署名/時刻認証・運用変更許可ではない。

`tools/verify_product_quality_chain_v2.py` はpublic synthetic限定の統合API/CLI（`--bundle PATH --bundle-sha256 SHA`、1MiB以内canonical JSON、内包各metadataはcanonical base64）。既存trusted chainを実行し、5品質文書・測定計画bundle・外部trust pin集合・選択採用binding・履歴digestを同じ外部品質bundleへ結合。実packet全候補のcanonical digest順序、承認候補、request SHAに由来するfixture query ID、辞書corpus/provenance、product ELF/retrieval/index/embeddingの観測可能arm projectionと登録arm、既存測定計画（dev96/test144別commitment・10,000 paired bootstrap）を検証。選択適切claim、全候補の欠測・形態/rafsi違反を拒否。既存numeric validatorから合成分母/分子を取得し、全stageの既存immutable SQL/FTS/lookup/history/exportを別途再検証、採用/編集の活性lookupと取消後の不在を別計数。再度trusted chainを検証し変化拒否。2合成試験（全3段API/CLI、候補/原本/arm/計画/欠測等負例、書込/外部実行trap）。意味・項のclaimは採用時の選択候補に限定し、編集後定義の専門判断、実artifact/ELFの真正性、完全なruntime config、独立事前登録主体・実dev/test・正式集計・本人認証・暗号・再生防止の実証ではない。合成数値は正式分母に入れず、正式測定0、gold_set_count=0、freeze=false、freeze_allowed=false、formal_gate=false、formal_g0_accepted=false、全8 G0 gate BLOCKED。本番変更経路・v1/v2既存source/公開実Rust CLI回帰/権利台帳は不変。
