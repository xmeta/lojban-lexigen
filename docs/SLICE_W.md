# スライスW: 固定Q製品へのV原本決定再生

## 目的と来歴

基底main `0c5debc2d7130088c5ae5a429a3fb1388bec6ef5`、tree `c43e565e134172c959ffc261a131ac738754494d`。V PR #35、初回独立修正要求6194404988、再査読6194492465、PR CI47397626896/main CI47398012499各114/114、Issue同期9/9（全OPEN）。Vの旧U欠測・新規実推論未達は変えない。

WはVの真正成功原本から既露出lexical要求1件の決定を取得し、Rの固定Q ELFに読み取り専用で再生する独立入口である。Vの固定J baseline/replayとQの全JSON値・要求SHA・候補出典・形態・根拠・状態を比較する。新規モデル呼出、再検索用の新規露出、承認、DB更新はしない。Uの実21操作は別の受入済み証拠として要求し、W自身の実行はbaseline/replayの2呼出のみ。

## 実装

- `tools/product_native_decision_replay.py/.sh`。Vの3 source pin、R/Q固定buildとlookup来歴、Uの4 checkpointと21操作、Vのinner/outer原本・S/O/v5/rightsの既存受入器を再利用。J/Q manifestの差分はmain.rs・store.rs変更とresident_lookup.rs追加だけ、共有13ファイル不変を要求する。公開作業rootの15ファイルとQ main treeの照合でもこの差分を確認した（実private manifestの今回読取なし）。
- 独立固定8 SHA: R build、R lookup、U完成、V完成、S監査済み導入、O導入、audit-v5成功、外部rights。完成Wの再検証にはさらに外部W SHA。外部権利の真正性や法的許諾をSHAだけで認定しない。
- host/WSL資源gateを既存より緩和しない。VのRAM下限6,120,513,720 Bも要求する。隔離bashはunshare -Urn、外部routeなし、bounded stream/PDEATHSIG、outer timeout980秒、内側960秒。各Q呼出30秒。資源拒否・欠測・不一致は非採用、retryなし。既存領域・原本を上書きしない。
- 固定Jと同じ元DBをfile: URI mode=ro&immutable=1で開き、元DB/sidecar/形態pinとQ ELF SHA、V決定bytesを各実行前と実行後に照合。parentは外部受入器を通して原本を再検証し、後段で固定実行入力と4完成receipt SHAを再照合する。これは観測時点間の検証で、同時不変性やOS全体のサンドボックスを証明しない。
- 生tokenなし、full_model_result_acceptance=false、formal quality/performance/offline/release=false、freeze=false。Wは意味評価や正式リリースの代替ではない。

## 回帰・実行境界

公開self-testは5件（合成parity・8 pin census・小実子process・外部証拠crosswalk・host/child/parent原本連鎖）。外部成功・資源・Q launchをmockした箇所は実実行と区別する。追加CIは本番Rust CLIを合成DBで6回呼び、通常lookupとreadonly URI lookupの一致、URI書込拒否、形態pin拒否、欠測DB非作成・元DB byte不変を要求する。test-only形態fixtureを混入させない。CIの実行結果はPR/mainの実ログで確認する。実J/R固定ELFのURI成功、新規推論、実Q21操作は未確認。

独立資源回復、真正な権利・全先行成功原本が揃う場合に限り、Windowsから新規未使用領域へ以下の入口を使用する（本スライスでは実行しない）。

```text
python -B -S tools/product_native_decision_replay.py --run --attempt N --r-build-sha256 R_BUILD --r-lookup-sha256 R_LOOKUP --u-sha256 U --v-sha256 V --audit-install-sha256 S --install-sha256 O --audit-outcome-sha256 AUDIT --rights-sha256 RIGHTS
```

出力はローカル専用 `.local-slice-w/q-v-replay-v1`。W成功の外部SHAと8 pinを `verify_completed(attempt,p,pin)` に渡す。失敗領域は保持し、再実行で上書きしない。前提欠測なら実行しない。

## 残存条件

前回host RAM1,406,349,312 Bの拒否を継承。独立回復観測なし、実機再probeなし、私有データ・モデル・wheel未読、WSL再起動なし。実R build/lookup、U21操作、wheel audit-v5/rights/S/O導入/ABI、V新規実推論、W再生、独立専門家・正式品質/性能・配布は未達。全Issue OPEN、gold0、正式閾値不変。


## Slice Y source delta compatibility

W now accepts exactly three changed shared source files (`src/main.rs`, `src/store.rs`, `tests/cli.rs`), exactly one added test file (`tests/resident_lookup.rs`), and 12 unchanged shared files. Any missing/extra source change is rejected. `V_FIXED` binds `native_worker_raw.py` SHA-256 `4ab768a91acbf074a92b74a3ca77a1350fc06b759651c0f28f4126e3ca599d16`; updated W script SHA-256: `9f46aa319fe45c6d704b0931a5eeeaeb155cb7336b14d4167244afab47f258ce`. No W replay was executed.


## Current-Q導入接続の固定SHA

WのV_FIXEDを raw worker `d6065e540f68e1fcf9e8b4437c9ca63335d1d52970757674e4fd0f8d4afa1933` とV `94344cdd22670e8bd9e16d850f18aa9368dee70b937d390fa2936edc84151770` に更新。Vは新current-Q導入証拠と現Q16/歴史Jのsource mapを結合する。Wの外部8 SHA、実Q R/U、固定J→Q差分、読み取り専用再生・非採用条件は変更しない。W実再生は未実施。
