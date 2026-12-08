# ラウンド30 報告（2026-12-08）

## 結論

- final30：関数基準 **6,417/7,504 = 85.51%**（final29 6,403 から **+14**）、記録基準 **6,422/7,553 = 85.03%**（+14）。高 328（±0）・中 6,089（+14）・低 666（-14）・不明 421（±0）・データ 49。
- **記録基準 85%（6,420件）を達成**（+2 上回る）。関数基準 85% は round 27 から継続達成。
- 変更 14件（降格 0、プロトタイプ変更 0、全て低→中）。内訳：マージ 12件（FP本体 4＋FP forwarder 8）＋ joint stage 2 の +2（__i64tos 双子）。
- 推論ファイル：`work/inference/inference-v4.1-v5-final30.json`、md5 `1b558d1f3b151ce9a4db6aff5ac7154e`。
- キット zip：`~/workspace/DevKit-final30.zip`（1,836,380バイト・387ファイル、md5 `5ae0310ac5e6243cc5adc983f9dd2d7c`、verify.json PASS）。
- インストール済みキットは final30（バックアップ `work/kit/DevKit-final29-backup/`）。

## 数え方の契約（再確認）

usable = high + medium のうち `export_kind != "data"` のみ。
関数基準 6,417/7,504、記録基準は 6,417 + data_medium 5件 = 6,422/7,553。

## エンジン修正：chained-bx phantom の修正（round-30 lever 2）

`work/wince_analyzer/extract/infer.py` の `_callsite_evidence` が、
`mov lr, pc; bx reg` / `blx reg` の呼出自体について dispatch
レジスタを dead-write の argc 投票から除外する（stack-slot の型付け
からも除外）。CACHE_VERSION 11 → 12。単体テスト 4件を
`test_infer.py` の `TestDeadAtCallSetup` に追加（bx呼出の target
ロードは setup ではない、genuine な低位引数は残る、blx 変種、
直接 bl には影響しない）。全 4件パス。

### 判明した真の機構（round 29 の記述の訂正）

round 29 は「setup window が連鎖呼出を越えて前の呼出の setup を
数える」と書いたが、実測では違う。`bx` は既に barrier で、window
は前の `bx` で止まっていた。phantom の正体は、**bx 呼出自体の
target ロード**（`ldr r3, [pc]` / `ldr r3, [r3]`）だった：r3 には
呼出先アドレスが入るのに、その書き込みが dead-at-call として
r3 の引数セットアップに数えられ、dead={3} → argc 4 になっていた。
gwes の __stod 8サイトは修正後に argc None（silent）になった。
`bx reg` の dispatch レジスタは呼出時点で target そのものなので、
同時に引数ではあり得ない（除外は sound）。直接 `bl`・`blx #imm`
には dispatch レジスタがなく影響しない。

### 影響範囲（filtered ファイルの再生成）

修正エンジンで filtered ファイルを再生成（`round30/round8-callsite-setup.json`、
97,196サイト維持、joint7 原本は不変）。変わった target は **32件
全て coredll の FP・数学ヘルパー**で、旧 modal は全て 4（slot 3
ヒント ≈0.87〜1.0）→ 新 modal は 2/1/none（slot 3 ヒント ≈0）。
例：__muls 200/200 modal 2 share 1.0、__adds 322 modal 2、
__stod modal none（14× argc 1、31× none）、sqrt は 18サイトが
argc 4 のまま（残存。別途要調査だが filed は medium 2引数で不変）。

## 変更14件

### A. FP本体 4件（低→中、プロトタイプ不変）

fpcrt/k.fpcrt __muls/__divs。根拠：本体 rbw [0,1]（逆アセンブルで
直接確認：r0/r1 を stack に spill してから r2/r3 を r0/r1 から
計算する。r2/r3 は scratch で incoming 値は読まない。呼出なし）
＋ filtered modal 2（__muls 200/200 share 1.0・3モジュール、
__divs 20/21 share 0.95・3モジュール）。Ghidra の 4引数デコンパイル
（`undefined4 param_3` を含む）は invented params として反証
（round 7 の adjudication・round 29 の FP-frame 修正と同じ類）。
`ghidra:disagree` タグは意図的に残した（Ghidra が考えを変えた
わけではなく、本体証拠で反証したため）。

### B. FP forwarder 8件（低→中、プロトタイプ不変）

coredll/k.coredll __muls/__divs/__i64tod/__itos。target-confidence
の前例（__adds/__subs が medium）に倣い、medium の fpcrt target
と同一プロトタイプの forwarder を medium にする。__i64tod/__itos
の target は round 7 から medium（stack-ghidra-agree）。
__muls/__divs の target は本ラウンドの A で medium になったもの。
filtered modal も一致（__muls 2、__divs 2、__i64tod 2・投票
13/14、__itos 1・投票 124/124。'none' は沈黙であって不同意ではない）。

### C. joint stage 2 の +2（低→中、プロトタイプ不変）

coredll/k.coredll __i64tos。twin-arity で [2,2] に pin（錨は
medium の fpcrt/k.fpcrt __i64tos、round 7 stack-ghidra-agree）。
round 29 の FP-frame 修正（filed 13引数→2引数）で arity が揃った
ことで joint が通るようになったもの。round 29 では joint 再実行を
しなかったため、round 30 で回収した。slot 変更なし、widening なし、
降格 0。stage 3 caller-mode pin は +0（finite-range 保留 14件、
pin 0件）。

## P8 再実行（round-30 wrapper、base final29、新 filtered）

候補 77件、採用 20件、保留 57件 — 採用 20件は全て tier/
プロトタイプ no-op（証拠タグ追加のみ）。保留理由は round 29 と
**バイト単位で同一**（audit 差分 0件）。P8 の新規寄与は **+0**。

## fresh diff（base final29）

promotion 555件、DEMOTION 4,438件、prototype-only 1,068件、
片側のみ 50件（round 29：566 / 4,439 / 1,074 / 50）。
usable-gaining promotion は 16件で、round 29 の 20件から採用済み
4件（GetOutlineTextMetricsW、MonitorFromWindow、SetViewportOrgEx、
StretchBlt）が抜けただけ。**新規の usable-gaining は 0件**。
残り 16件は round 29 と同じ理由で保留（CeLogData 多相、
MapCallerPtr stale、CreatePartition Ghidra 4 vs filed BOOL 3、
StringCch* 2サイト/1モジュール、他 n=1 等）。fresh 丸ごと採用は
今回もしない（DEMOTION 4,438件が裁定済み証拠を破壊する）。

## B1 再導出（final29 基準）

`derive_btrack30.py` で再導出：**B1 残り 577件**（タスク指定の
検証数と一致）。旧 591件から 14件が脱落（全て final29 で usable
になったもの）、新規追加 0件。SetViewportOrgEx が B1 リストに無い
理由は、round 29 で低→中になったため（low/none 条件を満たさない）。
「高優先クラスに取られた」という推測は誤りで、単に usable になった
ため。final30 の 14件昇格のうち B1 リストにあったのは coredll の
5件（__muls、__divs、__i64tod、__itos、__i64tos）で、**B1 残りは
572件**（k.* 双子と fpcrt 本体は B1 リスト外：C1 等の高優先クラス）。

## 検証

- マージ：`merge30.py` が base md5 `8c605b81…` を assert し、候補差分が
  変更 12件とちょうど一致すること、降格 0、全て低→中、ティア
  （高 328・中 6,087・低 668・不明 421・データ 49）を assert。
  候補 md5 `d0a31ccd…`。joint 候補は merge 候補と **2件だけ**違う
  こと（__i64tos 双子、tier＋joint タグのみ）を確認して final30 とした。
- キット差分：final29 キットとの差は coredll.h / fpcrt.h /
  k.coredll.h / k.fpcrt.h / manifest.json のみ（COVERAGE.txt は
  バイト同一。sig counts 6,778/775 は不変）。レンダリング済みヘッダで確認：
  __muls/__divs/__i64tod/__itos/__i64tos が medium（機構タグ付き）。
- 生成：venv python で `./wince-analyzer generate`（`--inference`
  final30、`--retired-conflicts`、
  `work/ablation/inference-v4-dict.json`、`--screen 800x480`、
  `--fat-inventory work/fat-prov/fat-inventory.json`、
  `--nand-evidence work/inference/nand-evidence.json`）。
  185 / 7553、sig 6778/775、provenance 一致（round 29 と同一）。
- pytest：**1,196 passed、12 subtests passed**（round 29 の 1,192 +
  新規 4テスト。途中で generality テストが 1件失敗したが、原因は
  infer.py のコメント中の機種固有モジュール名（sharplib 等）で、
  コメントから除去して全パスに戻した。コメントのみの修正でロジック
  は不変）。
- verify：**PASS**（キットと zip の両方で PASS。zip は展開した
  コピーでも verify PASS を確認）。
- ヘッダコンパイル：**188/188**（KitTest リビルドで
  kittest.c がキットスナップショットのヘッダでコンパイル成功。
  警告 23件は従来通りの int-conversion 警告）。
- KitTest：**PASS**（1回目で成功）。QEMU ログ
  `qemutest-final30.log`：`RESULT: PASS — test app ran from the
  generated kit`。RESULT/STAGE は mcopy で直接読んだ：
  RESULT.TXT `KIT-OK exports=7553 coredll=1805`（33バイト）、
  STAGE.TXT `HWND-OK`（7バイト）。rebuild はシステム python3 で実行
  （`rebuild-kittest-final30.log`：188 headers、186 defs、
  REBUILD OK）。

## 保留・繰り越し（ラウンド31へ）

- 記録基準 85% を達成（6,422/7,553 = 85.03%、+2 上回る）。次の
  目標は未定（親エージェント／ユーザーが決める）。関数基準は
  6,417/7,504 = 85.51%。
- B1 残り 572件。P8 保留 57件は変化なし。CeLogData は多相のまま。
  StringCch* 残りは ROM/NAND 外の caller 証拠が必要。
- sqrt の filtered 残存 argc 4（18サイト、share 0.69）は未調査。
  filed は medium 2引数で、昇格の話ではないが phantom の残存か
  別機構かの切り分けが残っている。
- **注意：round 31 の spawn はこのサブエージェントからはできない
  （depth 2、can_spawn=no）。親エージェントが spawn すること。**

## ログ・成果物

- [merge30.py](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/merge30.py)、[merge30-log.json](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/merge30-log.json)
- [wrapper_passthrough30.py](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/wrapper_passthrough30.py)、[passthrough-report.json](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/passthrough-report.json)、[held30-audit.txt](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/held30-audit.txt)
- [fresh_diff30.py](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/fresh_diff30.py)、[fresh-diff.json](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/fresh-diff.json)、[fresh-diff.md](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/fresh-diff.md)
- [final30-candidate.json](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/final30-candidate.json)
- [joint-stage2/](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/joint-stage2/)（+2）、[caller-mode-pin/](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/caller-mode-pin/)（+0、14件保留）
- [round8-callsite-setup.json](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/round8-callsite-setup.json)（修正エンジンで再生成した filtered 母集団）
- [derive_btrack30.py](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/derive_btrack30.py)、[b1-unanalyzed30.json](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/b1-unanalyzed30.json)（B1 577件）
- [generate-final30.log](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/generate-final30.log)、[verify-final30.log](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/verify-final30.log)、[verify-zip-final30.log](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/verify-zip-final30.log)、[pytest-final30.log](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/pytest-final30.log)
- [kit-final30/](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/round30/kit-final30/)
- 推論：[inference-v4.1-v5-final30.json](sandbox://workspace/sandboxes/wince-firmware-analyzer-20261205/work/inference/inference-v4.1-v5-final30.json)
- キット zip：[DevKit-final30.zip](sandbox://workspace/DevKit-final30.zip)
