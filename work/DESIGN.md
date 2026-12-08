# DESIGN.md — Windows CE Firmware / ROM Analyzer (host tool)

## 0. Status note — 2026-12-08 (current spec)
This document was written 2026-12-05 and updated 2026-12-08 to match
the tool as it actually behaves now. What changed since the original:
- **OS image format resolved** (§4.1): flat raw XIP ROM / NB0 — the
  2026-12-05 "FORMAT TO BE DETERMINED" is closed.
- **Scope** (§2): still Brain-only and one `emmc.img` per run, but the
  tool now also accepts degraded inputs in labelled partial-coverage
  mode (flat raw ROM, B000FF `.bin`, IMGFS detection/coverage).
- **Standing rules** (§3): SINGLE IMAGE ONLY (other images are
  test/evaluation material, never kit evidence); USERS DO NOT USE QEMU
  (QEMU is development-time verification only).
- **Inference** (§6.1, §6.4, §6.6): IR is formally adopted, not
  experimental; the linked engine covers all 7,553 exports; the
  two-clue rule, twin-transfer rule, and the in-house deterministic
  scorer are now documented; established mechanism findings
  (set-7 handle-class routing, r2-gate, +0x64 adapter, stream-driver
  rule, SetEvent absence) are recorded.
- **Current state** (§13): inference v5 / final28 = 6,399/7,504 =
  85.27% usable on the function basis (6,404/7,553 = 84.79% on
  the all-records basis, 49 data records excluded from the
  function basis); kit 188 headers / 186 defs, verifier PASS.
- **Directions** (§14, proposed not implemented): multi-layer /
  multiplex / interlinked engines, JOINT inference (the
  DEAD-AT-CALL-filtered joint fixpoint LANDED in round 26, +12;
  the staged pipeline LANDED in round 27, +16 joint re-run + 4
  caller-mode pins; the P8 wrapper pass-through argc LANDED in
  round 28, +20),
  verification-feedback loop, ensemble voting. Round 29 priority
  is the remaining 16 records to 85% on the record basis (the
  thin-population String* held set, the ordinal-resolution
  port into `infer_signatures`).
- **Test/evaluation material** (§15): 26 Sharp official Brain update
  files (incl. an ED-SA1 V170 ROM parsed unmodified by `romimage.py`)
  and the runner-based QEMU verification track.
Where an old passage contradicts current behavior, the current
behavior wins and the change is marked "evolved after 2026-12-05".
Historical passages are kept as history, not deleted.

## 1. What this is
A HOST tool (Windows 11 / macOS / Linux, Python 3 CLI) that analyzes a
Windows CE device firmware image and generates a per-device development kit
(include/def, headers, manifest, provenance map). Pipeline:
**Raw Extraction -> SDK Generation**.

Goal (user's words): MAXIMALLY collect usable API information from the CE
environment. NOT "restore a clean SDK". True 100% wanted: every export with
its real name + ordinal; signatures correct where device evidence supports
them, best-effort inferred (marked with provenance) where not; nothing
silently missing; headers must compile standalone.

DIRECTION (user, 2026-12-05): the DICTIONARY must NOT be the primary
mechanism — if we only rely on the dictionary, there was no point moving
to a powerful host tool. Performance is NOT a constraint on the host:
analyze deeply. Pipeline order: (1) parse the image -> real export
tables (primary, no dictionary needed); (2) HEAVY ANALYSIS: disassemble
everything, infer signatures from the code + call sites (§6.1).
Do NOT carry over on-device performance habits (256 KiB prefixes,
skipping work for speed): on the host, read whole files, disassemble
everything, cross-reference everything. Prefer thoroughness; keep sane
engineering bounds (cache disassembly results) but never cut analysis
for speed.

REDIRECT (user decision, 2026-12-05 ~09:55, "良い方にして"): the
dictionary is DROPPED from the tool entirely — it is no longer a tool
component at all, not even as confirmation. The tool's purpose is
device truth, not documentation fidelity. The retired 1,268-entry
dictionary survives ONLY as `work/tests/sigdb_eval.py`, a test /
evaluation-only asset (post-hoc benchmark ground truth), never loaded
by the runtime or kit generation, never shipped. Every signature in
the kit is therefore `inferred` (with evidence-based confidence) or
`unknown` (§6.3).

## 2. Scope — v1
- **v1 is BRAIN-ONLY, input is emmc.img (eMMC raw dump) only.**
  Target: SHARP Brain PW-AJ2 (PW-SH6, i.MX283 ARM926EJ-S ARMv5TEJ,
  WinCE 6.0, 128 MB RAM, 800x480 shell).
- SCOPE CUT (user, 2026-12-05 07:50): Brain eMMC ONLY. Do NOT do
  multi-format / multi-device work — no other input formats, no other
  devices. Depth on Brain eMMC instead. The plugin-style reader
  architecture below (§5) stays as a NOTE only; do not build it. The
  eMMC reader is the reader; no other readers are planned.
- DEGRADED INPUT MODES (evolved after 2026-12-05 — the scope cut above
  still governs the KIT TARGET, which is Brain eMMC only, but the tool
  now accepts other inputs in a labelled partial-coverage mode, never
  as a full kit run): a flat raw ROM image / NB0; a B000FF `.bin`
  (degraded coverage, labelled partial); IMGFS detection/coverage
  wired (`formats/imgfs.py`, `formats/detect.py`). Raw NAND is
  REFUSED except via `strip-nand`, which needs caller-supplied
  geometry (`--nand-geometry`, e.g. `2048+64` — never probed or
  guessed). A run on a degraded input says so in its output; it is
  not a Brain eMMC kit.
- PRIORITY (user, 2026-12-05 07:50): content quality first — (5) raise
  inference accuracy (v3 consumption, call-site gap fix) + (2) expand
  kit content; then (3) packaging (unified
  CLI, README, usage docs). Do NOT publish to any repo — the
  publication destination is still undecided by the user.
- The on-device WinCE app approach is ABANDONED (proven limits: user-mode
  cannot read XIP ROM; names/signatures unknowable on-device). Old sandbox
  (`~/workspace/sandboxes/wince-devkit-20261204/`, ARCHIVE, read-only
  reference) supplies ground truth + reusable parts (QEMU harness).
  Its dictionary survives here only as the test/evaluation asset
  `work/tests/sigdb_eval.py`. NOTE (cleanup 2026-12-05): the old verifier
  (verify_kit.py), PE linker (pelink.py), fixture-kit, and sd.img/.blr
  builders were deleted to recoverable trash by the user — do NOT depend
  on them. The verifier and any PE-linking helpers must be written FRESH
  in this sandbox, using design knowledge only (the PE-link format itself
  is documented in work/repo-notes/pe-link47.py + host-tools/README.md,
  which survive).

## 3. Standing rules (user's, authoritative)
- CLEAN applies ONLY to the tool's SOURCE: no device-derived data baked in
  (no export lists, hashes, strings, binary fragments from any device image
  or analysis output). The retired signature dictionary is NOT a tool
  component anymore (2026-12-05 redirect): it survives only as the
  test/evaluation asset `work/tests/sigdb_eval.py` (1,268 entries,
  written from public sources), never loaded by the runtime.
- What the tool DOES at runtime has NO cleanliness restriction. Generated
  kit is per-device, NEVER published, running the tool is the runner's
  responsibility. The user never limited anything to public APIs. Runtime
  inference (disassembly / call-site analysis) is allowed; inferred
  prototypes must be marked with provenance, never presented as documented
  fact.
- Tool is for publication; generated kit is not. Nothing extra mixed in.
- Scope: system kit only (see §7 provenance map + filter).
- SINGLE IMAGE ONLY (user correction, 2026-12-08): the tool takes ONE
  `emmc.img` per run and describes THAT device. Other images are
  test/evaluation material only, NEVER kit evidence — e.g. the
  ED-SA1 V170 ROM recovered from Sharp's official update files (§15)
  is used to test the tool's generality, never as evidence for the
  AJ2 kit. Accuracy improves by making the TOOL better on one image,
  not by borrowing evidence from another image.
- USERS DO NOT USE QEMU (user, 2026-12-08): QEMU is development-time
  verification only. The tool runs host-side on the image with no
  QEMU dependency and no emulator dependency at runtime; the end user
  never boots an emulator to get a kit.
- FINISHED PRODUCT (user, 2026-12-05): rules and knowledge are built
  in during development; the tool does not learn from use after
  delivery, and any Brain model must get a good result on first run.
  The user also frames the tool as young and still growing — "like a
  baby that learns as it goes" — during development: its ability is
  developed by us, by improving the engines and by researching better
  methods (web research into better signature-recovery methods is
  running, 2026-12-08; see §14). The baby grows in the workshop, not
  in the user's hands.

## 4. eMMC layout (Brain PW-AJ2, confirmed from the image itself, 2026-12-05)
Image: 6,605,935,104 bytes, sha256
4832a4eb34e76e4ee345580ffabd229610806d00f31d81349b7a14ba75210f23 (READ ONLY;
work on the sandbox copy at `emmc-copy/emmc.img`, never the original).
MBR valid (55aa). Partitions:

| MBR part | type | LBA | size | contents |
|----------|------|-----|------|----------|
| part0 | 0x0B FAT32 | 1624073 | 5507 MiB | user/dictionary data (NAND content: ToolsApp, fonts, etc.) |
| part1 | 0x53 | 256 | 512 KiB | SigmaTel boot partition: boot config block (magic 0x00112233) + SB boot slots A (LBA 260..594) / B (1284..1618) |
| part2 | 0x10 | 2304 | 32 MiB | Windows CE OS image |
| part3 | 0x0E FAT16 | 598031 | 501 MiB | mostly empty (BOOK dir only) |

LBA 1: `STMP` marker. SB boot image is AES-128-CBC encrypted (zero KEK);
v1 does NOT need to decrypt it (EBOOT is inside, but the OS image is the
target). EBOOT loads the type-0x10 image and jumps to it.

### 4.1 OS image (type 0x10, file offset 0x120000, 32 MiB) — RESOLVED (2026-12-05): flat raw XIP ROM image / NB0
- ECEC marker at part2 offset +0x40, pTOC at +0x44, ROMHDR offset at
  +0x48; load base `0x80200000`; ROMHDR at eMMC file offset
  `0x1C84524`.
- **151 modules + 51 files**, zero compressed sections.
- Real exports: **7,503 ROM exports** (7,285 named, 218 ordinal-only,
  189 forwarders; EAT holes excluded). Kit totals are **7,553 exports
  / 185 modules** after merging 50 NAND own exports (§7.6).
- CORRECTION to the 2026-12-05 notes below: the `ECEC` hit at
  `0x120040` was NOT a false positive — it is the real marker
  (part2 +0x40). The other listed hits (`0x1c38d40`, `0x2120040`,
  `0x3c38d40`, `0x4120040`, `0x4b56838`) remain unexplained/false.
  The "no ROMHDR string / no CECE TOC signature" observations below
  were an artefact of looking in the wrong place; the ROMHDR is at
  `0x1C84524`, not in the last 2 MB of the region.

Findings so far (2026-12-05, superseded where the resolution above
says otherwise — kept as history):
- Starts with ARM code (`16 04 00 ea` = `B #0x1060`, then zero padding).
- NO `B000FF` BIN-record signature anywhere in the first 512 MB.
- NO `ROMHDR` string, NO `CECE` TOC signature in the last 2 MB of the
  32 MB region; last nonzero byte at image offset 0x1efffff (last 1 MB is
  zero padding, so real content is 31 MB).
- Entropy: 5.53 (first 64 KB) / 5.98 (1 MB in) / 7.42 (16 MB in) — mixed
  code + high-entropy (possibly compressed) data.
- Strings present: `coredll.dll` (UTF-16LE, several offsets; ASCII at
  0x42bff4, 0x8e7fe2), `kernel.dll` (0x116c, 0x42bfe8), `nk.exe` (0x50ff0).
  NO `Windows CE Kernel` string.
- Naive MZ scan: 198 `MZ` occurrences, only 4 with a sane e_lfanew + `PE`
  (at image offsets 0x1c571b4, 0x1c5a1b4, 0x1c5cdb4, 0x1c60fb4).
- HYPOTHESES (superseded by the resolution above): (a) raw XIP ROM
  image with TOC elsewhere / nonstandard placement — CORRECT;
  (b) XPR-compressed image (romimage compressed ROM) — wrong, zero
  compressed sections; (c) EBOOT-specific container — wrong. The
  QEMU machine source (`hw/sharp-brain/` in samusun343-ai/qemu, branch
  brain, public) implements the boot chain and may show exactly how the
  NK image is loaded — check it before guessing further.

## 5. Architecture (current layout, 2026-12-08 — evolved after 2026-12-05)
Package `wince_analyzer/`, ~22,500 lines of tool code excluding
~18,600 lines of tests (41,127 lines total). The plugin-style
`readers/` layer in the 2026-12-05 draft was never built — image
detection and format handling live in `formats/detect.py` and the
format modules directly. CLI: `./wince-analyzer` with subcommands
`analyze` (whole pipeline), `extract`, `infer`, `generate`,
`verify`, `coverage`, `info`, `strip-nand`.
```
wince_analyzer/
  cli.py               # entry point: analyze <image> --out <kitdir>
  formats/
    romimage.py        # raw XIP ROM image: ROMHDR/TOC, XPR
    fat.py             # pure-Python FAT12/16/32 reader (no mtools dependency)
    pe.py              # PE32 parser: headers, sections, exports, imports,
                       #   resources, debug, relocations
    b000ff.py          # WinCE .bin record format (degraded-coverage mode)
    imgfs.py           # IMGFS detection/coverage
    bootblob.py        # STMP boot-blob inventory
    detect.py          # image-kind detection (model string read from
                       #   the ROM header at runtime, never hardcoded)
    nand.py            # raw NAND geometry handling (strip-nand only)
    xpress.py          # XPress decompression
    # hive.py: registry hive (.hv) parser — NOT YET WRITTEN (§7.8)
  extract/
    model.py           # common data model: File, Module, Export, Import,
                       #   RegistryKey/Value, DeviceProfile
    infer.py           # signature inference (HEAVY, §6.1): disassemble
                       #   every module with capstone; per-export evidence
                       #   from own code + call sites across all modules +
                       #   return-value usage + strings/debug remnants;
                       #   cross-module consistency; confidence + provenance
                       #   per inferred signature. No dictionary is used
                       #   anywhere in the inference (2026-12-05 redirect).
    linked.py          # linked inference engine: all 7,553 exports
                       #   linked; evidence propagates between connected
                       #   functions; twin transfer; promotion decisions
    input_use.py       # two-phase input-use analysis (round 10)
    callsite_setup.py  # caller register-setup analysis; DEAD-AT-CALL
                       #   classification (round 10)
    ml_predict.py      # in-house deterministic scorer (caller-side
                       #   register-setup logistic): evidence in, argc-
                       #   class probabilities out; its vote counts as
                       #   ONE clue under the two-clue rule (§6.1).
                       #   This is the "Jev-like" model of the design
                       #   notes — the name Jev appears nowhere in code.
    coverage.py        # coverage accounting for the QEMU track (§9, §15)
    provenance.py      # §7 provenance map engine
    bindiff.py         # binary-diff helpers (incl. IR tag consumption)
  naming/
    engine.py          # evidence-derived parameter names (§12):
                       #   Hungarian default, own-dialect switchable
  sdk/
    # sigdb.py REMOVED 2026-12-05 (redirect): the dictionary is no
    #   longer a tool component. It survives only as the test /
    #   evaluation asset work/tests/sigdb_eval.py (1,268 entries),
    #   never imported by any runtime module.
    types.py           # wince_types.h content (must cover every type used
                       #   by inferred prototypes)
    generate.py        # defs, headers, manifest.json, COVERAGE.txt,
                       #   README.txt, build-import-libs.sh, provenance.json;
                       #   split-aware rendering (§6.6); duplicate-name
                       #   normalisation (§6.5); trusted-unknown rule (§6.3)
    verify.py          # host verifier, written FRESH here (old
                       #   verify_kit.py was deleted; do not depend on it)
    pelink.py          # fresh WinCE PE linker for test apps (old pelink.py
                       #   was deleted; write from the documented format in
                       #   old-sandbox repo-notes/pe-link47.py + README)
    sdapp.py           # Brain additional-app packager (AppMain.exe /
                       #   AppMain.cfg / index.din / AppMain.blr); the
                       #   .blr byte-sum algorithm was derived from this
                       #   image's wceprj version — a different wceprj
                       #   version would need re-derivation
  tests/               # SYNTHETIC fixtures only (never real device data)
```

The extractor never assumes eMMC layout: model/TOC information is
read from each input image at runtime (2026-12-05 user rule — no
model-specific values hardcoded).

## 6. Extraction pipeline (v1)
1. Parse MBR + partitions (emmc_brain reader).
2. OS image partition (type 0x10): identify format, find the image's own
   file table (TOC or BIN records — whichever it is), extract every module
   as a PE; parse REAL export tables (names + ordinals + RVAs +
   forwarders); collect import cross-references (by name/ordinal) across
   all modules; record file inventory with hashes.
3. FAT16/FAT32 partitions: pure-Python FAT reader; full file inventory
   (path, size, SHA-256/CRC32, timestamps); PE files found there are
   modules too (e.g. \NAND content-app DLLs such as ACfB_PAPPS.dll).
4. Registry hives if present (system.hv/user.hv): parse to RegistryKey/
   Value model; install records feed the provenance map (§7.4).
5. Device profile: OS version, CPU arch, memory, screen — from image
   headers + known Brain model facts (model-level knowledge is allowed).
6. Signature resolution per export (pipeline order is the point — see
   the DIRECTION note in §1):
   (a) PRIMARY: the real export tables parsed from the image give names +
   ordinals + RVAs + forwarders. No dictionary needed for this.
   (b) HEAVY ANALYSIS (§6.1): disassemble everything; infer each
   signature from evidence. This is the reason the tool is a host tool.
   Inference runs FRESH for the input image by default; the current
   inference file is `work/inference/inference-v4.1-v5-final23.json`
   (§13). Older finals stay loadable via an explicit `--inference`
   for comparison.
   (c) [RETIRED 2026-12-05 — dictionary dropped from the tool.]
   There is no dictionary confirmation step anymore. The
   DWORD-aware comparison of §6.5 survives ONLY as the generic
   evaluation utility `generate.prototypes_agree`, used by the
   post-hoc benchmark `work/tests/eval_v4_vs_sigdb.py`, never by
   kit generation.
   (d) UNKNOWN placeholder (ordinal-only, `extern void*
   Ordinal_N(void);` pattern) with the reason recorded, only when no
   evidence supports any signature.
   (e) IR LIFTING (§6.4) as an additional evidence source — FORMALLY
   ADOPTED 2026-12-04 (user correction: IR is allowed). angr lifts
   ARM to VEX IR; IR evidence is consumed as `ir:*` tags. IR-derived
   signatures are still `inferred`, never `documented`. Ghidra is a
   second opinion (§6.3). IR never blocks the capstone mainline.

### 6.1 Heavy signature inference (host analysis)
For EVERY export, collect evidence from:
   a. The exported function's OWN code: prologue, stack-frame layout,
      register usage, return-value behavior (ARM APCS: r0-r3 args,
      stack args, lr). Disassemble with capstone (ARM/Thumb as
      appropriate per module).
   b. CALL-SITE analysis across ALL modules: for each export, find
      every call site in every module's code; examine argument setup at
      each site (registers loaded, stack pushes, constants/strings
      passed, pointer-vs-integer evidence); converge on arg
      count/types from MANY sites agreeing.
   c. Return-value usage at call sites (checked against NULL? used as
      a pointer? compared? stored?).
   d. Strings/constants and debug remnants (PDB paths, CodeView, debug
      directories) where present.
   e. Cross-module consistency: the same function called from many
      places must yield ONE consistent signature; flag conflicts.
Every inferred signature carries provenance + confidence (see §6.3).
Never present an inference as a documented fact.

Engine rules added after 2026-12-05 (current behavior):
- **Two-clue rule for medium promotion.** A record generally reaches
  medium only with two independent clues: `n_arg_sites >= 2 and not
  split`, or own-code argc plus at least one arg site
  (`extract/infer.py`). One clue alone leaves the record low.
- **Linked engine** (`extract/linked.py`): all 7,553 exports are
  linked; evidence propagates between connected functions, and
  promotion decisions consider the linked neighborhood. The final
  tier decision is still per record — see §14 for the proposed JOINT
  inference direction.
- **Twin-transfer rule** (`extract/infer.py`:
  `apply_twin_transfer_rule`, rounds 6–7): same-name twins
  (e.g. `coredll.dll` / `k.coredll.dll`) transfer evidence between
  copies under the rule's conditions; the transfer is tagged
  `v5:source:round6:twin-transfer`.
- **In-house deterministic scorer** (`extract/ml_predict.py`): the
  caller-side register-setup logistic — evidence in, argc-class
  probabilities out, shipped inside the analyzer as runtime data.
  Its vote counts as ONE clue under the two-clue rule. This is the
  "Jev-like model" of the design notes (Jev itself is TypeSafe AI's
  System One decision model; the hosted paid API is NOT used).
- **Stream-driver contract rule** (`extract/infer.py`, round 4,
  adopted for final6): the standard stream entry points have fixed
  arg counts defined by the stream-driver interface — Deinit 1,
  Open 3, Close 1, Read 3, Write 3, Seek 3, IOControl 7, PowerUp 1,
  PowerDown 1. Init is version-dependent: CE <5 = 1 arg; CE 5.x = 2
  args; CE 6+ = 2 args; unknown version → skip. (An earlier note
  saying CE 5.0 = 1 was wrong and was corrected.) A module is
  treated as a stream driver only when it demonstrably exports many
  distinct stream-entry tails.
- **SetEvent is genuinely absent from this device** (QEMU-verified
  by ordinal order: EventModify 494, CreateEventW 495, Sleep 496,
  WaitForSingleObject 497). Use EventModify; the "set" argument is
  3. `lstrlenW` / `lstrcpyW` / `lstrcatW` are likewise absent. The
  engine must not invent these exports, and call-site analysis must
  not expect them.

### 6.1a Data-export classification (round 25; `extract/blindspot.py`)
Some EAT entries point into a **non-executable section**
(typically `.data`), so the export is data, not a function —
vtable pointers, string tables, `in6addr_any`/`in6addr_loopback`,
`??_7exception@std@@6B@`. The classifier (`blindspot.py`,
`apply_data_reclassification`) marks such a record
`export_kind: "data"` with `data_section` (the section name),
`data_declaration: "extern unsigned char <name>[];"` (untyped on
purpose — section evidence alone cannot say the type), and the
evidence tag `section:data`. The old function-shaped
`prototype` is KEPT as an audit artifact (data bytes read as
code) and must never be emitted as a function; `generate.py`
(`ResolvedExport.export_kind` / `data_declaration`,
`resolve_export`) emits the data declaration instead.
`sig_confidence` is kept verbatim (it records what the old
function inference believed, now superseded) — the counting
change comes from `export_kind`, not from editing tiers, so
there are no demotions here, only category changes.
**Count contract** (`blindspot.count_functions`): data records
are NOT functions and are excluded from every tier count and
from the usable rate. Final25 has 49 data records (5 medium /
44 low by their stale tiers) out of 7,553 records, so the
function basis is 7,504 and the record basis is 7,553 — the two
bases must never be mixed in one sentence. (Final25 was first
reported 6,361/7,553 = 84.23%; recounting on the function basis
gives 6,356/7,504 = 84.70% usable. The 5 medium data records
were the difference.)
Held: 12 further `.text`-resident candidates (round 26) are
measured but NOT reclassified — no general engine rule yet
distinguishes data from code inside `.text` (a "no .pdata +
0 call sites" rule would misclassify real code such as
`__rt_udiv10`), so they stay function records until such a
rule exists.

### 6.1c Placeholder returns + staged joint pipeline (round 27; `extract/joint_fixpoint.py`, `inference/round27/caller_mode_pin.py`)

**Placeholder returns are not measurements.** The fresh engine
uses `DWORD` as the generic placeholder when a return is unknown
(`infer.py`: `ret_known or "DWORD"`, documented as "the return
type alone never disagrees with a reference return"), `void *`
for no-evidence records, and the argc-correction paths
(`consume_v4.dword_placeholder`) reset the WHOLE prototype to
`DWORD` return + `DWORD` args. The joint fixpoint used to read a
frozen record's filed return spelling as a definite kind, so a
placeholder could veto its twin's filed `void` (round-27 case:
coredll `DismountPartition` filed `void` — Ghidra says void on
both sides — held for `ret-kind void-vs-nonvoid` against the
k.coredll twin's `DWORD`, which came from an argc correction) or
block a ptr/int join (k.winsock `inet_ntoa`: the k.ws2 twin's
`DWORD` vs the `char *` four other twins agree on). Since round
27, `_init_states` treats a placeholder spelling (`DWORD` /
`void *`) as kind `"unknown"` UNLESS the record itself carries
return-measurement evidence (`_has_return_evidence`, mirroring
`linked.l1_type_clues`: `owncode:no-retval` for non-wrappers,
`retval:checked-null/used-ptr/stored/returned`,
`ir:function-retval-written:const:/load`,
`ir:context-retuse-nullcmp/returned`; `ghidra:agree` is argc-only
and excluded, as is bare `ir:function-retval-written:call`). A
deliberate spelling (`void`, `BOOL`, `HRESULT`, `LPVOID`, …) is
always kept. Nominal slot types are likewise not adopted from
unknown-source twins (their `DWORD` args are defaults, e.g.
`RegisterTaskBar` `LPVOID` → `DWORD`). Unit tests in
`wince_analyzer/tests/test_joint_fixpoint.py`.

**Staged joint pipeline (DESIGN §14, first half, landed).**
Stage 1 is round 26's joint fixpoint on final25 (+12 coredll).
Stage 2 re-runs the same engine on the new baseline: the stage-1
promotions become anchors, so their twins promote (round 27: the
12 k.coredll twins, own floor == now-medium coredll twin argc, 0
caller sites). Stage 3 re-runs again on the stage-2 candidate:
+0, the twin chain is exhausted. A control run of the fixed
engine on final25 reproduces round 26's +12 as a subset, plus
the 2 records the placeholder bug had held — +14, 0 demotions,
no prototype changes. (The FIRST stage-2 attempt mixed the OLD
round-8 targets file with the NEW filtered sites file and
promoted `CeLogData` + `__divs` — both polymorphic-isolated
under the correct inputs. Caught by the input-md5 check against
round 26's run; the wrong-input output was discarded, not
shipped. The joint's `--round8` / `--round8-sites` pair must
always come from the same extraction.)

**Caller-mode pinning (stage 3b).** The joint refuses to guess
inside a finite arity range `[lo, hi]`. `caller_mode_pin.py`
pins it to `hi` only when the callers settle it: filed argc ==
hi == caller mode, ≥ 2 agreeing sites, modal share ≥ 0.80, ≥ 2
distinct caller modules, no recurring value strictly inside
`(lo, hi)` — AND a corroborating second source: own-body floor
== lo (the joint's own+caller pair) or a second caller
population (NAND modal == hi, share > 0.6, n ≥ 10). Ghidra /
name-match agreement alone is deliberately NOT a second source
(v5 policy). Tier-only: the prototype is left byte-identical.
Round 27 pinned 4 (FormatMessageW, GetSystemPowerStatusEx,
GetSystemPowerStatusEx2, InterlockedExchange — the last on ROM
183/183 + NAND modal 30/49; the 19 NAND 4-votes are 6 distinct
apps, 14 of them copies of one app, showing the stale-register
signature r3-set-without-r2). Held on purpose: records whose
caller mode differs from the filed argc (StringCb/Cch*,
`__muls` — adopting the mode would CHANGE the prototype; the
64-bit helpers' 2-vs-4 DWORD question is a round-28 lead).

### 6.1d Wrapper pass-through argc (round 28; `extract/infer.py`, P8)

A thin wrapper reads only some of its registers itself and
forwards the rest to an inner routine, so `argc_reg =
max(read-before-write)+1` undercounts it. P8 adds a per-start
consumed-set least fixpoint to `analyze_module`: `consume[s]`
= RBW ∪ {registers live at a direct call and consumed by the
callee}, seeded from RBW, iterated to stability (max 64
rounds). A callee whose consumed set is a contiguous prefix
{0..k-1} with k > the wrapper's own argc, where the wrapper
forwards ≥ 1 register in [own_argc, k), records candidate
`passthrough_argc=k` (+ `passthrough_target_rva`,
`passthrough_forwarded`, `passthrough_consumed`) in the
owncode dict. Guards mirror the P6 sealing pass: ARM callers
only, no thunks/tail-call aliases/tail calls, no stack args,
callee must be complete (saw_return, not thunk/alias, not
Thumb) for the DIRECT step. The fixpoint's transitive step
deliberately does NOT require saw_return (the vsnprintf core
exits by tail call yet reads r0/r2/r3 up front; requiring a
return blinded depth-2 pass-through). A gapped consumed set
(e.g. {0,2}) is refused. `CACHE_VERSION` 10 → 11.

The naive leak (RBW ∪ live-at-call) was rejected: it
over-counts — the CatW inner's r3 is live-but-unconsumed at
its strlen call, which wrongly gave CatW/CatA k=4; the
fixpoint gives k=3. `_infer_one` adopts the candidate only
when caller votes corroborate (register-part mode == k, ≥ 2
sites, share ≥ 0.80 — the round-27 pinning bar minus module
count, which `_infer_one` cannot see); the adopted candidate
adds an `owncode:passthrough-Kargs` tag. Unit tests in
`wince_analyzer/tests/test_infer.py` (`TestPassthroughArgc`, 5
tests). Round 28: 77 candidates, 20 accepted (+10 usable:
StringCb/Cch* ×8, CeCloseCallerBuffer, DPA_DestroyCallback,
CommandBar_GetMenu, StrCpyNW — each coredll + k.coredll twin;
see `inference/round28/wrapper_passthrough.py` for the audit
with the filtered caller populations). The stage script's
acceptance additionally requires the filtered modal == k with
share ≥ 0.80, n ≥ 2, ≥ 2 caller modules, Ghidra agreeing or
absent, and twin k matching. k.coredll records are
corroborated via their coredll twin's population: k.*
exports are never called directly by user code, so a self
entry holds only internal callers.

**Ordinal-import callers drop out of raw sites (round-28
finding).** `analyze_module`'s raw callsite population drops
ordinal-import callers (they resolve to `Ordinal_N` keys that
match no named export) — e.g. coredll!StringCbCopyW has 0 raw
sites but 16 filtered sites. The fresh `_infer_one` gate is
therefore usually silent on real images; corroboration must
use the filtered population (same as rounds 26/27 joint +
pinning). Porting ordinal resolution into
`infer_signatures` was deferred (blast radius too big);
it is a round-29 lead.

**Resolved by the P8 work, not by promotion:** `__muls` /
`__divs` filed 2 args is CORRECT (single-precision float
helpers: fpcrt #984/#963 read only r0/r1; controls #983/#962
`__muld`/`__divd` save all of r0–r3 at entry for 2 doubles).
The round-27 suspicion (64-bit args = 4 DWORDs) was wrong,
and the 64-bit arg order stays standard ARM EABI (low DWORD
r0, high DWORD r1, proven by fpcrt.dll).

### 6.1b Forwarder-name mechanism (round 25; `sdk/generate.py`)
Many ordinal-only exports have a real name that exists nowhere
else in the image except in another module's forwarder table:
`coredll` forwards `_cabs` to `FPCRT.#1000`, so fpcrt ordinal
1000 IS `_cabs`. `_forwarder_name_map` (built at runtime from
THIS image's forwarder entries — nothing hardcoded) maps
`{target module lower: {ordinal: real name}}`. Two sources
disagreeing on one (target, ordinal) drop that entry (no
majority vote). A kernel twin (`k.<target>`) inherits the entry
when it has an export at the same ordinal (the twins share the
export table); a conflicting twin entry is dropped the same way.
Only `#ordinal` targets map (a `TARGET.Name` forwarder carries
no ordinal). `resolve_export` uses the map to (a) find the
inference record — keyed by the real name since the round-25
lever-2a rename — for an ordinal-only export, and (b) declare
the header under the real name instead of `Ordinal_N`. The
`.def` keeps `NONAME` (the DLL exports by ordinal; pelink
always imports by ordinal), so the loader still resolves by
ordinal. Without a map entry the old `Ordinal_N` behaviour
applies unchanged. Round 25 named 94 fpcrt/k.fpcrt forwarders
this way (e.g. ceilf/fabsf/floorf/sqrtf via `FPCRT.#1032/1037/
1039/1051`).

### 6.2 Dictionary confirmation — RETIRED (2026-12-05 redirect)
The dictionary is dropped from the tool: no confirmation step, no
`documented` / `documented-dict-only` / `inferred-conflict` tiers.
This section is kept as history only. The retired dictionary
(1,268 entries, public sources only) survives as the test /
evaluation-only asset `work/tests/sigdb_eval.py`; the post-hoc
benchmark `work/tests/eval_v4_vs_sigdb.py` compares v4's inferred
arity against it as ground truth and reports one evaluation-only
number that never feeds back into any tool decision.

### 6.3 Confidence + provenance marking scheme
Each export in the manifest + each prototype in the headers carries:
- `sig_source`: `inferred` (code evidence; the only signature tier
  besides unknown since the 2026-12-05 dictionary redirect — the
  `documented`, `documented-dict-only` and `inferred-conflict`
  tiers are retired) | `unknown` (no evidence).
- `sig_confidence`: `high` (many agreeing call sites + own-code
  evidence) | `medium` (some evidence, e.g. few call sites or
  own-code only) | `low` (weak/single evidence) | `none`.

**Trusted unknown-source prototypes (round 11).** "Unknown" is
sometimes a merge-time artefact, not an engine verdict: the
round-4/6 dynamic-build scripts and the round-9/10 live-trace
merges wrote a real prototype + medium confidence while leaving
`sig_source` "unknown". The generator therefore trusts an
unknown-source record's prototype when all three hold: confidence
"medium", a real prototype (not the `void* X(void)` placeholder),
and evidence naming a live/dynamic device-derived source --
`v5:source:dyninv:unicorn-v2`, `v5:source:round9:gdbstub-live`,
`v5:source:round10:kcall-live`, or (round 12)
`v5:source:round11:qemu:test11b:pass` (explicit set, not a prefix;
the first three sample-checked by direct disassembly in round 11;
the QEMU tag covers the 3 k.coredll records whose return types
come from Ghidra named signatures on real bodies, corroborated
by the QEMU clean returns). Round 18 extends condition 3 with a
general rule, not a per-record entry: a QEMU-pass tag from a
numbered test round also qualifies, in either attested spelling --
`v5:source:round<R>:test<T>` (the round-16/17 merge shorthand,
written by the merge only for candidates whose live QEMU leg
PASSED in that numbered test round) or
`v5:source:round<R>:qemu:test<T>:pass` (the round-9/10/11 long
form, of which test11b is one instance). The patterns are
anchored full-tag matches: tags naming static or held work
(`round<R>:pred0`, `:fsd`, `:held`, `:exploration`) and the
legacy unnumbered `qemu:test<T>:pass` tags do not qualify. In
final18 the extension newly trusts exactly one record
(`edwopt.dll e_f_opt_dirunlock`, test18 S39-6u PASS); its twin
case `e_f_opt_setlocale` stays held (low confidence, pred0
evidence only, no live QEMU leg). See `resolve_export` in
`sdk/generate.py` and `work/inference/round18-trusted-report.md`.
`sig_source` label deliberately stays "unknown" -- promoting it
to "inferred" would let the record displace body-confirmed
inferred forms in duplicate-name normalisation -- and the
evidence gains the `trusted-unknown-prototype` marker tag, so
both the `UNKNOWN SIGNATURE` and the `NAMING-GENERATED` header
comments say the prototype was kept under this rule instead of
claiming a placeholder. The record competes in normalisation as
unknown, so it only ever fills a `void*` slot; where its
prototype already matches the canonical twin's, no rewrite fires
and it keeps its own unknown label (26 records on the reference
image). See `resolve_export` in `sdk/generate.py` and
`work/inference/round11-kit-quality-report.md`.
- `sig_evidence`: short structured tags, e.g.
  `callsites:12-agree`, `owncode:prologue-4args`,
  `retval:checked-null`, `strings:2`, `debug:pdb-path`,
  `ghidra:agree`, `ghidra:disagree`, `nand:callsites`,
  `v3:dict-confirmed` (see the v4 provenance note in §11: 463
  carried v3 forms keep dictionary-originated parameter types /
  names, marked honestly with this tag, never as documented fact).
Header comments use the same wording, e.g.
  `/* INFERRED (medium, callsites:8-agree, owncode:prologue-3args): ... */`
  `/* UNKNOWN SIGNATURE: <dll> ordinal <n> — no evidence */`
The verifier checks that every export has a sig_source + confidence
recorded, and that no `inferred`/`unknown` export is presented as
documented.

**Ghidra name-matched agreement is NOT corroboration (2026-12-05,
v5 graduated middle path; main-agent decision).** Ghidra can recognise
a function by name and apply a type from its own bundled Win32
signature database, so `ghidra:agree` + `ghidra:name-matched` is
database recall keyed by the device's own export name — agreement with
angr/IR shows the types are *correct*, not that a second independent
device measurement exists. It is the same category of external
knowledge as the retired dictionary (dropped even at 90.0% right), so
the same principle applies: **name-matched Ghidra agreement stops
counting as corroboration for confidence promotion. No record moves
low -> medium on `ghidra:agree` + `ghidra:name-matched` alone, and no
new Ghidra promotion may be created on that basis.** This refines the
v4 plan ("where angr and Ghidra agree, confidence rises", §6.4) for
the name-matched case. `ghidra:decompile-ok` agreement is UNAFFECTED:
a real decompilation is genuine second inference from the ROM bytes,
and it agrees with IR at the same ~98% rate where checkable.
The split is recorded per record with a `confidence-basis:*` tag in
`sig_evidence` (appended by the v5 tier pass, never a prototype
change; the `ghidra:*` provenance tags are kept):
- `confidence-basis:device` — the record's tier is corroborated by
  device evidence (fresh IR lift: adoption-grade support, or per-arg
  pointer-kind agreement with Ghidra's pointer claim).
- `confidence-basis:name-matched` — the record's tier rested on
  name-matched Ghidra agreement only, with no device corroboration;
  such records sit at low until device evidence corroborates them
  (a later IR/callsite pass may re-promote any of them on device
  evidence alone — nothing is deleted, prototypes are kept as
  inferred-low with `ghidra:*` provenance).
Applied in `inference-v4.1-v5-ghidra.json` (from
`inference-v4.1-v5.json`; per-record lists in
`work/inference/ghidra-tiers-lists.json`, method in
`work/inference/ghidra_tiers_recompute.py`): of the 186
name-matched Ghidra-promoted mediums among the 463 re-derived
entries, 88 keep medium (`confidence-basis:device` — tier A
adoption-grade IR support, or per-arg PTR agreement in tiers B/C)
and 98 drop to low (`confidence-basis:name-matched`); of the 410
angr0-adopted prototypes, the 387 name-matched mediums cap at low
(`confidence-basis:name-matched`) and the 23 generic-low stay low
untouched; the 9 decompile-ok promoted mediums are untouched.
Usable share 75.74% -> 69.32% (high 246 + medium 4,990 = 5,236 /
7,553). Future consumers: a medium record carrying
`ghidra:name-matched` must ALSO carry `confidence-basis:device`
(or fresh device evidence) — a name-matched tag alone never
justifies medium.

### 6.5 Systematic conflict resolution (2026-12-05)
User direction: resolve conflicts SYSTEMATICALLY by adjusting the
engine, NOT one by one — one-by-one fixes mean conflicts keep
recurring. The kit's 330 conflicts (v1 inference + merged 642-entry
dictionary) were mostly an artefact, not real disagreements: the
generator compared dictionary vs inference with naive string
equality, while the v2 engine already compared them DWORD-aware.
The fix had three mechanisms (ablation in logs/iterations.md):
(a) switch the kit to inference-v2.json (the generator's
`--inference` now defaults to inference-v4.json; v1/v2/v3 stay
loadable via an explicit `--inference` for comparison);
(b) align the comparison; (c) a winner policy for genuine
disagreement. `sdk/generate.py` is where all three lived.
RETIRED 2026-12-05 (dictionary redirect): (b) survives ONLY as
the generic evaluation utility `generate.prototypes_agree`
(used by `work/tests/eval_v4_vs_sigdb.py`, never by kit
generation); (c) is deleted entirely. The "Result on this
image" paragraph below is history of the dict-based kit.

(b) DWORD-aware comparison (`generate.prototypes_agree`, importing
the helpers from `extract.infer` — `parse_prototype`,
`_dword_count`, `_ret_compatible` — which is the source of truth;
do not re-derive the logic here). Argument counts are compared in
DWORDs, not parameters: DOUBLE / CY / DATE (and LONGLONG /
ULONGLONG / LARGE_INTEGER / ULARGE_INTEGER) occupy TWO argument
DWORDs each; pointers always one. Varargs: the reference's count
is a fixed-argument minimum (the `...` contributes no DWORDs).
Return: an unknown inferred return never conflicts — the engine
records an unknown return as the generic `DWORD` placeholder
(`infer._choose_ret` returns None), so an inferred `DWORD` return
agrees with any reference return; a known inferred return is
compared by coarse class (ptr / int / void). Parameter names and
per-position types are not compared (the inferred form uses
placeholder names `a0`... and placeholder types `DWORD`). "On
agreement the kit emits the documented form" is RETIRED with the
dictionary — the comparison now only SCORES an inferred
prototype against a reference (the post-hoc benchmark), it never
selects a prototype for the kit. A companion fix in the same pass:
`_sanitize_proto_name` used to eat the `*` glued to the function
name in a pointer return (`SAFEARRAY *SafeArrayCreate(...)`,
`char *inet_ntoa(...)`), turning a pointer return into a value
return and manufacturing a return-class conflict; the star now
survives (only a non-C-identifier name part is replaced).

(c) Winner policy for genuine disagreement — RETIRED 2026-12-05
(dictionary redirect; the policy and its threshold constant are
deleted from `sdk/generate.py`). Kept here as history only:
(comparison still disagrees after (b)): the DOCUMENTED form wins
UNLESS the inference is high-confidence with strong call-site
agreement.
The threshold is exact: `sig_confidence == "high"` AND a
`callsites:N-agree` evidence tag with `N >= 3`
(`generate.HIGH_CONF_OVERRIDE_MIN_CALLSITES = 3`,
`_inference_overrides_documented`). The exception exists because
the dictionary CAN be wrong — the VarBstrFrom* lesson: 9 (later
13) entries had a template error (missing `LCID`/`dwFlags`) that
the device code disproved, so strong inference evidence may
override it. The bar is deliberately high: a medium/low inference,
or a high one with fewer than 3 agreeing call sites, never
overrides a documented form. Either way the winner's prototype is
emitted and BOTH forms + the reason are recorded: a
`dict:conflict-resolved` evidence tag and a `CONFLICT RESOLVED,
documented wins; other form was ...` header comment when the
documented form wins; `sig_source` stays `inferred-conflict`
with a `dict:override-high-confidence` tag and the reason in the
comment when the inference overrides. Never silently emit a
known-weak form over a documented one.

Result on this image (185 modules, 7,553 exports): conflicts
330 -> 0; documented 479 -> 866, documented-dict-only 243 -> 199,
inferred 4,617 -> 4,769, unknown 1,884 -> 1,719. No genuine
disagreement in the final kit met the override threshold, so no
export stays `inferred-conflict`. The 52 resolved disagreements
are listed in the kit headers as `CONFLICT RESOLVED` comments
(incl. the 2 toolhelp Heap32First/Next CE-vs-Win32 differences,
ImageList_EndDrag, and the 4 stale 2-argument VarBstrFrom*
v2 forms vs the corrected 4-argument dictionary). The remaining
usable-share limit is NOT conflicts: unknown 1,719 (22.8%) +
low-confidence inferred 3,376 (44.7%) — that is v3's work
(call-site gap + IR phase 2), not another conflict fix.

(d) Duplicate-name normalisation — principled rule (v4, 2026-12-05).
The old rule was pure source-priority and silently overwrote the
loser's prototype with the winner's. The new rule ranks the
candidates for a duplicated export name and records the choice +
reason for every rewritten name-group in `manifest.json`
(`dup_normalization`), so the behaviour is auditable, not silent.
Rank, in order (`generate._dup_rank`, 2026-12-05 no-dict revision —
criterion 2, the same-DLL dictionary match, is deleted with the
dictionary; there is no twin-module fallback anymore):
1. source priority (inferred > unknown);
2. real implementation over forwarder (`export.forwarder is None`);
3. no Ghidra decompilation disagreement (`ghidra:disagree` NOT in
   the evidence) — added 2026-12-06 (final kit regen): Ghidra
   decompiled the function's own bytes and derived a different arg
   count, an independent device-derived signal that the form is
   wrong, so a form it disagrees with ranks below one it does not,
   even when the disagreed form has higher (possibly inflated)
   confidence. The pilot's static comparison proved the old rule
   chose two wrong over-counted forms (DeleteFileW: cachefilt's
   2-arg form won the prototype-string tie-break; GetLastError:
   k.coredll's medium 4-arg form beat coredll's low 0-arg form on
   confidence), and in both cases the wrong form carries
   `ghidra:disagree` while the correct form does not. The tag is
   usually decompilation-based, but NOT purely so: round-8 worker B
   found it can also be name-matched/database-derived (the
   DeleteFileW cachefilt case), so the earlier claim that it is never
   the retired name-matched database signal is withdrawn. The
   criterion is kept on outcome grounds (the pilot proved the old
   rule chose two wrong over-counted forms), not on the tag's
   provenance, and it does not reopen the Ghidra graduated policy
   (which discounts name-matched AGREEMENT as corroboration only);
4. higher confidence;
5. stronger device evidence (`generate._dup_rank` criterion 5,
   added round 17): declared device basis
   (`confidence-basis:device`) or a live trace of this copy (a
   `qemu` + `pass` tag with no `qemu-pass-via-twin` marker — a
   pass inherited from the twin is the twin's evidence, not this
   copy's) outranks own-body evidence (`owncode:` reads of the
   function's own bytes, body-derived IR: `ir:function-`,
   `ir:463-`, `ir:v5-body-`, `ir:v5-shape:`, `ir:r8-target-`),
   which outranks external device evidence (call sites,
   return-value use, NAND callers, strings, debug remnants,
   caller-context IR), which outranks none (engine-invented
   types, round/source bookkeeping, Ghidra-only evidence).
   Ghidra tags NEVER count (policy: Ghidra name-match is NOT a
   clue, decompilation agreement is corroboration only), withdrawn
   tags never count, and the IR disagreement meta-tags
   (`ir:argcount-disagree`, `ir:body-overcount`) argue against
   the kept form so they never count either. The criterion sits
   BELOW confidence on purpose: it is a tie-break, not a
   promotion. SCOPE: prototype normalisation only — the named
   stage ranks without it (`_dup_rank(device_evidence=False)`):
   device evidence measures how well the prototype's argc/return
   is grounded, not how well the copy's parameters are named, and
   the round-17 regen proved applying it there degrades named
   declarations (ClearCommBreak, DSA_Clone, DllGetClassObject).
   Motivation: the round-16 tag sweep showed the
   prototype-string tie-break picking the worse-evidenced form
   (SystemTimeToFileTime: after the stale `ghidra:disagree` on
   k.coredll was retracted, criteria 1–4 tied and the string
   tie-break picked k.coredll's `DWORD` form over coredll's
   `BOOL` form, although coredll's is strictly better-evidenced);
6. prototype string (deterministic tie-break).
Named-stage tie-break (round 18): the named stage applies the
same rank WITHOUT criterion 5 (device evidence -- see SCOPE
above), and on a full tie (identical rank AND identical prototype
string -- the common case, 565 of 663 named groups on this image,
because post-prototype-normalisation the prototype strings are
identical) the canonical form is the copy from the EARLIEST
module in kit order (ROM TOC order, then IMGFS file order, then
NAND sorted path; `generate._named_canonical`). The previous code
picked the first element of the candidate list on a tie (Python
`max`'s first-seen), which agreed with kit order on the current
tree but depended on the list's incidental order rather than a
stated rule. The change is behaviour-identical on the current
tree (post-fix regen: winners and declarations unchanged; only
the manifest reason wording for tied groups changes from
"identical rank (first seen)" to "identical rank (earliest module
in kit order)"). Root cause of the round-17 "run-stability"
finding: version skew, NOT nondeterminism -- kit-base-newgen ran
the UNSCOPED criterion-5 generator while kit-base-newgen2 ran the
SCOPED one; double regens from one tree are byte-identical
(round 18 report §3). Regression tests: test_generate.py
TestNamedDuplicateNormalization (shuffled pairs pick the same
earliest-module winner; golden ClearCommBreak- and
DllGetClassObject-shaped ties).
On this image criteria 2–3 rarely bind: forwarder/real pairs
usually agree after v4's P3 adoption; the binding change vs the
old rule is that confidence now outranks the prototype string
(42 groups in the dict-based v4 kit; 283 rewrites, 240 choice
records). Tests cover the rule (`test_inferred_beats_unknown`,
`test_real_implementation_beats_forwarder`,
`test_no_cross_module_fallback_with_inference`).

The WinCE-applicability audit (`work/inference/wince-audit.json`,
gating the twin-module dictionary fallback) was regenerated at
the same time from the merged 642-entry dictionary by child F's
method (same-DLL ROM match = verified; script
`work/inference/regen_wince_audit.py`): verified_total 570 -> 592
(30 keys added: 25 Tier C corrections + 5 batch-2 ws2; 8
quarantined CE-only keys removed). RETIRED 2026-12-05 with the
dictionary: the audit file and its script are historical
artifacts, loaded by nothing.

### 6.4 IR lifting — ADOPTED backend (angr first); PDB out of scope
(user decision 2026-12-05)
- Status: EXPERIMENT CONCLUDED 2026-12-05 — VERDICT: ADOPT as a pluggable backend (angr 10.0.8, neighborhood lifting; see Result below). FORMALLY ADOPTED into the tool 2026-12-04 (user correction: IR is allowed — "IRもありです"). IR evidence is sufficient on its own; angr suffices for the lifting, and Ghidra serves as a second opinion (§6.3). The capstone pipeline (§6.1) remains the mainline; the IR backend plugs into the inference engine per the interface sketched in work/ir-experiment/experiment-log.md. It must never block v1 (kit regeneration, header-compile verification, QEMU test continue in parallel).
- Why try it: the current inference summary (7,503 exports) leaves 2,209
  `unknown` + 3,855 `low`-confidence. IR dataflow/type analysis — which
  args are actually used, pointer-vs-int-vs-bool via dereference/compare
  patterns, function-boundary recovery — may resolve some of those where
  capstone call-site evidence is thin (notably Sharp-proprietary DLLs,
  ordinal-only exports, exports with few/no call sites).
- Order: (1) angr first (pip-installable, lifts ARM to VEX IR, Python
  API) — small module first, then coredll; (2) Ghidra headless only if
  angr is too slow/heavy or does not help (needs Java + ~500 MB);
  (3) RetDec only if both fail and it still looks worth it (Linux needs
  a source build or Docker — likely skip). llvm-mctoll is OUT (its ARM32
  support is Linux/ELF only; PE/COFF raising is not supported).
- Success criteria (MEASURABLE): fewer `unknown` exports, and/or `low` ->
  `medium`/`high` confidence moves on inferred signatures, reported as
  numbers (unknowns resolved, confidence changes, wall time + memory
  cost). If it does not help, report honestly and drop it.
- Result (2026-12-05, work/ir-experiment/results.json): ADOPT. Over 1,480 unknown/low targets (i2csdk, pmusdk, coredll): function-alone improved 831; +callee context 110 newly improved (142 level-increases); +caller context 38 more (25 by context ONLY — including 17 of 42 thunks, which single-function analysis cannot touch). Final over the 1,480: none 31, low 998, medium 451 (IR-derived confidence capped at medium). Cost: full coredll alone+callee 10.0 s / 201 MB peak RSS; 90-target neighborhood sample 53.5 s / 384 MB; extrapolated full-coredll neighborhood ≈ 15 min, fits the memory envelope. Bounds: 90-target stratified sample (max 6 sites/target); 819 coredll exports have no incoming callers; k.coredll.dll not analyzed. Notable finding: child D's call-site coverage is thin — D found 14,894 callsites total vs 210,139 from the experiment's pattern scan (D's linear disassembly desyncs on literal pools); the neighborhood recovers callers D never saw (work/ir-experiment/callsites.json). Ghidra was not attempted: angr did not fail.
- Evidence tags from IR (if adopted): `ir:angr-dataflow-...` /
  `ir:angr-types-...`, recorded under the same §6.3 scheme. IR-derived
  signatures are still `inferred`, never `documented`.
- PDB: OUT OF SCOPE (user decision 2026-12-05). No PDB file exists
  anywhere in the Brain image; only 12 of 151 modules have
  recoverable RSDS references. No PDB parsing, no `--pdb-dir`, no
  PDB backend. The debug-remnant strings in §6.1(d) are plain
  string evidence, not PDB analysis.

### 6.6 Established mechanism findings (2026-12-06 – 2026-12-08, QEMU-verified unless noted)
These are device-mechanism facts the engine must respect; they were
found by live QEMU work, not by reading documentation.
- **Set-7 impl routing is handle-class-dependent, not stub-dependent
  (round 22).** The (7,6) set-7 implementation is reached live only
  for FILE handles; store handles fail `0x70` and search handles
  fail `0x6` before the impl. Do not guess an alternate argc from
  the impl for store/search handles — trace where those calls
  actually land first.
- **The r2-gate passes live (round 22).** The (7,6) impl
  `0xc0341a14` executes with r2 = `0x38`, takes the gate-pass branch
  at `0xc0341a3c`, passes the validator, and reaches the worker-call
  site. The gate is passable; only the CreatePartition stub zeroes r2.
- **The +0x64 adapter is the FSD's `GetDeviceInformationByFileHandle`
  (round 22).** It returns BOOL only. The round-21 caveat about
  revisiting CreatePartition's BOOL on this adapter is resolved in
  the negative — CreatePartition BOOL stands on both copies.
- **Split rendering (round 21).** When twin copies of one export
  legitimately differ (split groups), the generator renders each
  filed form as filed (`sdk/generate.py` split-aware rendering, with
  sibling-header macro guards so umbrella headers still compile).
  The manifest records `split_adjudication`. A filed form must never
  silently render as something else.
- **DismountPartition (rounds 20–22).** User-mode KCall dispatches
  to the NK storage-manager impl, never the set-7 api8 impl. No
  lock-holder thread ID exists (bare flags word). `0xa800327c` is
  NK.exe idle/power code. A pristine store-handle dismount wedges
  (~140 s) — the block is intrinsic to a store handle, not a kit
  defect; a partition handle dismounts in ~0.3 s.
- **css0 is fully resolved (rounds 19–20) and is NOT a kit defect.**
  The live −959 is a missing `\SHARP\EDDIR\FILE0100` (record 0xd):
  the device's dictionary data has a dangling reference to a file
  that is absent from the FAT inventory. Staging all 60 missing
  files makes css0 return 0. No kit change follows from this.

7. Scope filter (§7) applied BEFORE generation; exclusions listed in
   provenance.json with reasons.

## 7. Provenance map (user requirement, 2026-12-05)
A first-class output, `provenance.json` in the kit. For EVERY
file/module in the generated kit, record its origin: classification +
evidence. The SDK scope filter USES this map (exclude user-installed,
keep shipped). The map also lists what was EXCLUDED and why, so the kit
user can audit the filter.

### 7.1 Classifications
- `SHIPPED` — came with the device firmware (in the firmware image's
  own file table, or on a shipped read-only area).
- `SHIPPED_CONTENT` — shipped factory content that is DATA, not code
  (dictionary / book files, `.zbf` — see §7.9). In the factory
  image, out of scope for SDK generation (no APIs) but in scope for
  inventory. Never in the kit, listed in `excluded` with its class
  and reason instead of staying UNKNOWN.
- `USER_ADDED` — added by the device user after shipping (installed app,
  user file, downloaded content).
- `RUNTIME_GENERATED` — created by the device itself at runtime (logs,
  caches, settings files written by the OS/apps).
- `UNKNOWN` — cannot be decided from available evidence (kept OUT of the
  kit, listed with reason).

Manufacturer add-ons are NOT a class: a shipped module carries an
`add_on` attribute, `"base-os"` (in the OS image / the system
launcher) or `"manufacturer"` (factory-bundled OEM content app —
see §7.7). The shipped / user-added line is factory-image vs
added-after-purchase either way ("in the factory image = shipped,
INCLUDING vendor add-ons" — user rule, 2026-12-05).

### 7.2 Evidence sources (use ALL of them)
1. **Firmware image file table (ground truth):** every file the image
   itself contains (BIN records / IMGFS file list / ROM TOC) = SHIPPED,
   by definition. A file whose name+size+hash matches an image entry is
   SHIPPED regardless of where it also appears on a filesystem.
2. **Filesystem-vs-image comparison:** a file present on the FAT/NAND
   filesystems but NOT in the image = USER_ADDED candidate (or
   RUNTIME_GENERATED — distinguish with the on-device inventory ground
   truth and timestamps: runtime files are written by known system
   processes into known locations; user files come with install records
   or live in user areas).
3. **Standard user paths (supporting signal, never the rule alone):**
   `Program Files`, `My Documents`, `Application Data`, `Temp`,
   `Documents and Settings`, `profiles`, `Storage Card` = user areas.
   The CE flash-folder convention belongs here too (§7.8): a
   top-level `\Platform` folder is system content, a top-level
   `\Application` folder is customer-installed content.
4. **Registry install records:** parse the registry hives for
   installed-app entries (`HKLM\Software\Apps`, uninstall /
   remove-programs entries, wceload / CAB install records) — these name
   user-installed apps explicitly. A module named by an install record
   is USER_ADDED even if it sits outside a standard user path.
   `extract/provenance.py: records_from_registry` turns parsed hive
   keys into install records (§7.8); the hive parser itself does not
   exist yet, so the check is dormant until one does.
5. **Timestamps + content hashes (supporting evidence only):** shipped
   files cluster around the image build date; user files are later.
   Never decisive alone.
6. **Content-data evidence (§7.9):** a file with a known
   content-data extension (`.zbf`, the Brain dictionary / book
   format) that was verified at runtime to carry no MZ/PE header
   is SHIPPED_CONTENT — shipped factory data, not code.

### 7.3 The \NAND problem (Brain-specific, model-level fact)
`\NAND` is MIXED on the Brain: shipped content apps (e.g.
`\NAND\ToolsApp`, dictionary content) live there alongside anything the
user may have added. **Path alone cannot decide \NAND.** The
image-vs-filesystem comparison (sources 1+2) is what separates shipped
flash content from user-added files there. Document the decision per
file in the map; do not encode a `\NAND = shipped` or `\NAND = user`
rule.

### 7.4 Generic across Brain users (user requirement, 2026-12-05)
The user-installed content differs per user: every Brain user's eMMC
has different user-installed apps. The map MUST therefore be derived
PER INPUT IMAGE at runtime, from that image's own data only: its
firmware image file table, its filesystem-vs-image comparison, its
registry install records, paths, timestamps.
- NEVER hardcode anything specific to OUR test eMMC: no specific file
  names, app names, hashes, or user data from our image in the tool
  source or in the filter logic. The tool must produce a correct map for
  ANY Brain eMMC, no matter what that user installed.
- Brain-only: Brain MODEL-level knowledge MAY be encoded (e.g. Brain
  partition layout, NAND structure, where shipped content lives) — that
  is device-model knowledge, not user data, and v1 is Brain-only by
  design. Instance-level data (this specific user's eMMC contents) must
  never be baked in.
- Validation: the map logic is validated against the ground-truth
  on-device kit (old sandbox) AND must not depend on any literal from
  it beyond model-level facts. Any test fixture is SYNTHETIC, never our
  device's real file/app names.

### 7.5 provenance.json schema (v1; v5 additions noted)
```json
{
  "tool": "wince-analyzer 1.0",
  "image": {"kind": "emmc-brain-pw-aj2", "sha256": "...", "size": 6605935104},
  "files": [{"path": "\\Windows\\coredll.dll", "size": 534528,
             "sha256": "...", "class": "SHIPPED",
             "evidence": ["image-table:ROM-TOC", "fs:FAT32?no — ROM only"],
             "in_kit": true}],
  "modules": [{"name": "coredll.dll", "path": "...", "class": "SHIPPED",
               "exports": 223, "evidence": [...], "in_kit": true,
               "add_on": "base-os"}],
  "excluded": [{"path": "...", "class": "USER_ADDED",
                "reason": "not in image table; under \\Program Files",
                "evidence": [...]}],
  "counts": {"shipped": N, "user_added": N, "runtime_generated": N,
             "unknown": N, "excluded": N, "shipped_content": N},
  "checks": {"registry": {"status": "dormant", "hives_found": 0,
                          "keys": 0, "values": 0, "records": 0,
                          "detail": "..."},
             "flash_folders": {"status": "active", "platform_files": 0,
                               "application_files": 0, "detail": "..."},
             "content_data": {"status": "active",
                              "extensions": [".zbf"],
                              "verified_no_pe_header": N,
                              "shipped_content": N, "detail": "..."}}
}
```
(`evidence` entries are short structured tags, e.g.
`image-table:ROM-TOC`, `fs-vs-image:absent`, `path:user-area`,
`registry:HKLM\Software\Apps\<name>`, `timestamp:2019-08-27>image-2012-05-07`.
No free-form user data is copied into evidence strings beyond the
paths/names the map itself records.)

v5 additions: `counts.shipped_content` (§7.9); module (and NAND
file) rows carry `add_on` (`"base-os"` / `"manufacturer"`, §7.7)
where known; the top-level `checks` section records the status of
the checks that can be dormant — registry install records,
flash folders, content data (§7.8, §7.9) — so a check that did
not run is visible instead of silently absent. The verifier
accepts provenance.json with or without `checks` (pre-v5 kits
have no `checks` key).

### 7.6 NAND FAT PE modules — the shipped-content rule (2026-12-05)
The ROM image table is the shipped ground truth, but it is not the
whole shipped code set: the device's NAND volume (`\NAND` — the
eMMC's own FAT partitions) also carries shipped PE modules the ROM
table does not list (the factory-bundled apps and the system
additional-app launcher). Under §7.2 as written those files classify
UNKNOWN (no image-table match, path not decisive for `\NAND`,
timestamps supporting-only), which would silently drop them from
the kit. The generator therefore applies one further, GENERIC rule
(`sdk/generate.py`: `nand_pe_shipped_decision`, runtime-derived from
the input image; no file name, app name, hash, or timestamp from any
image is hardcoded in it):

A PE file on the NAND volume is SHIPPED when ALL of the following
hold: (1) it is a valid PE for the device CPU (machine == the ROM
modules' modal machine); (2) its PE link timestamp falls within the
span of the ROM modules' own PE link timestamps plus a 365-day
staging window (the NAND content is assembled after the OS image is
built, so a shipped NAND binary may postdate the newest ROM module —
on this image the system launcher postdates it by 14 days); (3) every
DLL it imports is present in the image file table (it was built
against THIS device's system), and it imports at least one DLL.

The rule only ever promotes a file the engine left UNKNOWN: the
engine's USER_ADDED / RUNTIME_GENERATED verdicts always win, and
the map records `nand:engine-verdict-wins:<class>` when they do.
Files on a removable volume (the SD card / Storage Card) are never
in the FAT inventory this rule sees, so they cannot be promoted by
it. The module's device path is `\NAND` + its FAT path (the old
on-device kit's convention); its def/header stem is disambiguated
when file names collide (many `AppMain.exe` → `AppMain`,
`AppMain_2`, … in sorted-path order, case-insensitive grouping —
the old kit hit the same collision and used the same scheme).

Validation on this image (2026-12-05): all 30 FAT PEs pass the rule
(28 `AppMain.exe` + `wceprj.exe` + `ACfB_PAPPS.dll`); kit goes
155 → 185 modules, exports 7,506 → 7,553 (+47, all from
`ACfB_PAPPS.dll`; the 29 EXEs export nothing). The MZ audit of the
remaining FAT files (all non-.bin/.dat files, first-two-bytes scan;
.bin/.dat already verified MZ-free by the main agent) found exactly
those 30 MZ headers — no other code source exists on the FAT
volumes. The non-FAT custom partition (type 0x53, 512 KiB) contains
no `PE\0\0` signature and a single chance `MZ` byte pair inside
high-entropy data; it is not a code source. The mtools recursive
listing matches the FAT reader exactly (9,067 vs 9,067 entries on
partition 0) once `.` / `..` entries and directory trailing
slashes are normalised — the earlier 9,749-vs-8,726 gap was mtools
counting `.` / `..` entries, not missing files.

Per-file evidence (v5, 2026-12-05): the rule's template-like tags
(`pe-machine-0x01C2`, `pe-timestamp-*`, `rom-timestamp-span`,
`timestamp-tolerance-365d`, `imports-only-rom`) are now joined by
evidence specific to EACH file (`sdk/generate.py`:
`_enumerate_nand_pes`): the imported DLLs, one
`nand:imports-<dll>` tag per DLL (from the file's own import
table); the call-site counts from the NAND evidence run
(`work/inference/nand-evidence.json`, 65,637 call sites across
the 34 gap modules) — `nand:callsites-total-N`,
`nand:callsites-to-rom-N`, `nand:callsites-targets-N-rom-exports`
(distinct ROM exports called); the folder context
(`nand:folder-<parent-path>`); and the add-on flag (§7.7). The
NAND evidence file is an optional generator input
(`--nand-evidence`); without it the rows record
`nand:callsites:no-evidence-file` and the rule itself is
unaffected.

### 7.7 Manufacturer add-ons (2026-12-05)
The tricky middle category: factory-bundled OEM content apps are
shipped, but they are not base-OS. The user's rule settles it:
"in the factory image = shipped, INCLUDING vendor add-ons" — the
line is factory-image vs added-by-the-user-after-purchase, NOT
base-OS vs vendor-add-on. So all 30 NAND modules stay SHIPPED;
the distinction is an extra attribute, `add_on`, on the module
(and file) row — never a different class:

- `"base-os"` — in the OS image (every ROM-table / ROM-file
  module), or the system additional-app launcher on NAND.
- `"manufacturer"` — a factory-bundled OEM content app (or its
  support DLL) on NAND.

The NAND rule (`sdk/generate.py`: `nand_addon_class`, pure
function of the device path, no image-specific names): the
Brain's additional-app mechanism puts the system launcher at the
NAND volume root (`\NAND\wceprj.exe`) and the factory-bundled
content apps in subfolders below it, so a PE at the NAND root is
`"base-os"` and a PE in any subfolder is `"manufacturer"`.
Validation on this image: 29 manufacturer add-ons (the 8
`ToolsApp/*` apps, `ATR` + its `ACfB_PAPPS.dll`, `cekanken`,
`movie`, the 14 `NewwideHitsujun/ma0_*` apps, `pvss`,
`RomanTyping`, `TextMemoTool`) vs 1 base-os (`wceprj.exe`).

### 7.8 Platform/Application folders + Apps/CAB checks (2026-12-05)
Two checks from the standard CE approaches, implemented in
`extract/provenance.py` and recorded in the map's `checks`
section so their dormant/active state is visible:

(a) **Flash folders** — the CE flash-folder convention (Symbol
white paper): a top-level `\Platform` folder is system content,
a top-level `\Application` folder is customer-installed content.
Both are supporting signals, never the rule alone. `\Application`
+ absent from the image table classifies USER_ADDED (like the
other user areas, tag `flash-folder:application-customer`);
`\Platform` + absent from the image table stays UNKNOWN — path
alone never proves SHIPPED (tag `flash-folder:platform-system`).
The check runs on every inventoried file; `checks.flash_folders`
records how many files fell under each folder. This image has
neither folder (0 / 0).

(b) **Registry install records** — `records_from_registry`
turns parsed hive keys (`RegistryKey` trees) into
`RegistryInstallRecord`s: every subkey of
`HKLM\Software\Apps\<name>` (the CE install record; a subkey
carrying a CAB source value is a wceload / CAB install, kind
`"cab"`, tag `registry:cab-install`) and every uninstall /
remove-programs entry under `HKLM\Software\Microsoft\Windows\
CurrentVersion\Uninstall\<name>` (kind `"uninstall"`, tag
`registry:uninstall-entry`). A record forces USER_ADDED for the
file it names, even outside a user path. The generator searches
for hive files at runtime (`sdk/generate.py`:
`_find_registry_hives` — `*.hv` on the FAT volumes and among
the ROM files) and records the result in `checks.registry`.
**DORMANT on this image: no hives exist (0 `*.hv` files), so 0
records and the check cannot run — the map says so instead of
pretending it ran.** The code activates as soon as a hive parser
(`formats/hive.py`, not yet written) supplies keys; the parser
itself is the remaining gap, not the matching logic.

### 7.9 Content data — the .zbf dictionary/book files (2026-12-05)
The dictionary / book content (`.zbf` files: books and
dictionaries — AozoraBunko public-domain literature under
`\data\AozoraBunko`, book titles under `\BOOK`, samples under
`\Usr_Sample\BOOK`) is OUT of scope for SDK generation (no APIs)
but IN scope for inventory. It is classified SHIPPED_CONTENT
(§7.1), never UNKNOWN, by a GENERIC rule in the engine
(`extract/provenance.py`, `CONTENT_DATA_EXTENSIONS` — `.zbf` is
the Brain dictionary / book format, model-level knowledge):

a file is SHIPPED_CONTENT when ALL hold: (1) its extension is a
known content-data extension; (2) it was VERIFIED at runtime to
carry no MZ/PE header — the generator reads the first cluster
of every `.zbf` file from the image's own FAT volumes
(`sdk/generate.py`: `_verify_content_data_headers`) and passes
the verified paths to the engine, which classifies only those
(no verification ⇒ the rule stays off and the file stays UNKNOWN
with a `content:ext-zbf-header-not-verified` tag); (3) no
registry record names it and it is not under a user / runtime
area — those verdicts are checked first and always win.

Evidence per file: `content:ext-zbf`, `content:no-pe-header`,
`content:in-factory-image` (present on the image's own FAT
volumes), `content:folder-<parent-folder>` (the book /
dictionary folder it lives in). SHIPPED_CONTENT rows are never
in the kit (`in_kit` false) but stay in the `excluded` list with
their class and reason ("shipped content data …, not code").

Validation on this image: **3,168** `.zbf` files verified
header-free and reclassified (3,165 on the FAT32 NAND partition
+ 3 on the FAT16 partition) — counts go unknown 8,699 → 5,531,
`shipped_content` 0 → 3,168, excluded unchanged at 8,699. Note
the earlier figure of 3,173 (3,170 + 3) was 5 too high: the
difference is exactly the 2 `.zkf` + 3 `.idx` book-support files
under `\BOOK`, which are NOT `.zbf` and stay UNKNOWN / excluded
(the content-data rule covers `.zbf` only, by the v5 brief).
The MZ audit independently confirms the header claim: of 6,535
files scanned, the only 30 MZ headers are the 30 NAND PEs — no
`.zbf` file has one.

## 8. SDK output layout (kit dir)
Same layout as the old kit (for continuity + verifier reuse), plus
provenance.json:
```
DevKit/
  COVERAGE.txt  manifest.json  README.txt  build-import-libs.sh
  provenance.json  inventory.txt  registry.txt  profile.txt  modules.txt
  include/  (one .h per module + wince.h + wince_types.h
             + windows.h (umbrella) + conventional names, §8.1)
  def/      (one .def per module + ALL.def)
```

### 8.1 Conventional header names (2026-12-07)

User direction: the kit must be directly usable by code that
`#include`s the conventional WinCE SDK headers — the generator
emits the correctly-named headers as part of normal kit
generation, not a post-hoc shim step or a separate shim
directory. Header NAMES are a usability convention; the CONTENTS
(prototypes, arg counts, ordinals) still come from the device
evidence (final inference records) — never from the official SDK.

The kit's headers are one per module, named after the module.
Most module names have no single conventional equivalent, so
they are KEPT, and the conventional entry point for them is the
windows.h umbrella:

- `windows.h` (new, generated umbrella): includes `wince.h`,
  which includes every per-module header. Code that includes
  `<windows.h>` gets the whole kit. The official windows.h is
  an umbrella over the API-area headers (windef.h, winbase.h,
  winuser.h, wingdi.h, ..., winsock2.h, commdlg.h, ole2.h —
  as in the CE-targeted w32api set, CEGCC's
  `arm-mingw32ce/include/windows.h`); the kit has no
  winbase.h/winuser.h as separate files — that content lives
  in coredll.h/gwes.h — so the kit's umbrella includes wince.h
  instead of re-creating the w32api include list.
- `winsock2.h` (renamed from `ws2.h`): the ws2.dll (Winsock 2)
  content, emitted under the conventional name.
  Evidence: Microsoft Learn (Windows Embedded CE), WSAStartup:
  "This function initiates use of ws2.dll by a process";
  Requirements: "Header: Winsock2.h", "Link Library: Ws2.lib".
  There is no `ws2.h` (round 12: no alias/shim headers -- the
  content lives under its conventional name only).
  The kernel twin k.ws2.dll is NOT renamed (stem
  "k.ws2"; no conventional header for the kernel copy).
- `Shlwapi.h` (shlwapi.dll content, documented casing): the
  content is emitted DIRECTLY as `Shlwapi.h` (Learn: "Header:
  Shlwapi.h"); a real consumer (wincehelper) includes
  `<Shlwapi.h>`, and on a case-sensitive build host only the
  exact spelling resolves. There is no lowercase `shlwapi.h`
  and no alias file (round 12: the kit emits the correct name
  from the start, no shim/alias headers). Only the lowercase
  `windows.h` is emitted (no `Windows.h` alias): the Linux
  convention and CEGCC both use lowercase, and no consumer
  was found including `<Windows.h>`.

Already conventional (kept, verified against CEGCC's include
dir and/or Learn): commctrl.h, commdlg.h, Shlwapi.h, winsock.h
(winsock.dll), notify.h (CE event notification), pm.h (power
manager), ole32.h, oleaut32.h, ddraw.h, imaging.h, ceshell.h,
shdocvw.h, shcore.h, toolhelp.h, ndis.h, mmtimer.h, ceddk.h,
sdbus.h, sdmemory.h. `control.h` is an (empty) module header
from a 0-export module; its name coincides with a CEGCC header
but it declares nothing.

Deliberately NOT renamed (ambiguities, see the header-names
report `work/kit-staging/header-names/report.md`):
- coredll.h / gwes.h: their exports are spread across the
  SDK's winbase.h / winuser.h / wingdi.h / ... Splitting them
  into API-area headers is out of scope; the windows.h
  umbrella covers them.
- ole32.h (CoInitializeEx etc.): the desktop attribution is
  objbase.h/combaseapi.h, unverified for the CE SDK, and no
  in-scope consumer includes <objbase.h> directly.
- oleaut32.h (SafeArray*/Disp*/BSTR functions): the desktop
  attribution is oleauto.h — and the CE-era MSDN "oleaut32
  Module" page says the module's application functions "are
  defined in the Oleauto.h header file" — but the module's
  full export set includes COM DLL entry points
  (DllCanUnloadNow, DllGetClassObject, ...) that are NOT in
  oleauto.h, so a rename would mislabel them. No in-scope
  consumer includes <oleauto.h> directly.
- dhcp.h: verified NOT the desktop DHCP client API — the
  module's exports (ARPResult, Dhcp, DhcpRegister) are
  CE-internal, so dhcpcsdk.h does not apply.
- ws2k.h / ws2serv.h / wspm.h / nspm.h / ws2instl.h / afd.h:
  CE Winsock helper DLLs, not part of the documented
  Winsock 2 API; they keep their module headers.
COVERAGE.txt gains: `provenance:` line (counts by class + excluded),
`headers-compile:` line, `sig:` line (inferred / unknown, §6.3 —
the documented tiers are retired), `callsites:` line (exports
with call-site evidence / total exports).

Current kit (final23, 2026-12-08): 185 modules / 7,553 exports /
188 headers / 186 defs; `windows.h` umbrella + `wince.h`; verifier
PASS; headers 188/188 compile with clang-18; `verify.json` is
copied into the installed kit AND the kit zip (the regen itself
does not put it there — copy it before shipping).

## 9. Validation (ground truth + usefulness criteria)
Ground truth: old on-device kit
`old-sandbox/logs/kit-20261204-171445/DevKit/` — 8828 files, 185 modules,
351 exports (coredll 223, ws2 43, ole32 20, commctrl 9, ceshell 6,
ACfB_PAPPS 47 ordinal-only, +3). The new kit must be STRICTLY BETTER:
no module empty where the image actually has exports; headers compile;
no user-area garbage. Old kit's 176 empty modules are the failure to
beat; its 351 exports + inventory are the cross-check baseline.
Usefulness criteria (all must pass):
1. Host verifier passes on the regenerated kit (all checks, incl. new
   provenance + header-compile checks).
2. Every generated include/*.h compiles standalone with clang-18
   (`--target=armv5te-none-eabi -march=armv5te -mfloat-abi=soft
   -ffreestanding -fshort-wchar -fsyntax-only`) and a test app using
   the kit compiles.
3. Every module that has exports in the image has them in its
   def/header; report honestly: inferred vs unknown counts (by
   confidence); nothing silently missing.
4. Provenance map: every kit file/module classified with evidence;
   exclusions listed with reasons; no USER_ADDED/RUNTIME_GENERATED in
   the kit; no user-area files/modules; registry HKLM-only.
5. QEMU test: build a test app from the generated kit (fresh pelink
   written in this sandbox; sd.img/.blr builders likewise fresh or
   restored from trash via the main agent) and run it in QEMU on the
   emmc copy to prove the kit is usable (old sandbox
   qemu/bin/qemu-system-arm 11.1.3, pw-sh6, -display none + QMP
   screendump/send-key only, qcode "ret", snapshot=on, ONLY on the
   emmc copy).

Current validation state (2026-12-08, final23): verifier PASS
(0 failures); headers 188/188 compile; full test suite 1,112
passed, 12 subtests passed, 0 failed; QEMU KitTest PASS
(`KIT-OK exports=7553 coredll=1805`, `HWND-OK`, 0 Data Aborts,
RESULT.TXT/STAGE.TXT read directly from the sd.img). QEMU
direct-verified coverage on the runner track: 2,038/7,553 success
at 2026-12-08 ~07:35 JST (was 1,988 at round-22 start; still
rising — the runner suite continues until all runner-testable
tests are done, §15). That direct-verified count is separate from
the 83.72% inference proxy (§13) and must never be presented as
whole-kit verification.

## 10. Operating discipline (learned the hard way)
- NEVER read full logs, full disk-image dumps, or screenshots into
  context. Use tail/grep/wc/python summaries only. Keep progress in
  logs/iterations.md + logs/progress.log (heartbeat every 30 min). Do NOT
  return a progress report as the final response; keep working until the
  criteria pass or a genuine blocker needs the user.
- VM replacements wipe apt packages (~every 2 h): after any replacement,
  reinstall the toolchain from /var/cache/apt/archives/*.deb (dpkg -i)
  before rebuilding. Check `which clang-18 mtools python3` first.
- Never print/log/store the GitHub PAT. Do not edit ~/MEMORY.md or
  anything outside this sandbox except apt/pip installs and the old
  sandbox's READ-ONLY reference use. Never touch
  ~/workspace/wince-assets/emmc/emmc.img (mode 444, sha256 4832a4eb...).
  The emmc copy here is a symlink to the old sandbox copy — READ ONLY;
  if you must modify bytes, copy it first.
- Context discipline: a previous coordinator died of context overflow.
  Delegate long runs to detached scripts; poll briefly; keep findings in
  files, not in context.

## 11. Inference-v4 / kit-v4 (user direction, 2026-12-05 08:07)

v4 builds on v1 + v2 + v3 and adds new evidence. It is the kit that ships
as the tool's output.

- v3 = v1 baseline + v2 engine fixes + IR phase-2 consumption +
  call-site gap Phase B. (v3 consumer merges those inputs; see §6.4.)
- v4 = v3 PLUS:
  1. The 08:05–08:06 fixes, folded in: kit built on v3 inference (not
     v1) + generator conflict-policy fix (evidence-based winner policy,
     DWORD-aware comparison). [Dictionary round 3 STRUCK 2026-12-05:
     the dictionary was dropped from the tool by the redirect below;
     the winner policy and dictionary confirmation are retired.]
  2. NEW EVIDENCE — NAND call sites. inference-v2 covers the 151 ROM
     modules only, ZERO NAND modules. The ~30 NAND PE modules (kit
     modules 152–185) are in the kit but not in the inference; their
     calls into ROM exports are fresh caller evidence. Add them to the
     inference; their own few exports get inferred too.
  3. NEW EVIDENCE — Ghidra as a second IR opinion. angr was the only IR
     backend tried; Ghidra's decompiler was never run (§6.4 order
     angr→Ghidra→RetDec). Run Ghidra on the same targets; where angr and
     Ghidra agree, confidence rises; where they disagree, keep it
     flagged, never silently pick one. RetDec stays fallback only.
  4. NEW METHOD — global call-graph propagation to a fixpoint. The
     neighborhood method is local (one function + its callers/callees).
     v4 iterates the whole call graph: a newly-confirmed signature
     constrains its neighbors, which constrains theirs, until no more
     changes. Same evidence-only rule: no relabeling without evidence;
     every move recorded in confidence-history.jsonl.
- Phase-2 wire quirk (verified 2026-12-05): results-phase2.json `after`
  is the FUNCTION-ALONE state (2,062 improved); the true state is
  max(move, move_alone, move_context) / `after_context` (2,418 improved;
  targets final none 1,453 / low 1,820 / medium 2,236, ±1 on one
  boundary record). The v3/v4 consumer MUST apply the max() rule and use
  `after_context` as the final state — never the bare `after`.
- Definition of done: inference-v4.json + confidence-history entry + kit
  regenerated from v4 (inferred by confidence + unknown) + verifier PASS
  + headers compile + QEMU test PASS + new counts reported to the user.
- Content yardstick (same every iteration, report honestly): usable share
  = (inferred at medium/high confidence) / total exports. The old
  yardstick counted documented tiers; those tiers no longer exist, so
  the v3 baseline on the new yardstick is 3,084 / 7,503 = 41.10%
  (inferred medium/high only). Do NOT compare against the old
  "documented" tier as if its absence were a loss.
- Honest limits (report, do not hide): v4 cannot fix ordinal-only
  exports with no callers, cannot add registry (no hives in this
  image), and cannot type parameters the device evidence does not
  distinguish (inferred prototypes use DWORD placeholders; a caller
  passing pointers needs `-Wno-error=int-conversion` or explicit
  casts — see `work/qemu-test/rebuild-testapp.py`).

## v4 outcome (2026-12-05, consumer `work/inference/consume_v4.py`)

- INFERENCE FILE (`work/inference/inference-v4.json`, 7,503 exports /
  151 modules, same schema as v3 + optional `ghidra_prototype` on
  1,472 entries): documented 463 → **1,025** (+562), dict-only 112 →
  **115** (+3), inferred 5,456 → **5,276** (−180), conflict 17 → **78**
  (+61), unknown 1,455 → **1,008** (−447). Confidence: high 246 (set
  identical to v3 — nothing promotes to high), medium 3,194 → **5,303**,
  low 2,608 → **945**, none 1,455 → **1,008**. Usable share 48.77% →
  **76.12%** (+27.35 pp, +2,052). Full decomposition in
  `work/inference/v4-report.md`.
- NAND caller evidence: 41 adoptions (24 unknown → inferred, 17 low →
  medium). The stale-r3 overcount pattern was tightened during review:
  a mode-4 vote is NOT reliable evidence for 4 args (callers of a
  0-arg function leave r0–r3 set), so `rand` / `ReleaseCapture` stay
  unknown; strength is measured in VOTES, not sites.
- Ghidra second opinion: the big mover. Agree low → medium 1,235;
  IR-rescue of v3 argc-disagree skips 138; angr-0 → Ghidra adopted
  405 (382 database-named → medium, 23 generic → low); all 15
  coredll `ImageList_*` conflicts resolved (Ghidra + dictionary
  agreement) — `Heap32First`/`Heap32Next` stay conflicts (no Ghidra
  record; commdlg/toolhelp gap). Disagreements keep BOTH opinions
  (`ghidra_prototype` + `ghidra:disagree`); the 255 error records are
  NO evidence. The ~40 call-wrapper 4-arg rejects (`GetActiveWindow`,
  `GetCursorPos`, `GetKeyState`, `SaveDC`, `EnumWindows`, …) are NOT
  rescued — IR caller-context evidence for 4 args is substantial and
  the wrappers' targets are internal, so propagation cannot resolve
  them either; both opinions are preserved in the file.
- Call-graph propagation to a fixpoint (converged in 2 rounds): P2
  thunk adoption 13, P3 forwarder adoption 1. The first run adopted
  58 P2; review reverted 45 — a single outgoing call proves nothing
  (battdrvr Read/Write → SetLastError), so P2 now requires the entry
  to RETURN the target call's value and the target's argc to be
  itself confirmed.
- Dictionary confirmation (1,268 entries, ceiling 1,218): inferred →
  documented 562, inferred → conflict 76 (mostly return-class-only
  disagreements where the inferred form is a `void`/`LPVOID`
  placeholder), unknown → dict-only 3, conflict stays 2. Ceiling
  arithmetic closes: 562 − 15 + 76 + 3 = 626 = 1,218 − 592.
- KIT (canonical `work/kit/DevKit/`, 7,553 exports / 185 modules):
  documented 1,714 → **2,070** (+356), dict-only 389 → **27** (−362 —
  twin-fallback resolutions now confirm via code evidence instead),
  inferred 3,884 → **4,574** (+690), conflict 0 → **0**, unknown
  1,566 → **882** (−684). Usable share 42.31% → **79.78%** (+37.47 pp,
  +2,830). Confidence: high 246 / medium 5,471 / low 927 / none 909.
  `CONFLICT RESOLVED` header comments 93 → 165 (18 files).
  Pre-v4 kit records preserved in `work/ablation/`
  (`kit-v2-1268-COVERAGE.txt` + `kit-v2-1268-manifest.json`).
- DEVIATIONS from the brief (decided by the evidence, recorded in
  v4-report.md §7): (1) the 50 NAND gap-module own exports are NOT in
  `inference-v4.json` — the brief pins the file at 7,503 ROM exports;
  they are preserved verbatim in
  `work/inference/nand-own-exports-v4.json` (29 inferred / 21
  unknown) for a future merge decision. (2) The new duplicate-name
  criteria 2–3 (same-DLL dict match, real-impl over forwarder) never
  bind on this image; the binding change vs the old rule is
  confidence-before-prototype-string (42 groups). (3) 76 new
  conflicts in the inference file (dictionary-growth side effect);
  the kit winner policy resolves all of them to documented, so the
  kit still shows 0 conflicts.
- TESTS: full suite **144 tests, ALL PASS** (142 + 2 new dup-rule
  tests). Verifier: **PASS** on the regenerated canonical kit
  (incl. old-kit subset check + clang-18 header compile).
- QEMU: test app rebuilt from the v4 kit + sd.img rebuilt; harness
  run with `work/qemu-nav-v5.json`, stdout →
  `work/qemu-test/harness-stdout8.log`. **RESULT: PASS** —
  `KIT-OK exports=7553 coredll=1805` (see
  `work/qemu-test/qemu-test-result.txt`).
- Environment note: a VM replacement mid-task wiped the apt/pip
  toolchain (clang-18, mtools, capstone); reinstalled from
  `/var/cache/apt/archives/*.deb` + pip, then re-ran verifier +
  tests — all pass.

## v4 outcome, NO-DICTIONARY build (2026-12-05, redirect — supersedes the dict-based outcome above as the shipped kit; the dict-based numbers stay as history)

User decision 2026-12-05 ~09:55 ("良い方にして"): the dictionary is
DROPPED from the tool entirely — no dictionary input anywhere, no
`documented` / `documented-dict-only` / `inferred-conflict` tiers.
Every signature is `inferred` (evidence-based confidence) or
`unknown`. The redirect is in place, not a restart: NAND / Ghidra /
propagation work is preserved. `sigdb.py` moved to
`work/tests/sigdb_eval.py` (test/evaluation-only, never loaded by
runtime or kit generation, never shipped); the generator's
dict-based `resolve_export` comparison / winner policy and the
audit-gated twin-module fallback are removed; `extract/infer.py`
loads no dictionary through any path. DESIGN.md §1/§5/§6/§8 updated
accordingly (§6.2 and the §6.5 winner policy marked RETIRED;
§6.5 duplicate-name rank is now source → real impl → no-ghidra-
disagree (2026-12-06) → confidence → prototype string).

- INFERENCE FILE (`work/inference/inference-v4.json`, 7,503 exports /
  151 modules): inferred **6,473** / unknown **1,030**. Confidence:
  high 246 (set identical to v3) / medium **5,480** / low 747 /
  none 1,030. Usable share, new yardstick (inferred medium/high
  only): v3 3,084 / 7,503 = 41.10% → v4 **5,726 / 7,503 = 76.32%**
  (+2,642, +35.2 pp). Step (a0) retires the v3 dict tiers before any
  evidence step: documented 463 → inferred (prototype + confidence
  kept, `v3:dict-confirmed` tag — the typed form's arity/return
  class were corroborated by device evidence in v3; the dictionary
  only supplied parameter types/names); dict-only 112 → unknown
  (`v3:dict-only-retired` — they had NO code evidence); conflict
  17 → inferred (`v3:dict-conflict-retired`). Zero `dict:*` tags
  and zero `documented_prototype` fields remain in the file.
- NAND: unknown → inferred 66 (vs 24 dict run — 42 are ex-dict-only
  entries now getting device evidence); low → medium 33 (vs 17).
- Ghidra: agree low → medium 1,455 (vs 1,235); angr-0 adopted 410;
  IR-rescue 138 (same); agree-corrects **59** (vs 6 — mostly
  ex-dict-only entries rebuilt from device evidence with DWORD
  placeholder types; genuine corrections incl. `DSA_DestroyCallback`
  1 → 3); agree-correct-to-0 is 2 (`GetForegroundWindow`,
  correctly 0-arg, plus `SLCD_TextOutSJIS_win`, flagged dubious);
  the 3 previously dict-blocked corrections now adopted
  (`EnumDisplaySettings` 3-arg, `GetCharABCWidths` 4-arg,
  `GetCharWidth32` 4-arg). `ImageList_Add`/`BeginDrag` keep IR
  forms at medium; `ImageList_EndDrag` keeps its 4-arg IR form
  with the disagreement preserved; `Heap32First`/`Next` inferred
  low with IR forms.
- Propagation (fixpoint, 2 rounds): P2 thunk adoption 11 (vs 13 —
  lost `k.mmtimer timeGetTime` and `ws2k WSAGetLastError` because
  their targets `GetTickCount`/`GetLastError` are now inferred LOW
  with only a `v3:dict-confirmed` tag and fail the
  target-confirmation rule; the rule working as designed); P3
  forwarder adoption 1 (same: ceshell `SHLoadDIBitmap`).
- KIT (canonical `work/kit/DevKit/`, 7,553 exports / 185 modules):
  inferred **6,640** / unknown **913**. Confidence (from generated
  headers): high 261 / medium 5,668 / low 711 / none 913. Usable
  share (inferred medium/high): **5,929 / 7,553 = 78.50%**.
  Dict-based v4 kit records preserved in `work/ablation/`
  (`kit-v4-dict-COVERAGE.txt` + `kit-v4-dict-manifest.json`).
- Post-hoc evaluation-only benchmark
  (`work/tests/eval_v4_vs_sigdb.py`, never feeding back into v4):
  v4 inferred vs the retired 1,268-entry dictionary as ground
  truth — **1,079 / 1,199 = 90.0%** agreement (high 49/49 100%,
  medium 90.7%, low 61.4%); disagreements are mostly
  return-class-only (BOOL vs void where callers ignore r0).
- TESTS: full suite **141 tests, ALL PASS** (144 → 141: dict tests
  rewritten/retired; `test_sigdb_eval.py` now also guards the
  redirect). Verifier: **PASS** (incl. old-kit subset check +
  clang-18 header compile, `wince.h` + `coredll.h` spot check).
- QEMU: test app rebuilt from the no-dict kit + sd.img rebuilt;
  harness run with `work/qemu-nav-v5.json`, stdout →
  `work/qemu-test/harness-stdout9.log` (harness-stdout8.log holds
  the dict-v4 PASS run). **RESULT: PASS** —
  `KIT-OK exports=7553 coredll=1805`.
- DEVIATION: the test-app rebuild needed `-Wno-error=int-conversion`
  (the no-dict kit's inferred prototypes use DWORD placeholders,
  and clang-18 errors on implicit pointer↔int conversion — 19
  errors in `kittest.c`). Added to `rebuild-testapp.py` and
  documented in `kittest.c`'s header comment. The ABI is
  identical (32-bit); a real kit user faces the same choice
  (casts or the flag). Full decomposition in
  `work/inference/v4-report.md`.

## 12. Naming / readability engine (v4.1 Phase A, 2026-12-05)

The kit's headers use generic parameter names (`a0`, `a1`, …) and
`DWORD` placeholder types from inference. The naming engine derives
human-readable names and types from device evidence alone — no
dictionary (retired, §6.2). Spec: `work/naming/SPEC.md`
(type-kind taxonomy defined by evidence, naming rules for both
conventions, output format, honesty rule, evidence gaps).
Engine: `work/wince_analyzer/naming/engine.py`
(`name_prototype(record, convention=...)`, `name_all(...)`, CLI
`python3 -m wince_analyzer.naming.engine --convention
hungarian|own-dialect`). Tests (synthetic only):
`work/wince_analyzer/tests/test_naming.py` (57 tests).
Side-by-side samples for the user's convention choice:
`work/naming/samples.md` (16 exports); sample header
`work/naming/sample-naming.h` compiles under clang-18 with the
kit's own flags.

Two switchable conventions share one evidence analysis; only the
final label map switches: (a) convergent Win32 Hungarian
(`psz*`, `dw*`, `h*`, `pfn*`, …), which often matches documented
names by convergence; (b) the tool's own dialect (`str`, `buf`,
`buf_len`, `handle`, `callback`, …). Every generated name carries
a `NAMING-GENERATED` comment citing its evidence, marked GENERATED
and never presented as documented; thin evidence is marked GUESS;
no per-arg evidence means the placeholder name is kept (a kind is
never invented). The 463 `v3:dict-confirmed` records are returned
UNCHANGED (`pending-v3`) until the user decides keep vs re-derive.
Coverage over inference-v4.json (7,503 exports): 6,010 named /
1,030 unknown (placeholders kept) / 463 pending-v3 / 0
unparseable; of 18,787 parameters 11,408 (60.9%) keep placeholder
names. The canonical kit (`work/kit/DevKit/`) is NOT regenerated
in Phase A — regen waits for the user's 463 decision and convention
choice. Phase B needs: those two decisions; generator wiring
(`sdk/generate.py` emits the `NAMING-GENERATED` comment per
prototype); verifier check that every renamed parameter has its
evidence comment. Known evidence gaps are listed in SPEC.md §8
(no write evidence, wide-vs-narrow strings, flags-vs-bool,
handle-vs-pointer, Ghidra per-arg types absent for agree records,
64-bit placeholders, stack-arg evidence poverty, weak return
classes); one provenance caveat: Ghidra's adopted per-arg types
may reflect Ghidra's own function recognition, and are always
cited as `ghidra:…`, never as device-derived.

DECISION (2026-12-05, verified on side-by-side samples):
Hungarian is the DEFAULT convention (Hungarian 2 wins, own-dialect
0, ties 14). The engine stays switchable to the own dialect; the
user may change it after seeing the output.

## 13. Current state — inference v5 / final28 (2026-12-08)

- Inference file: `work/inference/inference-v4.1-v5-final28.json`,
  md5 `c8e3a5c3a486f3c94073e9970d1f6f26`.
- **final28 = 6,399 / 7,504 = 85.27% usable on the function basis**
  (high 319 / medium 6,080 / low 684 / none 421; 49 data records
  excluded), i.e. 6,404/7,553 = 84.79% on the all-records basis
  (the 5 medium data records). **16 records short of 85% on the
  record basis (6,420).** +10 usable vs final27, 0 demotions,
  12 prototype changes (String* + CeCloseCallerBuffer +
  DPA_DestroyCallback + CommandBar_GetMenu, new slots DWORD).
- Round history: final23 +0, final24 +0 (round 24, kit rebuild
  only), final25 −3 on the corrected function basis (reported
  +2), final26 +13, final27 +20, final28 +10. Round-28 lever:
  P8 wrapper pass-through argc (+20 records: 10 low→usable,
  10 medium→high; see §6.1d). Stage 2 joint re-run +0
  (converged), stage 3 caller-mode pin +0 (24 finite-range
  held, 0 pinned). B1→A promotions: 10 (StringCbCatW/CopyW/
  CchVPrintfW, StringCbCopyA/CbVPrintfA, coredll + k.coredll).
  Resolved without promotion: `__muls`/`__divs` filed 2 args
  is CORRECT (single-precision helpers; the round-27 64-bit
  suspicion was wrong). Held: StringCbCatA/CatNA/VPrintfW,
  StringCchCatA/CatNA/CatNW/CopyA/VPrintfA (filtered n=0 or
  1 caller module); DSA_DestroyCallback (share 0.67);
  LoadAcceleratorsW (modal 2 ≠ k 3); _ultoa/_ultow (modal 3 ≠
  k 4); SubtractRect (n=1); cachefilt/ceddk candidates (n=0);
  fpcrt Ordinal_989 (no final27 record); oleaut32
  CreateTypeLib2 (0 call sites); commctrl Ordinal_55/57–62
  (no name source); 8 `.text`-resident data candidates (no
  general code-vs-data rule yet).
- Kit: `work/kit/DevKit` (final28 installed), 185 modules /
  7,553 exports / 188 headers / 186 defs; verifier PASS; headers
  188/188 compile; QEMU KitTest PASS on the first run (RESULT
  `KIT-OK exports=7553 coredll=1805`, STAGE `HWND-OK`, read from
  sd.img via mcopy); pytest 1,187 passed, 12 subtests passed.
  Zip: `~/workspace/DevKit-final28.zip` (1,836,622 bytes, 387
  files, md5 `66ecec7dc6f2424b7b5215b60ce5f20c`, verify.json PASS
  inside).
- QEMU direct-verified coverage (runner track, §15): 2,069/7,553
  success at 2026-12-08. Separate from the 85.14% inference
  proxy. Second blind-spot audit COMPLETE 2026-12-08, all +0:
  no new channel; 64-bit arg order is standard ARM EABI (low
  DWORD r0, high DWORD r1, proven by fpcrt.dll).
- Held items (do not force):
  - **JNI, 6 records** (`Java_jp_co_hitachi_1solutions_entier_EntierJniCall_*`): the user permitted
    `jp/co/hitachi_solutions/entier/EntierJniCall.class` on
    2026-12-08 for exactly these 6 records, method descriptors
    only. The file was NOT found (whole-image scan: 0 hits; no
    JVM anywhere in the image). The 6 stay held; the only
    unblocker is the file itself being supplied.
  - **osdb**: held; needs a second-module caller. The ED-SA1 ROM
    (§15) was checked as a second image and contains no Entier
    stack at all, so it says nothing about osdb.
  - **Set-7 store/search handles**: held; see §6.6.
- Registry: **0 keys/values; no hives anywhere in this image.**
  The provenance registry checks (§7.8) are dormant.
- PDB: out of scope (§6.4); only 12 of 151 modules have
  recoverable RSDS.

## 14. Directions — proposed, NOT implemented (2026-12-08 user proposals)
These are directions for strengthening the TOOL (engine
mechanisms), not hand-fixes to generated output. The generated
inference file and kit are never hand-edited; they change only
when the tool re-runs with better mechanisms. Web research into
better signature-recovery methods is running (2026-12-08); its
results feed these directions. Constraints: single image only
(§3); the delivered tool runs with no QEMU dependency, so methods
must work statically (or with host-side emulation bundled in the
tool), not by requiring the user to run an emulator.
- **Multi-layer / multiplex / interlinked engines into one flow.**
  Layer the engines and run them as one connected flow instead of
  separate one-off analyses: cheap local evidence first, then
  caller evidence, then interprocedural propagation, then heavy
  IR / live testing only for the hard remainder — each layer
  narrowing what the next must solve. The linked engine (§6.1)
  is the existing foundation; this goes further. PARTIALLY
  LANDED in round 27 (§6.1c): the joint fixpoint re-run on the
  new baseline (stage 2) + caller-mode pinning (stage 3b) is the
  first staged flow — each stage's promotions anchor the next.
  The JOINT bullet below is likewise partially landed (the joint
  fixpoint itself, rounds 23/26/27); full joint group-solving
  (borrowing strength across clusters) and the verification
  loop / ensemble remain directions.
- **JOINT inference over groups of functions.** Today the final
  tier decision is per record (the two-clue rule), even though
  evidence propagates. The direction is to decide a group of
  related functions TOGETHER — not merging them, but solving them
  jointly under consistency constraints: twin copies must agree;
  a callee's argc must agree with ALL its callers' setups
  simultaneously; functions in one module family share
  conventions. A function with no direct evidence borrows
  strength from its cluster.
- **Verification-feedback loop.** QEMU results feed back into
  inference as evidence for the next pass, instead of merely
  tagging records. (Development-time only — see §3: users do not
  use QEMU.)
- **Ensemble voting across engines.** Several independent
  inference engines run in parallel and vote; a combiner merges
  the votes with confidence. The in-house deterministic scorer
  (§6.1) is currently a single vote; this makes the vote a real
  ensemble.

## 15. Test/evaluation material and dev verification tracks (NOT kit sources)
Nothing in this section is a kit information source. Code is never
copied from it, and nothing from it appears in kit output.
- **Sharp official Brain update files** (`work/sharp-updates/`,
  report `work/sharp-updates/ANALYSIS.md`, 2026-12-08): 26 files
  downloaded from Sharp's official site — 3 `Update_PW*.zip`
  (SH1/SJ1/HC4, ~210 MB each) + 23 `SH_DIC_UPDATE_*.SDU`
  (V200×4, V260×7, V370×5, V690×7). PW-AJ2 itself has NO update
  file (Sharp's official page: no software to update). Findings:
  V200/V370 SDUs contain plaintext CE executables right after a
  32 KB header — 58 real PEs recovered (13 unique); their imports
  total 3,339 and ALL exist in the AJ2 kit (0 missing). The zips
  contain an **ED-SA1 V170 XIP ROM** (`*b.dat`, 12,582,912 bytes,
  3 copies identical) which `romimage.py` parsed UNMODIFIED
  (137 modules + 52 files) — a generality datapoint for the tool,
  not kit evidence. V260/V690 SDU payloads are compressed /
  obfuscated and still unrecovered. The SH6 v3.7 update is SDU
  files only; there is no separate V7.7 executable download.
- **Runner-based QEMU testing** (dev verification track, user
  instruction 2026-12-07: keep testing until ALL runner-testable
  tests are done; if a runner run ends, dispatch a fresh one):
  GitHub Actions; repos `samusun343-ai/brain-actions` (workflows)
  + `samusun343-ai/wince-qemu-tests` (harness + test apps ONLY —
  never kit files, EDDIR, eMMC, sd images, or QEMU). Test apps
  are built locally; the runner only runs QEMU. Smoke run PASS.
  Coverage registry: `work/qemu-test-p2p3/coverage.json`
  (exports keyed `module!name`). css0 cannot run on the runner
  (EDDIR dictionary data is not staged there); css0 is resolved
  anyway (§6.6).
- **QEMU facts (dev verification):** static QEMU 11.1.3 (user
  repo `samusun343-ai/qemu`, branch `brain`); machine `pw-aj2`
  (alias `pw-sh6`); display backends `none`/`dbus` only;
  interaction via QMP screendump + `send-key`; Enter/決定 qcode
  is **`ret`**, never `enter`. KitTest writes `STAGE.TXT` /
  `RESULT.TXT` to `\Storage Card\アプリ\KitTest\` on the SD
  image. QEMU runs ONLY on a copy with `snapshot=on`, never the
  original eMMC. Additional-app launch: Home → 一覧から選ぶ
  (F7) → 追加コンテンツ tab → 追加アプリ/動画 → app entry →
  決定 (`ret`).
