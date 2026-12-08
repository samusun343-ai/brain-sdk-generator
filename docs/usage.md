# Usage — Windows CE Firmware / ROM Analyzer

## The one command

```sh
./wince-analyzer analyze emmc-copy/emmc.img --out kit-run
```

From inside `work/` the same thing is `python -m wince_analyzer
analyze ../emmc-copy/emmc.img --out ../kit-run`. The input image is
read-only; the tool never writes to it and never runs QEMU on it.

`analyze` runs every stage and writes:

```
kit-run/
  kit/                  # the generated SDK kit (headers, defs, manifest, provenance)
  intermediates/
    parse.json          # MBR / ROM / model summary
    fat-inventory.json  # every FAT file, hashed
    fat-inventory-summary.json
    infer.json          # how inference was obtained (fresh / precomputed / stub)
    inference/
      inference.json    # inferred signatures (fresh mode)
      summary.json
      needed-types.txt
      cache/            # per-module analysis cache (resume is cheap)
    coverage/
      coverage.json     # exhaustive inventory (all 233 binaries, this image)
      boot-blob.json  rom-files.json  exe-modules.json
      nand-pe.json    diag-nk-search.json
    generate.json       # kit stats
    verify.json         # pass / fail / skipped (clang missing)
  run-manifest.json     # what ran, when, with what inputs
```

## Subcommands (one stage at a time)

```sh
./wince-analyzer info emmc-copy/emmc.img
./wince-analyzer extract emmc-copy/emmc.img --out fat-out
./wince-analyzer infer emmc-copy/emmc.img --out infer-out [--limit-modules 5]
./wince-analyzer coverage emmc-copy/emmc.img --out cov-out [--fat-inventory fat-inventory.json]
./wince-analyzer generate emmc-copy/emmc.img --out kit-dir [--inference inference.json] [--fat-inventory fat-inventory.json]
./wince-analyzer verify kit-dir [--clang clang-18] [--old-kit old/DevKit]
./wince-analyzer strip-nand dump.bin --out clean.img --nand-geometry 2048+64 [--pages-per-block 64] [--keep-bad-blocks]
```

`generate` keeps the exact interface of the old
`sdk/generate.py` CLI (same flags, same behaviour); the unified CLI
orchestrates it, it does not replace it. `verify` likewise wraps
`sdk/verify.py`.

## Stages

| Stage | Does | Main code |
|---|---|---|
| `parse` | MBR partitions; XIP ROM TOC (modules + files); model string by scan of the ROM header; STMP boot-blob header | `formats/romimage.py`, `formats/bootblob.py` |
| `extract` | FAT inventory: walks every FAT partition, hashes every file (in-process port of `work/fat-prov/run_inventory.py`; the mtools cross-check is opt-in via `--cross-check`) | `cli.build_fat_inventory`, `formats/fat.py` |
| `infer` | Disassembles every ROM module (capstone/ARM), derives own-code + call-site evidence, infers signatures. Fresh by default; see below | `extract/infer.py:run_inference` |
| `coverage` | Exhaustive inventory: boot blob, all ROM EXEs, all ROM files, all NAND PEs by real `MZ` header, diag-NK search | `extract/coverage.py` |
| `generate` | Writes the kit from the parsed image + inference + FAT inventory + NAND evidence | `sdk/generate.py:generate_kit` |
| `verify` | Manifest/def/header/provenance checks + header compile (clang) | `sdk/verify.py:verify_kit` |

## Inference: fresh, precomputed, or stub

- **Default (fresh):** `analyze` runs the infer stage for the input
  image and uses the result. This is the general, correct default —
  it is also the slowest stage (all 151 ROM modules disassembled;
  use `--limit-modules N` while testing, and the per-module cache
  under `intermediates/inference/cache/` makes re-runs cheap).
- **Precomputed:** `--inference work/inference/inference-v4.1-v5-final4.json`
  reuses a file built for *this* image. The generator refuses a file
  whose module set does not substantially overlap the image's ROM
  modules, so another image's file cannot be applied silently.
- **Stub:** `--no-infer` generates with every export unknown
  (useful to check the kit shape without waiting for inference).

## Resume / running stages separately

Intermediates are the resume mechanism — no hand-passing of files:

```sh
# run the first three stages, then resume later from coverage:
./wince-analyzer analyze emmc-copy/emmc.img --out kit-run --only parse,extract,infer
./wince-analyzer analyze emmc-copy/emmc.img --out kit-run --from coverage

# or run a single stage against saved intermediates:
./wince-analyzer analyze emmc-copy/emmc.img --out kit-run --only generate --inference kit-run/intermediates/inference/inference.json
```

`--only a,b` runs those stages in pipeline order; `--from <stage>`
runs that stage onwards and requires the earlier stages'
intermediates to exist in `<out>/intermediates/` (otherwise it
errors and says which file is missing). `--work-dir` overrides the
intermediates directory. Heavy work is chunked per module / per
file, and the infer cache means a resumed run does not redo
finished modules.

## Useful flags

```
--convention hungarian|own-dialect   parameter naming in headers (default: hungarian)
--screen 800x480                    device screen for profile.txt (image carries none)
--nand-evidence FILE                NAND call-site evidence (deepens provenance only)
--retired-conflicts FILE            dict-run ablation file (restores the historical
                                    competing form as a header comment only)
--fat-inventory FILE                reuse an existing FAT inventory instead of rebuilding it
--skip-verify                       skip the verify stage
--clang NAME                        clang binary for verify (default: clang-18)
--cross-check                       cross-check FAT totals with mdir (mtools), if installed
--cache DIR                         per-module inference cache directory
```

## Worked example (test image, precomputed inference)

The full fresh-inference run is the default, but the worked example
below uses the checked-in inference file for this image so the
kit-generation path can be shown without waiting for inference:

```sh
./wince-analyzer analyze emmc-copy/emmc.img --out work/kit-run \
  --inference work/inference/inference-v4.1-v5-final4.json \
  --nand-evidence work/inference/nand-evidence.json \
  --skip-verify
```

Expected output (this image): model `SHARP ED-AA2 V030 ED-SH6`,
151 ROM modules, 51 ROM files, 8,729 FAT files inventoried,
233 binaries in the exhaustive inventory, kit in
`work/kit-run/kit/` (185 modules, 7,553 exports), and verify
`pass` (clang-18 compiles all 187 headers). The `--skip-verify`
in the command above is optional — drop it to run verify as well;
on a machine without clang the stage reports `skipped` in
`intermediates/verify.json` instead of faking a pass.

## Other inputs: degraded coverage (round 7)

The v1 input is a Brain `emmc.img` (MBR-partitioned, type-`0x10`
OS partition) and that path is unchanged — a valid `emmc.img` run
is byte-identical to before. Other inputs get a **partial but
honest** analysis instead of stopping:

| Input (detected by magic bytes, never by extension) | What runs | What is NOT examined |
|---|---|---|
| B000FF `.bin` (record file) | parse (flattened to its XIP span, gaps filled `0xFF` and recorded), infer, generate, verify | FAT partitions, STMP boot blob — the container has no MBR |
| Flat `.nb0` / raw XIP ROM (ECEC marker in the first 64 MiB) | parse, infer, generate, verify | FAT partitions, STMP boot blob — no container metadata at all |
| WM6+ image (MSFLSH50 header at `0x200` and/or MBR type-`0x25` partition) | the small XIP up front is parsed (including when it sits after an MBR-style table — the region is parsed from its file offset, recorded as `xip_file_offset`); the rest of the pipeline runs on the XIP part | the IMGFS filesystem is walked by `walk_imgfs` (MSFLSH50 region parser, directory walker, XPR/XPRESS-Huffman decompression) but only on synthetic fixtures so far — no real WM6+ image exists in this sandbox to verify against — and the walker is not yet wired into the inventory stages, so XPH/LZX data and registry hives are not examined here |
| Raw NAND dump (probable) | nothing parses it directly — use `strip-nand` with caller-supplied geometry (`--nand-geometry 2048+64`) to write a clean data image, then run the pipeline on that; the probe's strip-and-sniff names a lone winning geometry when one exists | everything until stripped: geometry is not stored in the dump, and a probe alone (size divisibility + sampled spare-area structure) cannot be trusted to choose one, so the tool reports the probe evidence and refuses to parse unstripped |
| Unrecognised file | nothing — refused with a detailed error | the error names what was tried (B000FF magic, MBR, MSFLSH50, ECEC, NAND probe) and what the tool handles |

Partiality is labelled on every output that carries it, never
silently: `parse.json` gains an `input` block (kind, evidence,
`not_examined`) whenever the input is not a full v1 eMMC image;
`extract.json` / `fat-inventory-summary.json` and
`coverage-summary.json` / `coverage.json` gain `coverage_mode:
"partial"` + `not_examined` (and `examined`, the categories that
did run); the kit's `manifest.json` and `COVERAGE.txt` (`coverage:
PARTIAL …`) carry the same record. A kit from a partial input
still verifies (`overall: PASS` in COVERAGE.txt is about the
kit's internal consistency — defs vs manifest vs headers — not
about input coverage). The diag-NK search reports
`not-examined` instead of claiming the FAT inventory was
searched, and the FAT header scan reports `absent` instead of
failing. An *unrecognised* input still fails (exit 2): degrading
there would hide a corrupt or unsupported file behind an empty
result.

```sh
# B000FF .bin, end to end (stub inference for speed):
./wince-analyzer analyze rom.bin --out kit-b000ff --no-infer
# WM6-style .nb0 (MBR table + XIP partition + IMGFS partition):
./wince-analyzer analyze wm6.nb0 --out kit-wm6 --no-infer
# What the tool thinks the file is, before running anything:
./wince-analyzer info rom.bin
```

## Errors (round 5)

Exit codes: `0` ok, `1` the verify stage failed, `2` bad input or a
tool error. Every failure is printed as `error: <stage>: <what> —
<fix>` on stderr — no tracebacks for bad input.

The CLI validates inputs **before** any stage runs, so a typo'd
path or a contradictory flag fails in seconds instead of after
parse/extract:

- The image must exist, be a file, and be non-empty; `--out` must
  be a directory (or a path that can become one).
- `--inference` must exist and be a structurally valid inference
  file; `--fat-inventory` a JSON list of rows with `path`/`size`;
  `--retired-conflicts` a JSON object. A bad one fails here, not
  minutes later in generate.
- `--limit-modules` must be 0 (all) or positive (a negative value
  used to silently drop modules); `--screen` must be `WIDTHxHEIGHT`
  or `unknown`.
- Contradictions are rejected: `--only` with `--from`,
  `--no-infer` with `--inference`, `--only verify` with
  `--skip-verify` (which would run no stages).
- `--limit-modules` is ignored (with a warning) when a precomputed
  `--inference` file or `--no-infer` is used.
- Fresh inference needs capstone (`pip install -r
  requirements.txt`); a missing capstone is reported before the
  pipeline starts, with the `--inference` / `--no-infer`
  alternatives named.

One deliberate exception: a missing or unreadable
`--nand-evidence` file is a warning, not an error — the generator
continues without it (it only deepens per-file NAND evidence).

Known rough edges still open (see
`work/inference/round5-robustness-report.md`): `--only parse` and
`--only verify` currently demand saved intermediates their stages
never read (a deferred patch fixes this after the final6 merge),
and the no-MBR fallback loads the whole file into memory (capped
by a deferred patch).

## What the one-off scripts became

The pipeline used to be 20+ scripts under `work/inference/` run by
hand. They were **not deleted**; each now belongs to a stage (see
`work/inference/round4-toolshape-report.md` for the full table):

- **Folded into the CLI as library calls:** `run_inventory.py`
  (extract), `extract/infer.py:run_inference` (infer),
  `nand_extract.py` + `nand_analyze.py` (coverage — superseded by
  the header scan, which covers *all* NAND PEs, not just the 34
  gap files), `sdk/generate.py` (generate), `sdk/verify.py`
  (verify).
- **Kept as one-off scripts (deliberately not folded):** the
  versioned inference-file *consumers* (`consume_v3/v4`,
  `merge_463`, `merge_nand_final`, `clean_callarg`, `clean_return`,
  `rederive_463`, `adopt_dword_voidptr`, `apply_ghidra_tiers`,
  `propagate_v5*`, `callsite_gap_lift`, `mine_callsites`,
  `consume_qemu_test2`, …) transform one specific inference file
  for one specific image; folding them into a general tool would
  bake one image's history into it. They remain runnable where
  they are.
- **Research prototypes, not folded:** the Ghidra/angr/LIEF/
  Unicorn/ML experiments (`round2_*`, `round3_*`, `round4_*`,
  `ghidra_pcode_emu*`) need external tools or training data and
  are not part of the shipped pipeline.

## Limits, stated plainly

- The STMP boot blob payload is high-entropy (encrypted and/or
  compressed); the tool parses its header/markers/strings/entropy
  and does not invent bootloader functions.
- Registry hives: the tool records whether hive files exist; it has
  no hive parser, so `registry.txt` honestly records 0 parsed keys.
- QEMU testing is not part of this CLI (it needs a device image
  boot, a separate harness, and a human watching the screen); the
  kit's `verify` stage is static only.
- Memory: the full run reads a 6.6 GB image and disassembles 151
  modules. Run stages separately (`--only`) on a tight machine,
  and keep the infer cache — re-runs then skip finished modules.
