# Usage — Windows CE Firmware / ROM Analyzer

## Build

```sh
cargo build --release            # default: ghidra-rust lane on
./wince-analyzer --help
```

`./wince-analyzer` execs the Rust binary
(`target/release/wince-core`, or `$WINCE_ANALYZER_BIN`, or
`wince-analyzer`/`wince-core` on `PATH`). `cargo install
--path .` installs the binary as `wince-analyzer`.

### Build variants

- **Default** (`ghidra-rust` feature on): targeted
  decompilation runs in-process via the pure-Rust
  ghidra-decompiler crate (Apache-2.0; its transitive
  dependencies are used under MIT -- see `NOTICE` and
  `THIRD-PARTY-LICENSES`), fetched
  from crates.io at build time or vendored with `cargo vendor`.
  No Java and no network at run time.
- **`--no-default-features`**: no external dependencies, builds
  offline from this tree alone (binary ~8.5 MB vs ~19 MB). The
  decompiler agreement lane is inert (the inference summary
  records reason `ghidra-rust-feature-disabled`) and fewer
  exports reach a usable signature. Measured on the reference
  image (185 modules, 7,553 exports, same RetDec cache):
  7,457/7,498 function exports usable, vs 7,498/7,498 with the
  default build. Prefer the default build for kit generation.

RetDec is a run-time option in both variants, never a build
dependency: see "Optional host tools" in the README.

## The one command

```sh
./wince-analyzer analyze path/to/emmc.img --out kit-run
```

The input image is read-only; the tool never writes to it and
never boots it. `analyze` runs every stage and writes:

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
      summary.json      # per-lane counts, usable totals
      needed-types.txt
      cache/            # per-module analysis cache (resume is cheap)
    coverage/
      coverage.json     # exhaustive binary inventory
      boot-blob.json  rom-files.json  exe-modules.json
      nand-pe.json    diag-nk-search.json
    generate.json       # kit stats
    verify.json         # pass / fail / skipped (clang missing)
  run-manifest.json     # what ran, when, with what inputs
```

## Subcommands (one stage at a time)

```sh
./wince-analyzer info       <image> [--out DIR]
./wince-analyzer extract    <image> --out DIR [--cross-check]
./wince-analyzer infer      <image> --out DIR [--limit-modules N] [--cache DIR]
./wince-analyzer coverage   <image> --out DIR [--fat-inventory FILE]
./wince-analyzer generate   <image> --out DIR [--inference FILE] [--fat-inventory FILE]
./wince-analyzer verify     <kit-dir> [--clang NAME] [--old-kit DIR]
./wince-analyzer strip-nand <dump> --out FILE --nand-geometry 2048+64
                            [--pages-per-block N] [--keep-bad-blocks]
./wince-analyzer analyze    <image> --out DIR [--only a,b | --from STAGE] [flags]
```

Stages, in pipeline order: `parse, extract, infer, coverage,
generate, verify`.

| Stage | Does |
|---|---|
| `parse` | MBR partitions; XIP ROM TOC (modules + files); model string by scan of the ROM header; STMP boot-blob header |
| `extract` | FAT inventory: walks every FAT partition, hashes every file (mtools cross-check is opt-in via `--cross-check`) |
| `infer` | Disassembles every ROM module, derives own-code + call-site evidence, infers signatures. Fresh by default |
| `coverage` | Exhaustive inventory: boot blob, all ROM EXEs, all ROM files, all NAND PEs by real `MZ` header, diag-NK search |
| `generate` | Writes the kit from the parsed image + inference + FAT inventory |
| `verify` | Manifest/def/header/provenance checks + header compile (clang) |

## Inference: fresh, precomputed, or stub

- **Default (fresh):** signatures are inferred from the input
  image itself. This is the general, correct default and the
  slowest stage (every ROM module is analysed; use
  `--limit-modules N` while testing). The per-module cache
  under `intermediates/inference/cache/` (or `--cache DIR`)
  makes re-runs cheap; a completely cold cache additionally
  runs the internal decompiler lanes from scratch.
- **Precomputed:** `--inference <file>` reuses an inference
  file built for *this* image. The generator refuses a file
  whose module set does not substantially overlap the image's
  ROM modules, so another image's file cannot be applied
  silently.
- **Stub:** `--no-infer` generates with every export unknown
  (useful to check the kit shape without waiting).
- **Per-image evidence (optional):** `--qemu-pass-evidence`,
  `--qemu-strong-proof`, `--qemu-split-adjudication`,
  `--qemu-arity-evidence`, `--retdec-argc`, `--ghidra-argc`
  and friends accept evidence files the user measured for this
  image. None is bundled; absent files skip their lanes.
  `--no-qemu-pass`, `--no-internal-retdec`,
  `--no-internal-ghidra` disable lanes explicitly.

## Resume / running stages separately

Intermediates are the resume mechanism — no hand-passing of
files:

```sh
./wince-analyzer analyze emmc.img --out kit-run --only parse,extract,infer
./wince-analyzer analyze emmc.img --out kit-run --from coverage
./wince-analyzer analyze emmc.img --out kit-run --only generate \
    --inference kit-run/intermediates/inference/inference.json
```

`--only a,b` runs those stages in pipeline order; `--from
<stage>` runs that stage onwards and requires the earlier
stages' intermediates to exist in `<out>/intermediates/`
(otherwise it errors and says which file is missing).
`--work-dir` overrides the intermediates directory.

## Useful flags (`analyze` / `generate`)

```
--convention hungarian|own-dialect   parameter naming in headers (default: hungarian)
--screen 800x480|unknown             device screen for profile.txt (image carries none)
--content-data-ext EXT               content-data file extension handling in generate
--nand-evidence FILE                 NAND call-site evidence (deepens provenance only)
--fat-inventory FILE                 reuse an existing FAT inventory instead of rebuilding it
--skip-verify                        skip the verify stage
--clang NAME                         clang binary for verify (default: clang-18)
--cross-check                        cross-check FAT totals with mdir (mtools), if installed
--cache DIR                          per-module inference cache directory
--old-kit DIR                        compare against a previous kit in verify
```

## Other inputs: degraded coverage

The primary input is an MBR-partitioned eMMC dump whose OS
image sits in the type-`0x10` partition. Other inputs get a
**partial but labelled** analysis instead of stopping; the
input kind is detected by magic bytes, never by extension
(`info` shows what was detected and what will not be examined):

| Input | What runs | What is NOT examined |
|---|---|---|
| B000FF `.bin` (record file) | parse (flattened to its XIP span, gaps filled `0xFF` and recorded), infer, generate, verify | FAT partitions, STMP boot blob — the container has no MBR |
| Flat `.nb0` / raw XIP ROM (ECEC marker, or structural ROMHDR fallback) | parse, infer, generate, verify | FAT partitions, STMP boot blob |
| WM6+ image (MSFLSH50 header and/or MBR type-`0x25` partition) | the XIP region up front is parsed and the pipeline runs on it; the IMGFS region is walked for the coverage inventory | IMGFS data areas beyond the walker (XPH/LZX payloads, registry hives) are listed, not decoded; the walker is verified on synthetic fixtures, not yet on a real WM6+ device image |
| Raw NAND dump | nothing parses it directly — `strip-nand` with caller-supplied geometry writes a clean data image, then run the pipeline on that | everything until stripped: geometry is not stored in the dump and must not be guessed |
| Unrecognised file | refused with a detailed error naming what was tried | — |

Partiality is labelled on every output that carries it:
`parse.json` gains an `input` block (kind, evidence,
`not_examined`), the extract/coverage records gain
`coverage_mode: "partial"`, and the kit's `manifest.json` and
`COVERAGE.txt` carry the same record. A kit from a partial
input still verifies — that verdict is about the kit's internal
consistency, not about input coverage.

```sh
./wince-analyzer analyze rom.bin --out kit-b000ff --no-infer
./wince-analyzer info rom.bin
```

## Errors

Exit codes: `0` ok, `1` the verify stage failed, `2` bad input
or a tool error. Failures are printed as
`error: <stage>: <what> — <fix>` on stderr.

Inputs are validated before any stage runs: the image must
exist and be non-empty; `--inference` / `--fat-inventory` /
`--retired-conflicts` files must exist and be structurally
valid; `--limit-modules` must be 0 (all) or positive;
`--screen` must be `WIDTHxHEIGHT` or `unknown`; contradictory
flags (`--only` with `--from`, `--no-infer` with
`--inference`, `--only verify` with `--skip-verify`) are
rejected up front. A missing `--nand-evidence` file is the one
deliberate exception: a warning, not an error, since it only
deepens provenance.

## Limits, stated plainly

- The STMP boot blob payload is high-entropy (encrypted and/or
  compressed); the tool parses its header/markers/strings/
  entropy and does not invent bootloader functions.
- Registry hives: the tool records whether hive files exist;
  it has no hive parser, so `registry.txt` honestly records
  0 parsed keys.
- Dynamic (booted-device) testing is not part of this CLI;
  `verify` is static only.
- A cold full run is heavy: it reads a multi-GB image,
  disassembles every ROM module, and (when present) runs
  RetDec per candidate module. Keep the infer cache; run
  stages separately (`--only`) on a tight machine.
  `WINCE_RETDEC_MAX_MEMORY_MB` caps RetDec's memory on
  memory-tight hosts.
- Measured end-to-end on one CE6 ARM eMMC image so far; other
  device images use the same code paths but are not yet
  measured (see README, "Generality").
