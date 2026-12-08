# Windows CE Firmware / ROM Analyzer

A host-side tool (Python 3, offline) that turns a Windows CE device
firmware dump into a **per-device SDK kit** — headers (`.h`) and
module-definition files (`.def`) for every shipped module in the
image — plus a complete inventory of every binary the image contains.

One command, end to end:

```sh
./wince-analyzer analyze emmc-copy/emmc.img --out kit-run
```

That parses the image, inventories the FAT partitions, infers export
signatures from the code, inventories every binary (boot blob, kernel
and diag EXEs, ROM files, NAND programs), generates the kit into
`kit-run/kit/`, and verifies it. See [docs/usage.md](docs/usage.md)
for the stages, the flags, and how to run one stage at a time.

## What it does

| Stage | What happens |
|---|---|
| `parse` | MBR partitions, XIP ROM table-of-contents, model string detected from the ROM header at runtime |
| `extract` | FAT inventory of every FAT partition — every file hashed |
| `infer` | Export signatures inferred from disassembly (capstone/ARM), with evidence and confidence — no dictionary |
| `coverage` | Exhaustive binary inventory: STMP boot blob, all 13 ROM EXEs (kernel, diag app, …), all 51 ROM files, all 30 NAND PEs found by real PE header |
| `generate` | Per-device kit: `include/*.h`, `def/*.def`, `manifest.json`, `provenance.json` |
| `verify` | Kit self-check (defs vs manifest vs headers, provenance, header compile with clang when available) |

## Requirements

- Python 3.10+ (developed/tested on 3.12), standard library only for
  the core tool.
- `capstone` — required for the `infer` stage and EXE function
  analysis (`pip install -r requirements.txt`).
- `clang` — optional, only for the verify stage's header-compile
  check. If it is absent the stage reports `skipped`, never a fake pass.
- `mdir` (mtools) — optional, only for `--cross-check` of FAT totals.

The tool itself is offline at runtime: no network, no API, no LLM,
no paid tools. See [requirements.txt](requirements.txt).

## Layout

```
wince-analyzer          # single entry point (launcher; also: cd work && python -m wince_analyzer ...)
requirements.txt
README.md
docs/usage.md           # full usage: stages, flags, resume, worked example
work/
  wince_analyzer/       # the tool: formats/, extract/, naming/, sdk/, cli.py
    formats/            # romimage (XIP ROM), fat, pe, bootblob (STMP boot partition)
    extract/            # infer (signature engine), coverage (exhaustive inventory),
                        #   linked, ml_predict, provenance, model
    naming/             # evidence-derived parameter naming engine
    sdk/                # generate (kit writer), verify, types, pelink, sdapp
    tests/              # unit tests (synthetic fixtures only)
  coverage/             # exhaustive-inventory output for the test image
  inference/            # inference files (per-image evidence; NOT tool defaults)
  fat-prov/             # FAT inventory for the test image
  DESIGN.md             # design document
```

## Inputs and outputs

- **Input:** an eMMC dump (or a flat XIP ROM image). The input is
  read-only — the tool never writes to it and never runs QEMU on it.
  Other inputs (B000FF `.bin`, WM6+ images) are handled in
  degraded-coverage mode: a partial but labelled analysis — see
  [docs/usage.md](docs/usage.md) ("Other inputs: degraded
  coverage"). Raw NAND dumps and unrecognised files are refused
  with a detailed error, not parsed on a guess.
- **Output:** `<out>/kit/` (the SDK kit), `<out>/intermediates/`
  (parse / FAT inventory / inference / coverage JSON, for audit and
  resume), `<out>/run-manifest.json` (what ran, when, with what).
- **Inference:** by default the `infer` stage runs fresh for the
  input image. Pass `--inference <file>` to reuse a pre-computed
  inference file **for this image**, or `--no-infer` for stub mode
  (every export unknown). The tool ships no default inference file:
  a file derived from one image must never be silently applied to
  another.

## Generality (binding rule)

No per-device hardcoding anywhere in the tool: no model strings,
offsets, or module names baked in. The model string is detected
from the ROM header at runtime, partitions are found from the MBR
by type, EXE modules by the PE characteristics DLL flag, NAND PEs
by their real `MZ` header (not by extension), and the boot
partition by MBR type `0x53`. A kit generated from a different
image of the same family must come out of the same code with no
edits.

## Tests

```sh
cd work
python3 -m unittest discover -s wince_analyzer/tests -t .
```

The suite uses synthetic fixtures only. Current state (2026-12-06,
round 8 multiformat): **867 tests, all passing** (`Ran 867
tests … OK`) — including 36 new degraded-coverage tests
(`wince_analyzer/tests/test_degraded.py`: content detection,
IMGFS/NAND honesty, offset-XIP parsing, partial extract/coverage,
and full-pipeline runs on B000FF / flat / IMGFS inputs), 16 XPRESS
decoder tests (`test_xpress.py`: wimlib real vectors, round-trip
via a test-only encoder, error cases), 18 NAND strip-and-sniff
tests (`test_nand.py`), and 18 IMGFS parser/walker tests
(`test_imgfs.py`: synthetic region fixtures). Earlier
in this round the count was 581 pass + 1 pre-existing
environmental error (`mformat`/mtools not installed, breaking one
`test_pelink_sdapp` SD-image test); mtools has since appeared in
this VM (`/usr/bin/mformat`), so that error is gone with no code
change. The 12 `clang-18` errors seen earlier in this VM are
likewise gone — clang-18 is now installed, and the verify stage
passes on the real kit.

## What this is not

- Not a disassembler UI and not a dynamic analyser: the infer stage
  is static (capstone) analysis of the code in the image.
- Not a clean-room SDK: the tool's own source is clean, but the
  generated kit is per-device output derived from that device's
  image, and is not published.
- The STMP boot blob's payload is high-entropy (encrypted and/or
  compressed bootloader code); the tool parses its header, markers,
  strings and entropy profile and says so — it does not invent
  bootloader functions.
