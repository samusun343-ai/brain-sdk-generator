# Windows CE Firmware / ROM Analyzer

A host-side tool (Rust, offline) that turns a Windows CE device
firmware dump into a **per-device SDK kit** — headers (`.h`) and
module-definition files (`.def`) for every shipped module in the
image — plus a complete inventory of every binary the image
contains.

Export signatures are inferred from the image itself: disassembly
of the shipped code, call-site evidence across modules, a
pseudo-dynamic execution-semantics witness, and agreement lanes
that run decompilers internally on modules extracted from the
input. No dictionary, no bundled evidence file, no network, no
LLM. Everything the kit says about a device is derived from that
device's own image at run time.

## Build

```sh
cargo build --release
./wince-analyzer analyze path/to/emmc.img --out kit-run
```

`./wince-analyzer` is a thin launcher for the Rust binary
(`target/release/wince-core` from a local build, or
`$WINCE_ANALYZER_BIN`, or `wince-analyzer`/`wince-core` on
`PATH`). `cargo install --path .` installs the same binary as
`wince-analyzer`.

The default build links the pure-Rust
[ghidra-decompiler](https://crates.io/crates/ghidra-decompiler)
crate (Apache-2.0, see [NOTICE](NOTICE)) for in-process targeted
decompilation, so building it needs that crate from crates.io
(or a `cargo vendor` copy); the resulting binary needs no
network and no Java at run time.
`cargo build --release --no-default-features` builds offline
from this tree alone with no external dependencies, but the
decompiler agreement lane is then inert and fewer exports reach
a usable signature (measured difference: see
[docs/usage.md](docs/usage.md), "Build variants").

## What it does

| Stage | What happens |
|---|---|
| `parse` | MBR partitions, XIP ROM table-of-contents, model string detected from the ROM header at runtime |
| `extract` | FAT inventory of every FAT partition — every file hashed |
| `infer` | Export signatures inferred from the code in the image, with evidence and confidence per export |
| `coverage` | Exhaustive binary inventory: boot blob, ROM EXEs, ROM files, NAND PEs found by real PE header |
| `generate` | Per-device kit: `include/*.h`, `def/*.def`, `manifest.json`, `provenance.json` |
| `verify` | Kit self-check (defs vs manifest vs headers, provenance, header compile with clang when available) |

`analyze` runs all six stages; each stage is also a subcommand.
See [docs/usage.md](docs/usage.md) for flags, resume, degraded
coverage for other input kinds, and exit codes.

## Inputs and outputs

- **Input:** an eMMC dump (MBR-partitioned, OS image in the
  type-`0x10` partition), or — in labelled degraded-coverage
  mode — a B000FF `.bin`, a flat XIP ROM (`.nb0`), or a WM6+
  IMGFS-bearing image. Raw NAND dumps are handled by
  `strip-nand` with caller-supplied geometry. The input is
  read-only; the tool never writes to it and never boots it.
- **Output:** `<out>/kit/` (the SDK kit), `<out>/intermediates/`
  (parse / FAT inventory / inference / coverage JSON, for audit
  and resume), `<out>/run-manifest.json`.
- **Inference:** by default the `infer` stage runs fresh for the
  input image. `--inference <file>` reuses a pre-computed
  inference file **for that image** (the generator refuses a
  file whose module set does not substantially overlap the
  image); `--no-infer` is stub mode (every export unknown). The
  tool ships no default inference file: a file derived from one
  image must never be silently applied to another. The same
  rule applies to the optional per-image evidence inputs
  (`--qemu-pass-evidence` and friends): user-supplied, for that
  image only, and the corresponding lanes are skipped when
  absent.

## Optional host tools

None are required; each absent tool disables only its own lane
and says so in the output, never faking a pass.

- **RetDec** (`retdec-decompiler`, MIT, not bundled): when found
  (`$WINCE_RETDEC`, `PATH`, `~/opt/retdec/bin`, `/opt/retdec/bin`)
  it is run as a subprocess on modules extracted from the input
  image, as one agreement witness. `--no-internal-retdec`
  disables it. A cold run (empty cache) is the slow path —
  tens of minutes on a many-module image; results are cached
  per module under the inference cache.
- **clang** (default `clang-18`, with fallback to `clang` /
  `clang-<n>`): verify-stage header-compile check. Absent ⇒
  `skipped` in `verify.json`.
- **mdir** (mtools): only for the opt-in `--cross-check` of FAT
  totals. (The sdapp library helper, not reached from the CLI,
  additionally uses mtools' `mformat`/`mmd`/`mcopy`.)
- **llvm-dlltool**: not run by the tool; the generated kit's
  `build-import-libs.sh` script uses it, when the kit's user
  runs that script, to build import libraries from the .def
  files.

## Generality

No per-device hardcoding: no model strings, offsets, or module
names baked into the logic. The model string is detected from
the ROM header at runtime, partitions are found from the MBR by
type, EXE modules by the PE characteristics DLL flag, NAND PEs
by their real `MZ` header (not by extension), the boot
partition by MBR type `0x53` with its `STMP` marker checked,
and the XIP region by its ECEC marker (with a structural
ROMHDR fallback that requires a majority of executable TOC
module names, not any specific kernel name). A kit generated
from a different image of the same family must come out of the
same code with no edits.

Honest limit: the engine has so far been measured end-to-end on
one Windows CE 6 ARM eMMC image (185 modules, 7,553 exports;
7,498/7,498 function exports reached a usable signature from
the image alone, verify PASS). The inference engine decodes
ARM/Thumb code and the verify header check targets ARM, so
non-ARM ROMs (x86/MIPS/SH) parse and inventory but do not get
inferred signatures. Other ARM images — other CE versions,
IMGFS/WM6+ devices — go through the same code paths and the
degraded-coverage labelling, but have not yet been measured
against a second real device image.

## Tests

```sh
cargo test --release
```

Synthetic fixtures only; no device image and no evidence file
is needed or bundled.

## License

This tool's own source is MIT-licensed (see [LICENSE](LICENSE),
copyright the brain-sdk-generator contributors). That license
covers only this project's own code, not the third-party
components it uses:

- The default build links the Apache-2.0
  [ghidra-decompiler](https://crates.io/crates/ghidra-decompiler)
  crate (which embeds SLEIGH language files from Ghidra) and
  its transitive Rust dependencies, all used under the MIT
  option of their licenses; the Rust standard library is also
  statically linked. `--no-default-features` links no
  third-party crates.
- RetDec (MIT), clang and llvm-dlltool (Apache-2.0 with LLVM
  Exceptions), and GNU mtools (GPL-3.0-or-later) are optional
  external programs run as subprocesses when present (llvm-dlltool
  only by the generated kit's script); none is bundled or
  redistributed. The binary also dynamically links the host
  toolchain's system libraries (e.g. libc/libm/libgcc_s on
  GNU/Linux), which are likewise not bundled.

The full inventory with copyright holders is in
[NOTICE](NOTICE) and the verbatim license texts are in
[THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES); both must be
included when redistributing a built binary.

The tool's own source is clean. A generated kit is per-device
output derived from that device's image; whether and how to
share it is the image owner's decision, and no generated kit
is included in this repository.
