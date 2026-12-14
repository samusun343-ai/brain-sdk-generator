# Rust migration

Final form: a single Rust binary, no Python dependency. Migration
is staged; every stage keeps the golden invariants (usable
7,498/7,498, no demotions, prototype diff 0 in principle, verify
PASS, tests pass) before it replaces the Python path.

- Stage 1 (`wince-core`): PE32 parser, WinCE `.pdata` reader,
  pure-Rust ARMv5TEJ/Thumb-1 decoders (structured operands +
  capstone-compatible mnemonics). Golden-checked against the Python formats layer on all
  151 ROM modules of the input image: PE/pdata field diff 0;
  mnemonic census over all .pdata bodies 3,129,263/3,129,886
  (99.9801%) identical to capstone, the remainder being
  literal-pool garbage decodes and VFP forms.
- Stage 2 (next): hot layers in profile order — trap-dispatch
  derive, dynamic-registration scan/transfer, transfer-read
  classify, stub/round30/dispatch-argc — each golden-compared
  before wiring.
- Stage 3a (`romimage.rs` + `b000ff.rs`): ROM image parsing —
  MBR, ECEC/ROMHDR location (incl. structural fallback), TOC,
  e32_rom/o32_rom module reconstruction to PE (`.cerom` shadows,
  CE3 BIN decompression, IAT directory), copy table, extensions,
  model-string scan, B000FF flattening, `parse_emmc`. Golden:
  byte-identical to the Python parser on the input image (151
  module PEs + 51 files, sha256-compared; also via a synthetic
  B000FF container with a gap). Parse ~55ms warm vs Python
  ~61-66ms (memcpy-bound either way).
- Stage 3b (`model.rs` + `stub_impl.rs`): inference result types
  (module -> export -> prototype/tier/evidence/source, extra fields
  preserved), dependency-free JSON, `parse_prototype` (7,553/7,553
  identical), and the stub->implementation adoption layer.
  Differential golden vs the Python layer on identical inputs:
  changes/held/summary/results exactly equal (109 changes on the
  reverted production input; 1,165 changes + 537 held on an
  all-low stress input). 4.3s vs Python 53.8s including trap/dyn
  derivation.
- Stage 3c (`round30.rs`): shared-trap wrapper-forward argc +
  zeroarg-twin propagation. Differential golden exact on three
  inputs (production-reverted: 17 wrapper changes; all-low: 97
  changes + 1,418 held; broken-twin: 7 zeroarg changes).
  4.3s vs Python ~53s including derivation.
- Stage 3d (`dispatch.rs`): dispatch-info-zero, forwarded-identity,
  vtable-slot arity (+ vtable detector), pseudo-zero correction.
  Differential golden exact on production-reverted and all-low
  inputs (changes 5/2/1/0 and held 58/10/17/1 on the former).
  Owncode map build 1.1s; four rules + two derivations ~8.8s vs
  Python ~57s.
- Stage 3e (`final_witness.rs`, ~7,500 lines): all 36
  final-witness measures (placeholder/stream/donor/sealed/pseudo
  consumption, tailcall alias transfer, GPA slot callsites,
  ensemble witness, stub variadic). Differential golden vs the
  Python rules on identical inputs (results + owncode map +
  pseudo-dynamic detail + ROM module bytes; callsites empty,
  ghidra map absent, owncode post-fields not yet supplied):
  changes/held/summary/results exactly equal per rule on the
  production-reverted input (657 changes reverted) and all-low
  stress input, and for the full 36-layer sequence run in order
  on the reverted input. Per-module disassembly / IAT / wide-string
  caches keep GPA+ensemble at 0.43s+0.32s in sequence (Python
  1.87s+11.64s); whole sequence 7.9s incl. owncode map build vs
  Python 34s wall. Golden outputs are generated once, saved, and
  reused; Python is not re-run for unchanged inputs.
- Stage 4a (`callsites.rs` + `module_scan.rs`): call-site scan
  (`_scan_callsites`/`_callsite_evidence`, tuple-window setup
  classification, argument-setup hints, IAT map) and the remaining
  per-module scan helpers (count-field getter scan/corroboration,
  alias-chain resolution, IAT thunk target). Differential golden
  on the 151 ROM modules (global VA map ROM-only): 97,352 call
  sites exactly equal, 4.5s vs Python 26.3s; count-field
  (46 returns_field / 3 corroborated), alias chains (7,311) and
  thunk targets diff 0, 1.26s vs Python 11.4s. This supplies the
  real callsites input final-witness previously ran without.
- Stage 4b (`analyze_module.rs` + `fat.rs` + `extras.rs`): the
  per-module analysis driver (P8 consumed-set and transfer-deref
  fixpoints, alias fixpoint, P6 sealing, P8/P8b pass-through,
  shared-callee unanimity, internal-callee/setup-tailcall with stub
  chains, jump-through targets, thunk map, PDB), a FAT12/16/32
  reader, and extra-module collection (ROM-file + NAND FAT PEs,
  shipped rule, global VA map). Differential golden: 151 ROM
  modules differ only in fingerprint/n_insns of 54 exports (known
  decoder-garbage class), all post-fields exact, 15.6s vs Python
  182.8s; 34 extras (4 record + 30 caller) exact diff 0 including
  65,984 call sites; 185 analyses / 163,336 sites in 35.1s.
- Later stages (inference core, pseudo-dynamic, generate/verify,
  CLI) are in: the Rust binary runs the full pipeline
  (`analyze`/`infer`/`generate`/`verify`/...) on the image alone.
  RetDec stays an internal subprocess; targeted decompilation
  runs in-process via the pure-Rust ghidra-decompiler crate
  (feature `ghidra-rust`, **on by default**), and the Java
  Ghidra full-mode derivation is removed -- the own-engine
  signature gate covers it (usable 7,498/7,498, no demotions vs
  the full-mode baseline; see
  `remeasure/push-clean/perf/ghidra-swap/report.md`, local only).
  The Python tree under `work/` remains as the reference
  implementation the Rust port was golden-checked against.

Build: `cargo build --release` in `wince-core/`. The default
build fetches ghidra-decompiler (Apache-2.0, see
`wince-core/NOTICE`) and its transitive dependencies from
crates.io at build time (or use a vendored copy); the binary
is ~19.1MB and needs no network or Java at run time.
`--no-default-features` builds offline with no external
dependencies, but the decompiler agreement lane is then inert.
Test: `cargo test --release`.
