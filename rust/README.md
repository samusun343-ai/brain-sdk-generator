# Rust migration

Final form: a single Rust binary, no Python dependency. Migration
is staged; every stage keeps the golden invariants (usable
7,498/7,498, no demotions, prototype diff 0 in principle, verify
PASS, tests pass) before it replaces the Python path.

- Stage 1 (`wince-core`): PE32 parser, WinCE `.pdata` reader,
  pure-Rust ARMv5TEJ/Thumb-1 decoders (structured operands +
  capstone-compatible mnemonics). No external crates, builds
  offline. Golden-checked against the Python formats layer on all
  151 ROM modules of the input image: PE/pdata field diff 0;
  mnemonic census over all .pdata bodies 3,129,263/3,129,886
  (99.9801%) identical to capstone, the remainder being
  literal-pool garbage decodes and VFP forms.
- Stage 2 (next): hot layers in profile order — trap-dispatch
  derive, dynamic-registration scan/transfer, transfer-read
  classify, stub/round30/dispatch-argc — each golden-compared
  before wiring.
- Later: inference core, pseudo-dynamic, generate/verify, CLI;
  Ghidra/RetDec stay internal subprocesses until the
  ghidra-decompiler experiment decides otherwise (see
  `remeasure/push-clean/perf/rust-plan.md`, local only).

Build: `cargo build --release` in `wince-core/`.
Test: `cargo test --release`.
