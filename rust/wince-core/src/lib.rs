//! wince-core: Rust migration stage 1 foundation for the Windows
//! CE Firmware / ROM Analyzer.
//!
//! Contains the PE32 parser, the WinCE .pdata reader and pure-Rust
//! ARMv5TEJ/Thumb-1 decoders, ported from the Python formats layer
//! with identical semantics and golden-checked against it on the
//! input image. Hot inference layers migrate onto this crate in
//! later stages; the final form is a single binary with no Python
//! dependency.

pub mod analyze_module;
pub mod infer;
pub mod joint;
pub mod layers_agree;
pub mod layers_internal;
pub mod layers_misc;
pub mod layers_qemu;
pub mod layers_rules;
pub mod layers_twin;
pub mod msvc_demangle;
pub mod arm;
pub mod b000ff;
pub mod callsites;
pub mod json;
pub mod model;
pub mod module_scan;
pub mod romimage;
pub mod round30;
pub mod dispatch;
pub mod final_witness;
pub mod dynreg;
pub mod extras;
pub mod fat;
pub mod opstr;
pub mod owncode;
pub mod scan;
pub mod stub_impl;
pub mod sha1;
pub mod pdata;
pub mod pe;
pub mod thumb;
pub mod transfer;
pub mod trap;
pub mod pseudo;
pub mod decompiler;
pub mod infer_run;
pub mod naming;
pub mod provenance;
pub mod detect;
pub mod generate;
pub mod verify;
pub mod pelink;
pub mod sha256;
pub mod xpress;
pub mod imgfs;
pub mod bootblob;
pub mod coverage;
pub mod cli;
pub mod sdapp;
