//! wince-core: the Windows CE Firmware / ROM Analyzer.
//!
//! A single Rust crate (library + `wince-analyzer`/`wince-core`
//! binary) with no Python dependency: image formats (MBR, XIP
//! ROM, B000FF, FAT, IMGFS, PE32, WinCE .pdata), pure-Rust
//! ARM/Thumb decoders, the export-signature inference engine,
//! kit generation and verification, and the CLI. The engine was
//! originally developed in Python and ported module by module
//! with golden-checked identical semantics; comments naming the
//! Python original are provenance for that port.

pub mod anchors;
pub mod analyze_module;
pub mod format_string;
pub mod rtti;
pub mod loso;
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
pub mod fdf;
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
pub mod psl_labels;
pub mod reg_labels;
pub mod provider_contract;
pub mod s4_census;
pub mod label_census;
pub mod cfg_width;
pub mod decompiler;
pub mod infer_run;
pub mod naming;
pub mod provenance;
pub mod detect;
pub mod generate;
pub mod annotation;
pub mod verify;
pub mod pelink;
pub mod sha256;
pub mod xpress;
pub mod imgfs;
pub mod bootblob;
pub mod coverage;
pub mod cli;
pub mod sdapp;
