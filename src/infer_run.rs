//! `run_inference` orchestrator: Rust port of
//! `extract/infer_run.py`. Layer order, progress messages, change
//! files and summary shape mirror the Python original.
//!
//! Evidence files are never bundled: every QEMU-evidence lane is
//! inert unless the caller passes an explicit path (the Python
//! tool's source-adjacent defaults are device-specific generated
//! output and are not shipped). With no evidence paths the run is
//! the evidence-free configuration: input is the eMMC image only,
//! RetDec/Ghidra run internally on bytes from the image.

use crate::analyze_module::analyze_module;
use crate::callsites::export_key;
use crate::decompiler::{candidate_modules, derive_ghidra_argc, derive_retdec_argc};
use crate::dispatch::OwncodeMap;
use crate::extras::{collect_extra_modules, global_va_map_and_ce_version, ExtraModule};
use crate::final_witness::{CallSite as FwCallSite, FwInputs};
use crate::infer::{
    analysis_json, apply_bool_arg_flow, apply_bool_forward_witness,
    apply_bool_return, apply_handle_arg_flow, apply_return_flow_typing,
    apply_pointer_types, apply_return_semantics, apply_string_types,
    apply_placeholder_twin_transfer, apply_stream_family_contract_gate,
    apply_twin_transfer_rule, evidence_of, stream_contract_argc,
    stream_family_members,
    farr, fi, fs, is_jumpthrough_stub, norm_type, obj, set_evidence,
};
use crate::layers_agree::{
    annotate_void_signatures, apply_callsite_consensus, apply_ghidra_agreement_rule,
    apply_ghidra_retdec_agreement_rule, apply_retdec_agreement_rule, MeasuredArgc, VetoSet,
};
use crate::layers_internal::{
    apply_internal_callee_argc_correction, apply_internal_callee_argc_correction_medium,
    apply_internal_callee_confirm_zero, apply_internal_callee_rule,
    apply_jumpthrough_forwarding, apply_setup_tailcall_rewrite,
};
use crate::layers_misc::{
    apply_alias_adjudication, apply_data_reclassification,
    apply_data_size_bounds, apply_proto_corrections,
    apply_tier_floor_corrections, apply_transfer_read_corrections, build_alias_groups,
    build_evidence_bundles, build_transfer_read_evidence, classify_data_exports, FlatRow,
};
use crate::layers_qemu::{
    apply_qemu_arity_guard, apply_qemu_arity_refutation, apply_qemu_measured_arity,
    apply_qemu_pass_to_results, apply_qemu_split_adjudication, apply_qemu_zeroarg,
    apply_slot_passthrough_to_results, apply_suspend_enum_to_results,
    build_qemu_arity_measured, build_qemu_data_verified, build_qemu_pass_verified,
};
use crate::layers_rules::{
    apply_forwarder_propagation_promotion, apply_measured_twin_promotion,
    apply_nand_consensus_promotion, build_qemu_unobserved_forwarder_targets,
    qemu_call_is_weak_all_zero, rename_layer_map_keys,
};
use crate::layers_twin::{
    apply_deref_guard, apply_m1_cap, apply_mangled_data_reclassification,
    apply_twin_agreement_promotion, apply_twin_body_ceiling,
    apply_twin_jumpthrough_adjudication_rule, apply_twin_owncode_agreement_rule,
    apply_family_reconcile, apply_twin_reconcile,
    apply_twin_type_transfer_rule, SectionInfo,
};
use crate::model::{parse_prototype, Json, Results};
use crate::msvc_demangle::{
    apply_demangle_adjudication, apply_demangle_rule, apply_wrapper_shift_demangle,
};
use crate::pe::parse_pe;
use crate::romimage::parse_emmc;
use crate::scan::OwnCode;
use crate::transfer::{classify_wrapper, Classifier, ImageSet};
use crate::trap::Mod;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct InferOptions {
    pub emmc_path: String,
    pub out_dir: String,
    pub cache_dir: Option<String>,
    pub limit_modules: usize,
    pub resolutions_path: Option<String>,
    pub qemu_pass_evidence: Option<String>,
    pub apply_qemu_pass: bool,
    pub dynamic_registration_evidence: Option<String>,
    pub apply_dynamic_registration: bool,
    pub apply_wrapper_forward_argc: bool,
    pub apply_zeroarg_twin: bool,
    pub retdec_argc_path: Option<String>,
    pub ghidra_argc_path: Option<String>,
    pub internal_retdec: bool,
    pub internal_ghidra: bool,
    pub qemu_arity_evidence: Option<String>,
    pub qemu_strong_proof_path: Option<String>,
    pub qemu_slot_passthrough_path: Option<String>,
    pub qemu_suspend_enum_path: Option<String>,
    pub qemu_split_adjudication_path: Option<String>,
    pub qemu_zeroarg_evidence: Option<String>,
    pub qemu_measured_arity_evidence: Option<String>,
    /// Leave-one-source-out ablation mask (see crate::loso).
    /// Empty (default) is the unmasked engine, unchanged.
    pub loso_mask: crate::loso::Mask,
}

impl InferOptions {
    pub fn new(emmc_path: &str, out_dir: &str) -> Self {
        InferOptions {
            emmc_path: emmc_path.to_string(),
            out_dir: out_dir.to_string(),
            cache_dir: None,
            limit_modules: 0,
            resolutions_path: None,
            qemu_pass_evidence: None,
            apply_qemu_pass: true,
            dynamic_registration_evidence: None,
            apply_dynamic_registration: true,
            apply_wrapper_forward_argc: true,
            apply_zeroarg_twin: true,
            retdec_argc_path: None,
            ghidra_argc_path: None,
            internal_retdec: true,
            internal_ghidra: true,
            qemu_arity_evidence: None,
            qemu_strong_proof_path: None,
            qemu_slot_passthrough_path: None,
            qemu_suspend_enum_path: None,
            qemu_split_adjudication_path: None,
            qemu_zeroarg_evidence: None,
            qemu_measured_arity_evidence: None,
            loso_mask: crate::loso::Mask::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Evidence document loading (explicit paths only; no bundled files)
// ---------------------------------------------------------------------------

pub enum LoadError {
    NotFound(String),
    Invalid(String),
}

impl LoadError {
    pub fn message(&self) -> &str {
        match self {
            LoadError::NotFound(m) | LoadError::Invalid(m) => m,
        }
    }
}

fn load_doc(path: Option<&str>, what: &str) -> Result<Json, LoadError> {
    let path = match path {
        Some(p) => p,
        None => {
            return Err(LoadError::NotFound(format!(
                "{what} evidence: no file given (evidence is not bundled)"
            )))
        }
    };
    let text = std::fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            LoadError::NotFound(format!("{what} evidence {path}: {e}"))
        } else {
            LoadError::Invalid(format!("{what} evidence {path}: {e}"))
        }
    })?;
    Json::parse(&text)
        .map_err(|e| LoadError::Invalid(format!("{what} evidence {path}: {e}")))
}

fn load_rows(
    path: Option<&str>,
    what: &str,
    format: &str,
    field: &str,
) -> Result<Vec<Json>, LoadError> {
    let doc = load_doc(path, what)?;
    if fs(&doc, "format") != Some(format) {
        return Err(LoadError::Invalid(format!(
            "{what} evidence {}: not a {format} document",
            path.unwrap_or("")
        )));
    }
    match doc.get(field).and_then(|v| v.as_arr()) {
        Some(rows) => Ok(rows.to_vec()),
        None => Err(LoadError::Invalid(format!(
            "{what} evidence {}: '{field}' is not a list",
            path.unwrap_or("")
        ))),
    }
}

fn load_qemu_pass_calls(path: Option<&str>) -> Result<Vec<Json>, LoadError> {
    load_rows(path, "qemu-pass", "qemu-pass-evidence/1", "rows")
}
fn load_strong_proof(path: Option<&str>) -> Result<Vec<Json>, LoadError> {
    load_rows(path, "strong-proof", "qemu-strong-proof/1", "entries")
}
fn load_qemu_arity_calls(path: Option<&str>) -> Result<Vec<Json>, LoadError> {
    load_rows(path, "qemu-arity", "qemu-arity-evidence/1", "rows")
}
fn load_slot_passthrough(path: Option<&str>) -> Result<Vec<Json>, LoadError> {
    load_rows(
        path,
        "slot-passthrough",
        "qemu-slot-passthrough-evidence/1",
        "entries",
    )
}
fn load_suspend_enum(path: Option<&str>) -> Result<Vec<Json>, LoadError> {
    load_rows(
        path,
        "suspend-enum",
        "qemu-suspend-enum-evidence/1",
        "entries",
    )
}
fn load_qemu_split(path: &str) -> Result<Vec<Json>, LoadError> {
    load_rows(
        Some(path),
        "split adjudication",
        "qemu-split-adjudication/1",
        "rows",
    )
}

fn load_resolutions(path: Option<&str>) -> BTreeMap<(String, String), Json> {
    let mut out = BTreeMap::new();
    let path = match path {
        Some(p) if !p.is_empty() => p,
        _ => return out,
    };
    let raw = match std::fs::read_to_string(path)
        .ok()
        .and_then(|t| Json::parse(&t).ok())
    {
        Some(v) => v,
        None => return out,
    };
    for (dll, names) in raw.fields() {
        for (name, rec) in names.fields() {
            if rec.get("resolution").map(|v| v.truthy()).unwrap_or(false) {
                out.insert((dll.to_lowercase(), name.clone()), rec.clone());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Json owncode -> OwnCode struct (inverse of infer::owncode_json)
// ---------------------------------------------------------------------------

fn j_i64(v: &Json, key: &str) -> Option<i64> {
    fi(v, key)
}
fn j_bool(v: &Json, key: &str) -> bool {
    v.get(key).map(|x| x.truthy()).unwrap_or(false)
}
fn j_opt_bool(v: &Json, key: &str) -> Option<bool> {
    v.get(key).and_then(|x| x.as_bool())
}
fn j_u8s(v: &Json, key: &str) -> Vec<u8> {
    farr(v, key)
        .iter()
        .filter_map(|x| x.as_i64())
        .map(|x| x as u8)
        .collect()
}
fn j_opt_u8s(v: &Json, key: &str) -> Option<Vec<u8>> {
    v.get(key).and_then(|x| x.as_arr()).map(|a| {
        a.iter()
            .filter_map(|x| x.as_i64())
            .map(|x| x as u8)
            .collect()
    })
}
fn j_i64s(v: &Json, key: &str) -> Vec<i64> {
    farr(v, key).iter().filter_map(|x| x.as_i64()).collect()
}
fn j_opt_i64s(v: &Json, key: &str) -> Option<Vec<i64>> {
    v.get(key)
        .and_then(|x| x.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
}
fn j_strs(v: &Json, key: &str) -> Vec<String> {
    farr(v, key)
        .iter()
        .filter_map(|x| x.as_str().map(|s| s.to_string()))
        .collect()
}
fn j_pair(v: &Json, key: &str) -> Option<(i64, i64)> {
    let a = v.get(key).and_then(|x| x.as_arr())?;
    Some((a.first()?.as_i64()?, a.get(1)?.as_i64()?))
}
fn j_call_u8(v: &Json, key: &str) -> Vec<(Option<i64>, Vec<u8>)> {
    farr(v, key)
        .iter()
        .filter_map(|pair| {
            let a = pair.as_arr()?;
            let target = a.first().and_then(|x| x.as_i64());
            let regs = a
                .get(1)
                .and_then(|x| x.as_arr())
                .map(|r| {
                    r.iter()
                        .filter_map(|x| x.as_i64())
                        .map(|x| x as u8)
                        .collect()
                })
                .unwrap_or_default();
            Some((target, regs))
        })
        .collect()
}

pub fn owncode_from_json(v: &Json) -> OwnCode {
    OwnCode {
        argc_reg: j_i64(v, "argc_reg"),
        argc_stack: j_i64(v, "argc_stack").unwrap_or(0),
        argc: j_i64(v, "argc"),
        is_thunk: j_bool(v, "is_thunk"),
        thunk_kind: fs(v, "thunk_kind").unwrap_or("").to_string(),
        returns_value: j_bool(v, "returns_value"),
        returns_boolish: j_bool(v, "returns_boolish"),
        returns_ptr: j_bool(v, "returns_ptr"),
        returns_arg0: j_bool(v, "returns_arg0"),
        saw_return: j_bool(v, "saw_return"),
        frame_bytes: j_i64(v, "frame_bytes").unwrap_or(0),
        n_insns: j_i64(v, "n_insns").unwrap_or(0) as usize,
        body_hash: fs(v, "body_hash").map(|s| s.to_string()),
        body_n_insns: j_i64(v, "body_n_insns").unwrap_or(0) as usize,
        body_hash2: fs(v, "body_hash2").map(|s| s.to_string()),
        body_n_insns2: j_i64(v, "body_n_insns2").unwrap_or(0) as usize,
        dispatch_code: j_pair(v, "dispatch_code").map(|(a, b)| [a, b]),
        arg_deref: j_u8s(v, "arg_deref"),
        arg_deref_subidx: j_u8s(v, "arg_deref_subidx"),
        arg_deref_detail: j_strs(v, "arg_deref_detail"),
        arg_deref_x_detail: j_strs(v, "arg_deref_x_detail"),
        arg_deref_derived_detail: j_strs(v, "arg_deref_derived_detail"),
        arg_deref_derived_rebase: j_strs(v, "arg_deref_derived_rebase"),
        arg_deref_loop_detail: j_strs(v, "arg_deref_loop_detail"),
        stack_ptr: j_i64s(v, "stack_ptr"),
        arg_arith: j_i64s(v, "arg_arith"),
        arg_call: j_i64s(v, "arg_call"),
        arg_test0: j_i64s(v, "arg_test0"),
        arg_arith_detail: j_strs(v, "arg_arith_detail"),
        arg_test0_ext: j_i64s(v, "arg_test0_ext"),
        arg_signed: j_i64s(v, "arg_signed"),
        arg_unsigned: j_i64s(v, "arg_unsigned"),
        stack_sources: j_strs(v, "stack_sources"),
        rbw_regs: j_u8s(v, "rbw_regs"),
        is_tailcall_alias: j_bool(v, "is_tailcall_alias"),
        alias_target_va: j_i64(v, "alias_target_va"),
        alias_target_key: fs(v, "alias_target_key").map(|s| s.to_string()),
        alias_argc: j_i64(v, "alias_argc"),
        alias_target_rva: j_i64(v, "alias_target_rva"),
        alias_argc_reg: j_i64(v, "alias_argc_reg"),
        alias_argc_stack: j_i64(v, "alias_argc_stack"),
        alias_target_rbw: j_opt_u8s(v, "alias_target_rbw"),
        alias_returns_value: j_opt_bool(v, "alias_returns_value"),
        alias_returns_boolish: j_opt_bool(v, "alias_returns_boolish"),
        alias_returns_ptr: j_opt_bool(v, "alias_returns_ptr"),
        alias_returns_arg0: j_opt_bool(v, "alias_returns_arg0"),
        alias_saw_return: j_opt_bool(v, "alias_saw_return"),
        alias_arg_deref: j_opt_u8s(v, "alias_arg_deref"),
        alias_stack_ptr: j_opt_i64s(v, "alias_stack_ptr"),
        is_stub: j_bool(v, "is_stub"),
        wrapper_shape: fs(v, "wrapper_shape").unwrap_or("").to_string(),
        sealed_zero: j_bool(v, "sealed_zero"),
        live_at_call: j_u8s(v, "live_at_call"),
        indirect_call_live: j_u8s(v, "indirect_call_live"),
        indirect_call_targets: farr(v, "indirect_call_targets")
            .iter()
            .filter_map(|t| {
                let a = t.as_arr()?;
                Some((
                    a.first().and_then(|x| x.as_i64()).map(|x| x as u8),
                    a.get(1).and_then(|x| x.as_i64()),
                    a.get(2).map(|x| x.truthy()).unwrap_or(false),
                ))
            })
            .collect(),
        indirect_call_target_origins: j_strs(v, "indirect_call_target_origins"),
        jumpthrough_call_live: j_u8s(v, "jumpthrough_call_live"),
        call_live: j_call_u8(v, "call_live"),
        call_const_regs: j_call_u8(v, "call_const_regs"),
        call_synth_addr_regs: j_call_u8(v, "call_synth_addr_regs"),
        call_arg_origin: farr(v, "call_arg_origin")
            .iter()
            .filter_map(|pair| {
                let a = pair.as_arr()?;
                let target = a.first().and_then(|x| x.as_i64());
                let origins = a
                    .get(1)
                    .and_then(|x| x.as_arr())
                    .map(|r| {
                        r.iter()
                            .map(|x| x.as_i64().map(|n| n as u8))
                            .collect()
                    })
                    .unwrap_or_default();
                Some((target, origins))
            })
            .collect(),
        call_synth_addr_bases: farr(v, "call_synth_addr_bases")
            .iter()
            .filter_map(|pair| {
                let a = pair.as_arr()?;
                let target = a.first().and_then(|x| x.as_i64());
                let bases = a
                    .get(1)
                    .and_then(|x| x.as_arr())
                    .map(|r| {
                        r.iter()
                            .filter_map(|b| {
                                let ba = b.as_arr()?;
                                Some((
                                    ba.first()?.as_i64()? as u8,
                                    ba.get(1)?.as_i64()?,
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Some((target, bases))
            })
            .collect(),
        call_stack_stores: farr(v, "call_stack_stores")
            .iter()
            .filter_map(|pair| {
                let a = pair.as_arr()?;
                let target = a.first().and_then(|x| x.as_i64());
                let stores = a
                    .get(1)
                    .and_then(|x| x.as_arr())
                    .map(|r| {
                        r.iter()
                            .filter_map(|s| {
                                let sa = s.as_arr()?;
                                Some((
                                    sa.first()?.as_i64()?,
                                    sa.get(1)?.as_str()?.to_string(),
                                    sa.get(2).and_then(|x| x.as_i64()),
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Some((target, stores))
            })
            .collect(),
        tail_b_target_va: j_i64(v, "tail_b_target_va"),
        tail_b_setup_const: j_u8s(v, "tail_b_setup_const"),
        tail_b_setup_written: j_u8s(v, "tail_b_setup_written"),
        call_targets: j_i64s(v, "call_targets"),
        unresolved_calls: j_i64(v, "unresolved_calls").unwrap_or(0),
        sealed_via_callee: j_bool(v, "sealed_via_callee"),
        marshal_shape: j_bool(v, "marshal_shape"),
        spill_addrtake_slots: j_u8s(v, "spill_addrtake_slots"),
        saw_tailcall: j_bool(v, "saw_tailcall"),
        internal_callee: v
            .get("internal_callee")
            .filter(|x| !matches!(x, Json::Null))
            .cloned(),
        jumpthrough_targets: farr(v, "jumpthrough_targets")
            .iter()
            .filter_map(|t| {
                let a = t.as_arr()?;
                Some((
                    a.first()?.as_i64()?,
                    a.get(1)?.as_str()?.to_string(),
                    a.get(2)?.as_str()?.to_string(),
                ))
            })
            .collect(),
        arg_deref_transfer: j_u8s(v, "arg_deref_transfer"),
        arg_deref_detail_transfer: j_strs(v, "arg_deref_detail_transfer"),
        return_kinds_detail: j_strs(v, "return_kinds_detail"),
        width_shape: j_strs(v, "width_shape"),
        cfg_width: j_strs(v, "cfg_width"),
        transfer_width: j_strs(v, "transfer_width"),
        call_edge_record: j_strs(v, "call_edge_record"),
        indirect_transfer: j_strs(v, "indirect_transfer"),
        call_edge_resolved: j_strs(v, "call_edge_resolved"),
        call_arg_origin_reason: j_strs(v, "call_arg_origin_reason"),
        call_arg_origin_ext: j_strs(v, "call_arg_origin_ext"),
        arg_deref_detail_transfer_ext: j_strs(
            v,
            "arg_deref_detail_transfer_ext",
        ),
        arg_atomic: j_strs(v, "arg_atomic"),
        arg_branch_cond: j_strs(v, "arg_branch_cond"),
        passthrough_argc: j_i64(v, "passthrough_argc"),
        passthrough_target_rva: j_i64(v, "passthrough_target_rva"),
        passthrough_forwarded: j_opt_u8s(v, "passthrough_forwarded"),
        passthrough_consumed: j_opt_u8s(v, "passthrough_consumed"),
        passthrough_calls: v.get("passthrough_calls").and_then(|x| x.as_arr()).map(|a| {
            a.iter()
                .filter_map(|pair| {
                    let pa = pair.as_arr()?;
                    let rva = pa.first()?.as_i64()?;
                    let regs = pa
                        .get(1)
                        .and_then(|x| x.as_arr())
                        .map(|r| {
                            r.iter()
                                .filter_map(|x| x.as_i64())
                                .map(|x| x as u8)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some((rva, regs))
                })
                .collect()
        }),
        passthrough_direct: j_opt_bool(v, "passthrough_direct"),
        passthrough_single_caller: j_opt_bool(v, "passthrough_single_caller"),
        passthrough_gapped_direct: j_opt_bool(v, "passthrough_gapped_direct"),
        passthrough_shared_unanimous: j_opt_bool(v, "passthrough_shared_unanimous"),
        passthrough_shared_k: j_i64(v, "passthrough_shared_k"),
        setup_tailcall: v
            .get("setup_tailcall")
            .filter(|x| !matches!(x, Json::Null))
            .cloned(),
        returns_field: j_pair(v, "returns_field"),
        returns_count_field: j_pair(v, "returns_count_field"),
    }
}

pub fn owncode_map_from_analyses(analyses: &[Json]) -> OwncodeMap {
    let mut map = OwncodeMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        if let Some(oc) = a.get("owncode") {
            for (key, own) in oc.fields() {
                map.insert((module.clone(), key.clone()), owncode_from_json(own));
            }
        }
    }
    map
}

pub fn fw_callsites_from_analyses(analyses: &[Json]) -> Vec<FwCallSite> {
    // Ordinal resolution for the format-variadic layer, through
    // the analyses' export tables in production order (later
    // modules overwrite), as in apply_width_types.
    let mut by_dll_ord: std::collections::BTreeMap<(String, i64), String> =
        std::collections::BTreeMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let (Some(ord), Some(key)) = (fi(e, "ordinal"), fs(e, "key")) {
                by_dll_ord.insert((module.clone(), ord), key.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for a in analyses {
        let caller = fs(a, "module").unwrap_or("").to_string();
        for cs in farr(a, "callsites") {
            let fields = |key: &str| -> Vec<(String, Json)> {
                cs.get(key)
                    .map(|v| v.fields().to_vec())
                    .unwrap_or_default()
            };
            let mut arg_format_literals = std::collections::BTreeMap::new();
            if let Some(lits) = cs.get("arg_format_literals") {
                for (pos, lit) in lits.fields() {
                    if let (Ok(pos), Some(arr)) =
                        (pos.parse::<i64>(), lit.as_arr())
                    {
                        let get = |i: usize| arr.get(i);
                        arg_format_literals.insert(
                            pos,
                            crate::callsites::FormatLiteral {
                                utf16: matches!(
                                    get(0),
                                    Some(Json::Bool(true))
                                ),
                                text: get(1)
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                route: get(2)
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                truncated: matches!(
                                    get(3),
                                    Some(Json::Bool(true))
                                ),
                                rva: get(4)
                                    .and_then(|v| v.as_i64())
                                    .unwrap_or(-1),
                            },
                        );
                    }
                }
            }
            out.push(FwCallSite {
                caller: caller.clone(),
                target_dll: fs(cs, "target_dll").unwrap_or("").to_string(),
                target_key: fs(cs, "target_key").unwrap_or("").to_string(),
                argc: fi(cs, "argc"),
                arg_strong: fields("arg_strong"),
                arg_consts: fields("arg_consts"),
                arg_types: fields("arg_types"),
                arg_format_literals,
                caller_rva: fi(cs, "caller_rva"),
                target_key_resolved: {
                    let dll =
                        fs(cs, "target_dll").unwrap_or("").to_lowercase();
                    let key = fs(cs, "target_key").unwrap_or("");
                    key.strip_prefix("Ordinal_")
                        .and_then(|n| n.parse::<i64>().ok())
                        .and_then(|n| by_dll_ord.get(&(dll, n)).cloned())
                        .unwrap_or_else(|| key.to_string())
                },
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// run_inference
// ---------------------------------------------------------------------------

const BASIC_TYPES: &[&str] = &[
    "void", "int", "char", "short", "long", "unsigned", "float", "double",
    "BYTE", "WORD", "DWORD", "UINT", "INT", "LONG", "ULONG", "BOOL",
    "HANDLE", "HMODULE", "HWND", "HDC", "HBITMAP", "HBRUSH", "HCURSOR",
    "HFONT", "HGDIOBJ", "HGLOBAL", "HICON", "HMENU", "HPEN", "HLOCAL",
    "HIMAGELIST", "HPROPSHEETPAGE", "HINTERNET", "HRESULT", "ATOM",
    "COLORREF", "DWORD_PTR", "FARPROC", "LPVOID", "LPCVOID", "LPSTR",
    "LPCSTR", "LPWSTR", "LPCWSTR", "LPBYTE", "LPWORD", "LPDWORD", "LPINT",
    "LPLONG", "LPUINT", "LPBOOL", "LPHANDLE", "LPARAM", "WPARAM",
    "LRESULT", "PVOID", "PSTR", "PCSTR", "PWSTR", "PCWSTR", "PDWORD",
    "PBYTE", "PLONG", "PULONG", "PUINT", "PHANDLE", "LPSECURITY_ATTRIBUTES",
    "LPOVERLAPPED", "LPSTARTUPINFOW", "LPPROCESS_INFORMATION",
    "LPWIN32_FIND_DATAW", "LPFILETIME", "LPBY_HANDLE_FILE_INFORMATION",
    "PULARGE_INTEGER", "LPTHREAD_START_ROUTINE", "LPITEMIDLIST",
    "INTERNET_STATUS_CALLBACK", "FILETIME", "SYSTEMTIME",
];


/// Final confidence recalibration: separate the usable contract
/// from display confidence.
///
/// During inference `sig_confidence` doubles as the promotion
/// floor: layers write "medium" when a signature becomes usable,
/// so the tier says little about evidence volume (most mediums
/// have no callsite agreement at all).  This step runs after
/// every adoption layer and rewrites each entry as:
///
/// - `sig_usable`: the contract flag, exactly the old
///   medium|high gate value.  Nothing downstream may gate on
///   display confidence again.
/// - `sig_confidence_gate`: the old tier, kept as provenance
///   (and as the duplicate-canonical ranking input, so header
///   canonical choices do not move).
/// - `sig_confidence`: display tier recalibrated from evidence
///   volume in the image-derived tags:
///   unknown source, stub-variadic (argc unconfirmed) or split
///   callsite argc -> low; >=5 agreeing callsites -> high;
///   >=1 agreeing callsite or owncode prologue/stack argc
///   evidence -> medium; otherwise low.  Data exports keep
///   their tier (size-bound evidence, not a signature).
///   One floor: a stream-family member filed at its contract
///   argc displays at least medium -- the family contract is
///   evidence of the same order as owncode argc evidence, and
///   without the floor contract-conforming rows displayed low
///   while contract-violating owncode rows displayed medium
///   (calibration inversion).  The floor never overrides the
///   unknown/variadic/split/data low cases above.
///
/// Prototypes and sources are untouched; returns change records
/// for entries whose display tier moved.
pub fn recalibrate_confidence(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
) -> Vec<Json> {
    recalibrate_confidence_masked(results, ce_version, &crate::loso::Mask::new())
}

/// As `recalibrate_confidence`, with the stream-contract
/// display floor disabled when the contract source is masked.
pub fn recalibrate_confidence_masked(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
    loso_mask: &crate::loso::Mask,
) -> Vec<Json> {
    let family_members = if crate::loso::masked(loso_mask, "contract") {
        std::collections::BTreeMap::new()
    } else {
        stream_family_members(results)
    };
    fn agree_count(ev: &[String]) -> i64 {
        let mut best = 0i64;
        for t in ev {
            if let Some(rest) = t.strip_prefix("callsites:") {
                if let Some(n) = rest.strip_suffix("-agree") {
                    if let Ok(n) = n.parse::<i64>() {
                        best = best.max(n);
                    }
                }
            }
        }
        best
    }
    fn has_split(ev: &[String]) -> bool {
        ev.iter().any(|t| {
            t.strip_prefix("callsites:")
                .and_then(|r| r.strip_suffix("-split"))
                .map(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .unwrap_or(false)
        })
    }
    let mut changes = Vec::new();
    for (module, mod_out) in results.fields_mut() {
        let module = module.clone();
        for (name, entry) in mod_out.fields_mut() {
            let gate = fs(entry, "sig_confidence").unwrap_or("none").to_string();
            let usable = matches!(gate.as_str(), "medium" | "high");
            let ev = evidence_of(entry);
            let (mut display, mut basis) = if fs(entry, "export_kind") == Some("data") {
                (gate.clone(), "data-export")
            } else if fs(entry, "sig_source") == Some("unknown") {
                ("low".to_string(), "unknown-source")
            } else if fs(entry, "prototype")
                .map(|p| p.contains("..."))
                .unwrap_or(false)
                && !ev
                    .iter()
                    .any(|t| t.starts_with("callsites:format-variadic-"))
            {
                // A format-proven variadic (P09) is not a stub:
                // its fixed part is confirmed, so it falls
                // through to the evidence-volume tiers below.
                ("low".to_string(), "stub-variadic-argc-unconfirmed")
            } else if has_split(&ev) {
                ("low".to_string(), "callsite-argc-split")
            } else if agree_count(&ev) >= 5 {
                ("high".to_string(), "callsites-agree>=5")
            } else if agree_count(&ev) >= 1 {
                ("medium".to_string(), "callsites-agree>=1")
            } else if ev.iter().any(|t| {
                t.starts_with("owncode:prologue-")
                    || t.starts_with("owncode:stack-")
            }) {
                ("medium".to_string(), "owncode-argc-evidence")
            } else {
                ("low".to_string(), "no-callsite-or-owncode-argc-evidence")
            };
            if display == "low"
                && basis == "no-callsite-or-owncode-argc-evidence"
            {
                if let Some(verb) =
                    family_members.get(&(module.clone(), name.clone()))
                {
                    let filed = fs(entry, "prototype").and_then(|p| {
                        parse_prototype(p.trim_end_matches(';'))
                            .2
                            .map(|v| v as i64)
                    });
                    if filed.is_some()
                        && filed
                            == stream_contract_argc(verb, ce_version)
                    {
                        display = "medium".to_string();
                        basis = "stream-family-contract-conforming";
                    }
                }
            }
            entry.set("sig_usable", Json::Bool(usable));
            entry.set("sig_confidence_gate", Json::Str(gate.clone()));
            entry.set("sig_confidence", Json::Str(display.clone()));
            if display != gate {
                changes.push(obj(vec![
                    ("module", Json::Str(module.clone())),
                    ("name", Json::Str(name.clone())),
                    ("gate_confidence", Json::Str(gate)),
                    ("display_confidence", Json::Str(display)),
                    ("sig_usable", Json::Bool(usable)),
                    ("basis", Json::str(basis)),
                ]));
            }
        }
    }
    changes
}

fn write_json(out_dir: &str, name: &str, value: &Json, sort_keys: bool) {
    let _ = std::fs::create_dir_all(out_dir);
    let text = value.to_pretty(sort_keys, sort_keys);
    let _ = std::fs::write(Path::new(out_dir).join(name), text);
}

fn write_changes(out_dir: &str, name: &str, changes: &[Json]) {
    write_json(out_dir, name, &Json::Arr(changes.to_vec()), false);
}

fn applied_changes(changes: &[Json]) -> Json {
    obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(changes.len() as i64)),
    ])
}

fn not_applied() -> Json {
    obj(vec![("applied", Json::Bool(false))])
}

fn merge_summary(base: &mut Json, extra: &Json, skip_applied: bool) {
    for (k, v) in extra.fields() {
        if skip_applied && k == "applied" {
            continue;
        }
        base.set(k, v.clone());
    }
}

fn sections_by_module(
    modules: &[(String, Vec<u8>)],
    progress: &mut dyn FnMut(&str),
    label: &str,
) -> HashMap<String, Vec<SectionInfo>> {
    let mut out: HashMap<String, Vec<SectionInfo>> = HashMap::new();
    for (name, pe_bytes) in modules {
        match parse_pe(pe_bytes) {
            Ok(pe) => {
                out.insert(
                    name.to_lowercase(),
                    pe.sections
                        .iter()
                        .map(|s| SectionInfo {
                            name: s.name.clone(),
                            start: s.virtual_address as i64,
                            end: s.virtual_address as i64
                                + s.raw_size.max(s.virtual_size) as i64,
                            executable: s.characteristics & 0x2000_0000 != 0,
                        })
                        .collect(),
                );
            }
            Err(e) => progress(&format!("{label}: skipping module {name}: {}", e.0)),
        }
    }
    out
}


/// Env-gated RSS trace (`WINCE_RSS_TRACE=1`): prints VmRSS/VmHWM
/// at pipeline stage boundaries so memory work is measured, not
/// guessed.  No output (and no /proc read) when unset.
pub fn rss_trace(label: &str) {
    if std::env::var_os("WINCE_RSS_TRACE").is_none() {
        return;
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = "?";
    let mut hwm = "?";
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            rss = v.trim();
        } else if let Some(v) = line.strip_prefix("VmHWM:") {
            hwm = v.trim();
        }
    }
    eprintln!("rss[{label}] VmRSS={rss} VmHWM={hwm}");
}

/// Return freed heap pages to the OS after dropping the large
/// intermediate structures (analyses / PE copies).  glibc keeps
/// freed arenas mapped otherwise, which inflates RSS alongside
/// subprocesses (RetDec/Ghidra) and risks OOM on small hosts.
pub fn rss_trim() {
    #[cfg(target_os = "linux")]
    unsafe {
        extern "C" {
            fn malloc_trim(pad: usize) -> i32;
        }
        malloc_trim(0);
    }
}

pub fn run_inference(
    opts: &InferOptions,
    progress: &mut dyn FnMut(&str),
) -> Result<(Json, Json), String> {
    rss_trace("start");
    let rom = parse_emmc(&opts.emmc_path, None)?;
    let mut modules: Vec<(String, Vec<u8>)> = rom
        .modules
        .iter()
        .map(|m| (m.name.clone(), m.pe.clone()))
        .collect();
    if opts.limit_modules > 0 {
        modules.truncate(opts.limit_modules);
    }
    let all_extras = collect_extra_modules(&opts.emmc_path, &rom);
    let extras: Vec<&ExtraModule> = all_extras
        .iter()
        .filter(|ex| ex.exports > 0 && ex.shipped)
        .collect();
    let caller_extras: Vec<&ExtraModule> = all_extras
        .iter()
        .filter(|ex| ex.exports == 0 && ex.shipped)
        .collect();
    // global VA map / CE version over the (possibly limited) ROM
    // modules plus shipped record extras.
    let (global_va_map, ce) = {
        let limited_rom = crate::romimage::RomImage {
            header: rom.header.clone(),
            load_base: rom.load_base,
            romhdr_offset: rom.romhdr_offset,
            modules: rom
                .modules
                .iter()
                .take(if opts.limit_modules > 0 {
                    opts.limit_modules
                } else {
                    rom.modules.len()
                })
                .cloned()
                .collect(),
            files: Vec::new(),
            copy_table: Vec::new(),
            extensions: Vec::new(),
            model: rom.model.clone(),
            container: rom.container.clone(),
            xip_file_offset: rom.xip_file_offset,
        };
        global_va_map_and_ce_version(&limited_rom, &all_extras)
    };
    // The ROM image (module PE copies + file table) is not used
    // again; modules/extras hold the bytes later stages need.
    drop(rom);
    let ce_version: Option<(i64, i64)> = ce.map(|(maj, min)| (maj as i64, min as i64));
    let resolutions = load_resolutions(opts.resolutions_path.as_deref());
    progress(&format!(
        "resolutions: {}; modules: {}",
        resolutions.len(),
        modules.len()
    ));
    // Analyses are a pure function of the module bytes and the
    // global VA map, so they can be released while the internal
    // decompilers run (the RetDec child alone peaks near its
    // 3GiB cap; retaining two Json copies of the analyses
    // alongside it OOM-killed cold-cache runs) and rebuilt
    // deterministically afterwards.  Values are unchanged:
    // same inputs, same order, same rename/strip applied.
    let build_analyses = |progress: &mut dyn FnMut(&str)| -> Vec<Json> {
        let mut analyses: Vec<Json> = Vec::new();
        let analyze_one = |name: &str, pe_bytes: &[u8]| -> Result<Json, String> {
            let a = analyze_module(name, pe_bytes, &global_va_map)?;
            Ok(analysis_json(&a))
        };
        let fallback_analysis = |name: &str, pe_bytes: &[u8]| -> Json {
            let exports = parse_pe(pe_bytes)
                .map(|pe| {
                    pe.exports
                        .iter()
                        .map(|e| {
                            obj(vec![
                                ("key", Json::str(&export_key(e))),
                                ("ordinal", Json::int(e.ordinal as i64)),
                                ("rva", Json::int(e.rva as i64)),
                                (
                                    "name",
                                    e.name
                                        .as_ref()
                                        .map(|n| Json::str(n))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "forwarder",
                                    e.forwarder
                                        .as_ref()
                                        .map(|f| Json::str(f))
                                        .unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect()
                })
                .unwrap_or_default();
            obj(vec![
                ("module", Json::str(&name.to_lowercase())),
                ("exports", Json::Arr(exports)),
                ("owncode", obj(vec![])),
                ("callsites", Json::Arr(vec![])),
                ("thunk_map", obj(vec![])),
                ("pdb", Json::Null),
                ("n_funcs", Json::int(0)),
            ])
        };
        for (i, (name, pe_bytes)) in modules.iter().enumerate() {
            if i % 10 == 0 || i == modules.len() - 1 {
                progress(&format!("module {}/{}: {}", i + 1, modules.len(), name));
            }
            match analyze_one(name, pe_bytes) {
                Ok(a) => analyses.push(a),
                Err(e) => {
                    progress(&format!(
                        "  WARNING {name}: analysis failed ({e:?}); exports marked unknown"
                    ));
                    analyses.push(fallback_analysis(name, pe_bytes));
                }
            }
        }
        for ex in &extras {
            progress(&format!("extra module: {} ({})", ex.name, ex.origin));
            match analyze_one(&ex.name, &ex.pe) {
                Ok(a) => analyses.push(a),
                Err(e) => {
                    progress(&format!(
                        "  WARNING {}: analysis failed ({e:?}); exports marked unknown",
                        ex.name
                    ));
                    analyses.push(fallback_analysis(&ex.name, &ex.pe));
                }
            }
        }
        for ex in &caller_extras {
            progress(&format!("caller module: {} ({})", ex.name, ex.origin));
            match analyze_one(&ex.name, &ex.pe) {
                Ok(a) => analyses.push(a),
                Err(e) => {
                    progress(&format!(
                        "  WARNING {}: analysis failed ({e:?}); call sites skipped",
                        ex.name
                    ));
                }
            }
        }
        analyses
    };
    let mut analyses = build_analyses(progress);
    rss_trace("analyses-built");
    // Single-copy analyses (cycle 78): the renamed (layer) and
    // unrenamed analyses differ only at the forwarder-rename
    // positions, so retain ONE copy plus a positional rename
    // patch and toggle it in place between the two states at
    // consumer-cluster boundaries below.  Each retained copy
    // was ~0.74GB of Json; the two states produced by toggling
    // are exactly the two copies previously held side by side
    // (unit-tested in infer::rename_patch_tests, and the full
    // pipeline output is diffed over all 7,553 declarations).
    // Default state is RENAMED; `apply_rename_patch(.., false)`
    // switches to unrenamed for the evidence/data clusters and
    // `apply_rename_patch(.., true)` switches back.
    let layer_rename_map = crate::infer::forwarder_rename_map(&analyses);
    let (mut rename_patch, renamed) =
        crate::infer::build_rename_patch(&analyses, &layer_rename_map);
    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, true);
    if std::env::var_os("WINCE_RSS_TRACE").is_some() {
        eprintln!(
            "rss[rename-patch] entries={} renamed={}",
            rename_patch.len(),
            renamed.len()
        );
    }
    // Leave-one-source-out ablation (crate::loso): capture the
    // held-out claims from the unstripped analyses, then remove
    // input-strip sources from the analyses so no
    // downstream consumer can see them.  Empty mask (default)
    // strips nothing and captures nothing.
    let loso_mask = &opts.loso_mask;
    let masked = |name: &str| crate::loso::masked(loso_mask, name);
    let loso_claims: Option<Json> = if loso_mask.is_empty() {
        None
    } else {
        Some(crate::loso::claims_from_analyses(&analyses))
    };
    if !loso_mask.is_empty() {
        progress(&format!(
            "loso: masking evidence source(s): {}",
            loso_mask.iter().cloned().collect::<Vec<_>>().join(",")
        ));
        crate::loso::strip_analyses(&mut analyses, loso_mask);
        rename_patch.retain_after_strip(masked("callsites"), masked("owncode"));
    }
    let (mut results, joint_stats) =
        crate::infer::infer_signatures_with_stats_prerenamed_masked(
            &analyses,
            &renamed,
            &resolutions,
            ce_version,
            loso_mask,
        );
    rss_trace("infer-signatures+layer-analyses");
    rss_trim();
    let cache_dir: Option<PathBuf> = opts.cache_dir.as_ref().map(PathBuf::from);
    let out_dir = opts.out_dir.as_str();

    // QEMU-pass veto set (evidence lane; inert without a file).
    let mut round9_veto: VetoSet = HashSet::new();
    let mut qemu_pass_argc: MeasuredArgc = HashMap::new();
    if opts.apply_qemu_pass {
        if let Ok(calls) = load_qemu_pass_calls(opts.qemu_pass_evidence.as_deref()) {
            let verified = build_qemu_pass_verified(&calls, &results);
            round9_veto = build_qemu_unobserved_forwarder_targets(&results, &verified);
            for (k, v) in &verified {
                let has_call = v.get("has_call").map(|x| x.truthy()).unwrap_or(false);
                let arg_kinds: Vec<String> = farr(v, "arg_kinds")
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect();
                if has_call && !qemu_call_is_weak_all_zero(&arg_kinds) {
                    if let Some(argc) = fi(v, "argc") {
                        qemu_pass_argc.insert(k.clone(), argc);
                    }
                }
            }
        }
    }

    // Module PE lookup for internal decompiler derivation.
    let mut module_pes: Vec<(String, (String, Vec<u8>))> = Vec::new();
    let mut module_pes_seen: HashSet<String> = HashSet::new();
    for (name, pe_bytes) in &modules {
        if module_pes_seen.insert(name.to_lowercase()) {
            module_pes.push((name.to_lowercase(), (name.clone(), pe_bytes.clone())));
        }
    }
    for ex in &extras {
        if module_pes_seen.insert(ex.name.to_lowercase()) {
            module_pes.push((ex.name.to_lowercase(), (ex.name.clone(), ex.pe.clone())));
        }
        let base = ex
            .name
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(&ex.name)
            .to_string();
        if module_pes_seen.insert(base.to_lowercase()) {
            module_pes.push((base.to_lowercase(), (base, ex.pe.clone())));
        }
    }
    let module_pes_map: HashMap<String, (String, Vec<u8>)> =
        module_pes.into_iter().collect();

    let derive_internal = |tool: &str,
                           cand: &std::collections::BTreeSet<String>,
                           results: &Json,
                           progress: &mut dyn FnMut(&str)|
     -> (Option<Json>, Json) {
        let mods: Vec<(String, Vec<u8>)> = cand
            .iter()
            .filter_map(|c| module_pes_map.get(c).cloned())
            .collect();
        let (amap, mut dsummary) = if tool == "retdec" {
            let mut select_names: HashMap<String, Vec<String>> = HashMap::new();
            for (module, records) in results.fields() {
                let names: Vec<String> = records
                    .fields()
                    .iter()
                    .filter(|(_, e)| {
                        matches!(fs(e, "sig_confidence"), Some("low") | Some("none"))
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                if !names.is_empty() {
                    select_names.insert(module.to_lowercase(), names);
                }
            }
            derive_retdec_argc(&mods, cache_dir.as_deref(), &select_names, progress)
        } else {
            derive_ghidra_argc(&mods, cache_dir.as_deref(), progress)
        };
        // Return derivation arenas to the OS before the next
        // phase: in-process ghidra derivation grows the heap by
        // >1GiB on a cold cache and glibc otherwise keeps those
        // pages mapped alongside the RetDec child (whose own
        // peak is near its 3GiB cap).
        rss_trim();
        dsummary.set("candidates", Json::int(cand.len() as i64));
        if !dsummary.get("applied").map(|v| v.truthy()).unwrap_or(false) {
            return (None, dsummary);
        }
        (
            Some(rename_layer_map_keys(&amap, &layer_rename_map)),
            dsummary,
        )
    };

    // Candidate sets are computed from the pre-agreement results
    // and layer analyses (exactly as derivation consumed them
    // before); then the analyses copy is released for the
    // duration of internal derivation and rebuilt afterwards.
    // Derivation conditions (tool binary, memory cap, timeout,
    // selective name set, engine version) are untouched.
    // Mirrors the branch below: a masked file path falls through
    // to internal derivation when enabled (and not itself masked,
    // which the same mask guarantees cannot both hold).
    let derive_ghidra_internal = opts.internal_ghidra && !masked("ghidra");
    let derive_retdec_internal =
        opts.retdec_argc_path.is_none() && opts.internal_retdec && !masked("retdec");
    let ghidra_cand = if derive_ghidra_internal {
        candidate_modules(&results, &analyses, "ghidra")
    } else {
        std::collections::BTreeSet::new()
    };
    let retdec_cand = if derive_retdec_internal {
        candidate_modules(&results, &analyses, "retdec")
    } else {
        std::collections::BTreeSet::new()
    };
    let release_analyses = derive_ghidra_internal || derive_retdec_internal;
    if release_analyses {
        drop(std::mem::take(&mut analyses));
        rss_trim();
        rss_trace("pre-decompiler-released");
    }

    let mut ghidra_internal_summary: Option<Json> = None;
    let mut ghidra_argc_preload: Option<Json> = None;
    if let Some(path) = opts
        .ghidra_argc_path
        .as_ref()
        .filter(|_| !masked("ghidra"))
    {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let doc = Json::parse(&text).map_err(|e| e.to_string())?;
        ghidra_argc_preload = Some(rename_layer_map_keys(&doc, &layer_rename_map));
    } else if opts.internal_ghidra && !masked("ghidra") {
        let (amap, dsummary) = derive_internal("ghidra", &ghidra_cand, &results, progress);
        ghidra_argc_preload = amap;
        ghidra_internal_summary = Some(dsummary);
    }

    let mut measured_argc: MeasuredArgc = HashMap::new();
    match load_qemu_arity_calls(opts.qemu_arity_evidence.as_deref()) {
        Ok(calls) => {
            measured_argc = build_qemu_arity_measured(&calls, &results);
        }
        Err(LoadError::NotFound(m)) => {
            if opts.qemu_arity_evidence.is_some() {
                return Err(m);
            }
        }
        Err(LoadError::Invalid(m)) => return Err(m),
    }

    let mut retdec_summary = not_applied();
    let mut retdec_changes: Vec<Json> = Vec::new();
    let mut retdec_internal_summary: Option<Json> = None;
    let mut retdec_argc: Option<Json> = None;
    if opts.retdec_argc_path.is_none() && opts.internal_retdec && !masked("retdec") {
        let (amap, dsummary) = derive_internal("retdec", &retdec_cand, &results, progress);
        if !dsummary.get("applied").map(|v| v.truthy()).unwrap_or(false) {
            retdec_summary = dsummary.clone();
        }
        retdec_argc = amap;
        retdec_internal_summary = Some(dsummary);
    }
    if let Some(path) = opts
        .retdec_argc_path
        .as_ref()
        .filter(|_| !masked("retdec"))
    {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let doc = Json::parse(&text).map_err(|e| e.to_string())?;
        retdec_argc = Some(rename_layer_map_keys(&doc, &layer_rename_map));
    }
    if release_analyses {
        // Deterministic rebuild of the released analyses (same
        // builder, same rename, same LOSO strip as the first
        // build); agreement layers below consume them as before.
        analyses = build_analyses(&mut |_| {});
        let (patch, _) = crate::infer::build_rename_patch(&analyses, &layer_rename_map);
        rename_patch = patch;
        crate::infer::apply_rename_patch(&mut analyses, &rename_patch, true);
        if !loso_mask.is_empty() {
            crate::loso::strip_analyses(&mut analyses, loso_mask);
            rename_patch.retain_after_strip(masked("callsites"), masked("owncode"));
        }
        rss_trace("analyses-rebuilt");
    }
    if let Some(retdec_map) = &retdec_argc {
        retdec_changes = apply_retdec_agreement_rule(
            &mut results,
            &analyses,
            retdec_map,
            ghidra_argc_preload.as_ref(),
            Some(&measured_argc),
            &round9_veto,
        );
        retdec_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("changes", Json::int(retdec_changes.len() as i64)),
            (
                "file",
                opts.retdec_argc_path
                    .as_ref()
                    .map(|p| Json::str(p))
                    .unwrap_or(Json::Null),
            ),
        ]);
        if let Some(internal) = &retdec_internal_summary {
            merge_summary(&mut retdec_summary, internal, true);
        }
        let n_exports: usize = retdec_map
            .fields()
            .iter()
            .map(|(_, v)| v.fields().len())
            .sum();
        progress(&format!(
            "retdec: {} promotions ({} exports with retdec argc)",
            retdec_changes.len(),
            n_exports
        ));
    }

    let mut ghidra_summary = not_applied();
    let mut ghidra_changes: Vec<Json> = Vec::new();
    if let Some(internal) = &ghidra_internal_summary {
        if !internal.get("applied").map(|v| v.truthy()).unwrap_or(false) {
            ghidra_summary = internal.clone();
        }
    }
    let mut ghidra_argc: Option<Json> = None;
    if let Some(preload) = ghidra_argc_preload {
        ghidra_changes = apply_ghidra_agreement_rule(
            &mut results,
            &analyses,
            &preload,
            "V1",
            Some(&measured_argc),
            &round9_veto,
        );
        ghidra_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("changes", Json::int(ghidra_changes.len() as i64)),
            (
                "file",
                opts.ghidra_argc_path
                    .as_ref()
                    .map(|p| Json::str(p))
                    .unwrap_or(Json::Null),
            ),
        ]);
        if let Some(internal) = &ghidra_internal_summary {
            merge_summary(&mut ghidra_summary, internal, true);
        }
        let n_exports: usize = preload.fields().iter().map(|(_, v)| v.fields().len()).sum();
        progress(&format!(
            "ghidra: {} promotions ({} exports with ghidra (a) argc)",
            ghidra_changes.len(),
            n_exports
        ));
        ghidra_argc = Some(preload);
    }

    rss_trace("decompiler-done");
    let mut layer_agreement_summary = not_applied();
    let mut layer_agreement_changes: Vec<Json> = Vec::new();
    if let (Some(retdec_map), Some(ghidra_map)) = (&retdec_argc, &ghidra_argc) {
        layer_agreement_changes = apply_ghidra_retdec_agreement_rule(
            &mut results,
            &analyses,
            ghidra_map,
            retdec_map,
            Some(&measured_argc),
            &round9_veto,
        );
        layer_agreement_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("changes", Json::int(layer_agreement_changes.len() as i64)),
            (
                "ghidra_file",
                opts.ghidra_argc_path
                    .as_ref()
                    .map(|p| Json::str(p))
                    .unwrap_or(Json::Null),
            ),
            (
                "retdec_file",
                opts.retdec_argc_path
                    .as_ref()
                    .map(|p| Json::str(p))
                    .unwrap_or(Json::Null),
            ),
            (
                "source",
                Json::str(
                    if opts.retdec_argc_path.is_none() && opts.ghidra_argc_path.is_none() {
                        "internal-execution"
                    } else {
                        "file"
                    },
                ),
            ),
        ]);
        progress(&format!(
            "layer-agreement: {} new proposals",
            layer_agreement_changes.len()
        ));
    }

    drop(module_pes_map);
    rss_trim();
    rss_trace("layer-agreement-done");
    let mut void_sig_summary = not_applied();
    let mut void_sig_changes: Vec<Json> = Vec::new();
    if let Some(ghidra_map) = &ghidra_argc {
        void_sig_changes = annotate_void_signatures(&mut results, ghidra_map);
        void_sig_summary = applied_changes(&void_sig_changes);
        progress(&format!(
            "void-sig: {} annotations",
            void_sig_changes.len()
        ));
    }

    let mut qemu_pass_summary = not_applied();
    let mut qemu_pass_changes: Vec<Json> = Vec::new();
    if opts.apply_qemu_pass && opts.qemu_pass_evidence.is_none() {
        qemu_pass_summary = obj(vec![
            ("applied", Json::Bool(false)),
            ("reason", Json::str("no-evidence-file")),
            ("evidence_path", Json::str("")),
            ("rows", Json::int(0)),
            ("verified_entries", Json::int(0)),
            ("changes", Json::int(0)),
        ]);
        progress("qemu-pass: 0 promotions (0 verified entries from 0 evidence rows)");
    } else if opts.apply_qemu_pass {
        let calls = load_qemu_pass_calls(opts.qemu_pass_evidence.as_deref())
            .map_err(|e| e.message().to_string())?;
        let strong_entries = opts
            .qemu_strong_proof_path
            .as_deref()
            .and_then(|p| load_strong_proof(Some(p)).ok());
        let strong = strong_entries.as_ref().map(|entries| {
            (
                entries.as_slice(),
                opts.qemu_strong_proof_path.as_deref().unwrap_or(""),
            )
        });
        let (changes, summary) = apply_qemu_pass_to_results(
            &mut results,
            &calls,
            opts.qemu_pass_evidence.as_deref().unwrap_or(""),
            strong,
        );
        qemu_pass_changes = changes;
        qemu_pass_summary = summary;
        progress(&format!(
            "qemu-pass: {} promotions ({} verified entries from {} evidence rows)",
            qemu_pass_summary.get("changes").and_then(|v| v.as_i64()).unwrap_or(0),
            qemu_pass_summary
                .get("verified_entries")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            qemu_pass_summary.get("rows").and_then(|v| v.as_i64()).unwrap_or(0)
        ));
    } else if opts.qemu_pass_evidence.is_some() || opts.qemu_strong_proof_path.is_some() {
        return Err(
            "run_inference: --qemu-pass-evidence / --qemu-strong-proof given with the QEMU-pass promotion disabled -- drop one of them"
                .to_string(),
        );
    }

    // twin-transfer-2 / placeholder / slot / suspend / arity guard
    let jt_exclude = |analyses: &[Json]| -> BTreeSet<(String, String)> {
        let mut set = BTreeSet::new();
        for a in analyses {
            let module = fs(a, "module").unwrap_or("").to_string();
            if let Some(oc) = a.get("owncode") {
                for (key, own) in oc.fields() {
                    if is_jumpthrough_stub(Some(own)) {
                        set.insert((module.clone(), key.clone()));
                    }
                }
            }
        }
        set
    };
    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, false); // -> unrenamed
    let jt_set = jt_exclude(&analyses);
    let jt_guarded = jt_set
        .iter()
        .filter(|(m, k)| {
            results
                .get(m)
                .and_then(|mod_out| mod_out.get(k))
                .and_then(|e| fs(e, "sig_confidence"))
                == Some("none")
        })
        .count();
    let twin_transfer_2_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_twin_transfer_rule(
            &mut results,
            Some(&jt_set),
            Some("round22:twin-transfer-post-qemu"),
            None,
        )
    };
    let twin_transfer_2_summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(twin_transfer_2_changes.len() as i64)),
        ("jumpthrough_guarded", Json::int(jt_guarded as i64)),
    ]);
    progress(&format!(
        "twin-transfer-2: {} transfers",
        twin_transfer_2_changes.len()
    ));
    write_changes(out_dir, "twin-transfer-2-changes.json", &twin_transfer_2_changes);

    let placeholder_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_placeholder_twin_transfer(&mut results)
    };
    let placeholder_summary = applied_changes(&placeholder_changes);
    let _ = &placeholder_summary;
    progress(&format!(
        "placeholder-twin-transfer: {} transfers",
        placeholder_changes.len()
    ));
    write_changes(
        out_dir,
        "placeholder-twin-transfer-changes.json",
        &placeholder_changes,
    );

    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, true); // -> renamed
    let mut slot_passthrough_summary = not_applied();
    let mut slot_passthrough_changes: Vec<Json> = Vec::new();
    match load_slot_passthrough(opts.qemu_slot_passthrough_path.as_deref()) {
        Ok(entries) => {
            slot_passthrough_changes =
                apply_slot_passthrough_to_results(&mut results, &analyses, &entries);
            slot_passthrough_summary = obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(slot_passthrough_changes.len() as i64)),
                ("entries", Json::int(entries.len() as i64)),
            ]);
            progress(&format!(
                "slot-passthrough: {} corrections",
                slot_passthrough_changes.len()
            ));
        }
        Err(LoadError::NotFound(_)) => {
            if opts.qemu_slot_passthrough_path.is_some() {
                return Err("slot-passthrough evidence file not found".to_string());
            }
            slot_passthrough_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str("no-slot-passthrough-file")),
            ]);
        }
        Err(LoadError::Invalid(m)) => {
            progress(&format!("slot-passthrough: pass failed ({m})"));
            slot_passthrough_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(&m)),
            ]);
        }
    }

    let mut suspend_enum_summary = not_applied();
    let mut suspend_enum_changes: Vec<Json> = Vec::new();
    let mut suspend_enum_skipped: Vec<Json> = Vec::new();
    match load_suspend_enum(opts.qemu_suspend_enum_path.as_deref()) {
        Ok(entries) => {
            let (changes, skipped) = apply_suspend_enum_to_results(&mut results, &entries);
            suspend_enum_changes = changes;
            suspend_enum_skipped = skipped;
            let mut by_reason: Vec<(String, i64)> = Vec::new();
            for s in &suspend_enum_skipped {
                let reason = fs(s, "reason").unwrap_or("?").to_string();
                match by_reason.iter_mut().find(|(r, _)| *r == reason) {
                    Some((_, c)) => *c += 1,
                    None => by_reason.push((reason, 1)),
                }
            }
            suspend_enum_summary = obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(suspend_enum_changes.len() as i64)),
                ("entries", Json::int(entries.len() as i64)),
                ("skipped", Json::int(suspend_enum_skipped.len() as i64)),
                (
                    "skipped_by_reason",
                    Json::Obj(
                        by_reason
                            .into_iter()
                            .map(|(r, c)| (r, Json::int(c)))
                            .collect(),
                    ),
                ),
            ]);
            progress(&format!(
                "suspend-enum: {} promotions",
                suspend_enum_changes.len()
            ));
        }
        Err(LoadError::NotFound(_)) => {
            if opts.qemu_suspend_enum_path.is_some() {
                return Err("suspend-enum evidence file not found".to_string());
            }
            suspend_enum_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str("no-suspend-enum-file")),
            ]);
        }
        Err(LoadError::Invalid(m)) => {
            progress(&format!("suspend-enum: pass failed ({m})"));
            suspend_enum_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(&m)),
            ]);
        }
    }

    let (qemu_arity_changes, qemu_arity_summary) =
        match &opts.qemu_arity_evidence {
            None => (
                Vec::new(),
                obj(vec![
                    ("applied", Json::Bool(false)),
                    ("reason", Json::str("no-evidence-file")),
                    ("evidence_path", Json::str("")),
                    ("rows", Json::int(0)),
                    ("measured_entries", Json::int(0)),
                    ("capacity_entries", Json::int(0)),
                    ("changes", Json::int(0)),
                ]),
            ),
            Some(path) => match load_qemu_arity_calls(Some(path)) {
                Ok(calls) => apply_qemu_arity_guard(&mut results, &calls, path),
                Err(e) => (
                    Vec::new(),
                    obj(vec![
                        ("applied", Json::Bool(false)),
                        ("reason", Json::str(&e.message())),
                    ]),
                ),
            },
        };
    if qemu_arity_summary
        .get("changes")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        != 0
    {
        progress(&format!(
            "qemu-arity: {} demotions ({} measured entries from {} evidence rows)",
            qemu_arity_summary.get("changes").and_then(|v| v.as_i64()).unwrap_or(0),
            qemu_arity_summary
                .get("measured_entries")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            qemu_arity_summary.get("rows").and_then(|v| v.as_i64()).unwrap_or(0)
        ));
    }

    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, false); // -> unrenamed
    rss_trace("late-pre-proto-correct");
    // proto-correct / transfer-read
    let mut proto_correct_summary = not_applied();
    let mut proto_correct_changes: Vec<Json> = Vec::new();
    if let Some(ghidra_map) = &ghidra_argc {
        let qemu_rows =
            load_qemu_pass_calls(opts.qemu_pass_evidence.as_deref()).unwrap_or_default();
        let evidence = build_evidence_bundles(&results, &analyses, ghidra_map, &qemu_rows);
        let (changes, stats) = apply_proto_corrections(&mut results, &evidence);
        proto_correct_changes = changes;
        proto_correct_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("changes", Json::int(proto_correct_changes.len() as i64)),
            (
                "by_rule",
                stats.get("by_rule").cloned().unwrap_or(obj(vec![])),
            ),
        ]);
        progress(&format!(
            "proto-correct: {} prototype corrections ({})",
            proto_correct_changes.len(),
            stats
                .get("by_rule")
                .map(|v| v.to_compact())
                .unwrap_or_default()
        ));
    }

    let mut transfer_read_summary = not_applied();
    let mut transfer_read_changes: Vec<Json> = Vec::new();
    {
        let tr_images = ImageSet::build(
            modules.clone(),
            all_extras
                .iter()
                .map(|ex| (ex.name.clone(), ex.pe.clone()))
                .collect(),
        );
        let qemu_rows =
            load_qemu_pass_calls(opts.qemu_pass_evidence.as_deref()).unwrap_or_default();
        let tr_evidence = build_transfer_read_evidence(&results, &analyses, &qemu_rows);
        let mut classifier = Classifier::new(&tr_images);
        let mut verdicts: HashMap<(String, String), HashMap<String, String>> =
            HashMap::new();
        for ((module, name), ev) in &tr_evidence {
            let rva = match ev.export_rva {
                Some(r) => r,
                None => continue,
            };
            let (v, _r) = classify_wrapper(
                &tr_images,
                &mut classifier,
                &module.to_lowercase(),
                rva,
            );
            verdicts.insert((module.to_lowercase(), name.clone()), v);
        }
        let (changes, stats, _blocked) = if masked("owncode") {
            (Vec::new(), obj(vec![]), Vec::new())
        } else {
            apply_transfer_read_corrections(&mut results, &tr_evidence, &verdicts)
        };
        transfer_read_changes = changes;
        transfer_read_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("changes", Json::int(transfer_read_changes.len() as i64)),
            (
                "by_rule",
                stats.get("by_rule").cloned().unwrap_or(obj(vec![])),
            ),
            (
                "candidates",
                stats.get("candidates").cloned().unwrap_or(Json::int(0)),
            ),
            (
                "blocked",
                stats.get("blocked").cloned().unwrap_or(Json::int(0)),
            ),
        ]);
        progress(&format!(
            "transfer-read: {} prototype corrections ({})",
            transfer_read_changes.len(),
            stats
                .get("by_rule")
                .map(|v| v.to_compact())
                .unwrap_or_default()
        ));
    }

    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, true); // -> renamed
    // round9 fixpoint
    let mut round9_fixpoint_summary = not_applied();
    let mut round9_fixpoint_changes: Vec<Json> = Vec::new();
    if retdec_argc.is_some() || ghidra_argc.is_some() {
        let mut rounds = 0;
        for _ in 0..10 {
            let mut round_changes: Vec<Json> = Vec::new();
            if let Some(retdec_map) = &retdec_argc {
                round_changes.extend(apply_retdec_agreement_rule(
                    &mut results,
                    &analyses,
                    retdec_map,
                    ghidra_argc.as_ref(),
                    Some(&measured_argc),
                    &round9_veto,
                ));
            }
            if let Some(ghidra_map) = &ghidra_argc {
                round_changes.extend(apply_ghidra_agreement_rule(
                    &mut results,
                    &analyses,
                    ghidra_map,
                    "V1",
                    Some(&measured_argc),
                    &round9_veto,
                ));
            }
            if !masked("twin") {
                round_changes.extend(apply_forwarder_propagation_promotion(
                    &mut results,
                    &analyses,
                    &round9_veto,
                    &HashSet::new(),
                ));
            }
            rounds += 1;
            let n = round_changes.len();
            round9_fixpoint_changes.extend(round_changes);
            if n == 0 {
                break;
            }
        }
        round9_fixpoint_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("changes", Json::int(round9_fixpoint_changes.len() as i64)),
            ("rounds", Json::int(rounds)),
        ]);
        progress(&format!(
            "round9-fixpoint: {} promotions ({} rounds)",
            round9_fixpoint_changes.len(),
            rounds
        ));
    }

    // data-export reclassification
    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, false); // -> unrenamed
    rss_trace("late-post-transfer-read");
    let mut qemu_data_summary = not_applied();
    let mut data_report = obj(vec![]);
    {
        let mut flat_rows: Vec<FlatRow> = Vec::new();
        for a in &analyses {
            for e in farr(a, "exports") {
                if !matches!(e.get("forwarder"), None | Some(Json::Null)) {
                    continue;
                }
                flat_rows.push(FlatRow {
                    module: fs(a, "module").unwrap_or("").to_string(),
                    name: fs(e, "key").unwrap_or("").to_string(),
                    ordinal: fi(e, "ordinal").unwrap_or(0),
                    rva: fi(e, "rva").unwrap_or(0),
                });
            }
        }
        let sections = sections_by_module(&modules, progress, "data-export");
        let (section_data, held) =
            classify_data_exports(&flat_rows, &sections, &modules);
        data_report = obj(vec![
            ("section_data", Json::Arr(section_data.clone())),
            ("unmapped", Json::Arr(held.clone())),
        ]);
        let (reclassified, missing) =
            apply_data_reclassification(&mut results, &section_data);
        let data_calls =
            load_qemu_pass_calls(opts.qemu_pass_evidence.as_deref()).unwrap_or_default();
        let mut data_verified_len = 0usize;
        if !data_calls.is_empty() {
            let data_verified = build_qemu_data_verified(&data_calls, &results);
            data_verified_len = data_verified.len();
            for (module, base) in data_verified.keys() {
                if let Some(rec) = results
                    .get_mut(module)
                    .and_then(|m| m.get_mut(base))
                {
                    if fs(rec, "export_kind") != Some("data") {
                        continue;
                    }
                    let mut ev = evidence_of(rec);
                    for tag in ["v5:source:engine:qemu-data", "round9:qemu-data"] {
                        if !ev.iter().any(|t| t == tag) {
                            ev.push(tag.to_string());
                        }
                    }
                    set_evidence(rec, ev);
                }
            }
        }
        qemu_data_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("reclassified", Json::int(reclassified.len() as i64)),
            ("reclass_missing", Json::int(missing.len() as i64)),
            ("qemu_confirmed", Json::int(data_verified_len as i64)),
            (
                "qemu_observed_rows",
                Json::int(
                    data_calls
                        .iter()
                        .filter(|r| r.get("is_data").map(|v| v.truthy()).unwrap_or(false))
                        .count() as i64,
                ),
            ),
            (
                "section_only",
                Json::int((section_data.len() as i64 - data_verified_len as i64).max(0)),
            ),
            ("unmapped_held", Json::int(held.len() as i64)),
        ]);
    }

    // round10
    let mut round10_summaries = obj(vec![]);
    {
        let nand_changes = if masked("twin") {
            Vec::new()
        } else {
            apply_nand_consensus_promotion(
                &mut results,
                &HashSet::new(),
                ghidra_argc.as_ref(),
            )
        };
        round10_summaries.set("nand_consensus", applied_changes(&nand_changes));
        progress(&format!(
            "round10-nand: {} promotions",
            nand_changes.len()
        ));
        let demangle_changes = if masked("demangle") {
            Vec::new()
        } else {
            apply_demangle_rule(&mut results)
        };
        round10_summaries.set("msvc_demangle", applied_changes(&demangle_changes));
        progress(&format!(
            "round10-demangle: {} promotions",
            demangle_changes.len()
        ));
        let m1_changes = apply_m1_cap(&mut results, &analyses);
        round10_summaries.set("m1_cap", applied_changes(&m1_changes));
        progress(&format!("round10-m1: {} caps", m1_changes.len()));
        let arity_calls_r10 =
            load_qemu_pass_calls(opts.qemu_pass_evidence.as_deref()).unwrap_or_default();
        let (lane_changes, lane_held) =
            apply_qemu_arity_refutation(&mut results, &arity_calls_r10);
        round10_summaries.set(
            "qemu_arity_refutation",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(lane_changes.len() as i64)),
                ("held", Json::int(lane_held.len() as i64)),
            ]),
        );
        progress(&format!(
            "round10-qemu-arity: {} corrections, {} held",
            lane_changes.len(),
            lane_held.len()
        ));
        let alias_report = if masked("twin") {
            obj(vec![])
        } else {
            apply_alias_adjudication(&mut results, &build_alias_groups(&analyses))
        };
        let alias_changes: i64 = alias_report
            .get("verdicts")
            .and_then(|v| v.as_arr())
            .map(|verdicts| {
                verdicts
                    .iter()
                    .map(|v| {
                        v.get("changes")
                            .and_then(|c| c.as_arr())
                            .map(|c| c.len() as i64)
                            .unwrap_or(0)
                    })
                    .sum()
            })
            .unwrap_or(0);
        round10_summaries.set(
            "alias",
            obj(vec![
                ("applied", Json::Bool(true)),
                (
                    "reconciled",
                    alias_report.get("reconciled").cloned().unwrap_or(Json::int(0)),
                ),
                (
                    "held",
                    alias_report.get("held").cloned().unwrap_or(Json::int(0)),
                ),
                (
                    "agree",
                    alias_report.get("agree").cloned().unwrap_or(Json::int(0)),
                ),
                ("changes", Json::int(alias_changes)),
            ]),
        );
        progress(&format!(
            "round10-alias: {} reconciled, {} held, {} agree",
            alias_report.get("reconciled").and_then(|v| v.as_i64()).unwrap_or(0),
            alias_report.get("held").and_then(|v| v.as_i64()).unwrap_or(0),
            alias_report.get("agree").and_then(|v| v.as_i64()).unwrap_or(0)
        ));
        let deref_changes = apply_deref_guard(&mut results, &analyses);
        round10_summaries.set("deref_guard", applied_changes(&deref_changes));
        progress(&format!(
            "round10-deref: {} restores",
            deref_changes.len()
        ));
        write_changes(out_dir, "round10-nand-changes.json", &nand_changes);
        write_changes(out_dir, "round10-demangle-changes.json", &demangle_changes);
        write_changes(out_dir, "round10-m1-changes.json", &m1_changes);
        write_json(
            out_dir,
            "round10-qemu-arity-changes.json",
            &obj(vec![
                ("changes", Json::Arr(lane_changes)),
                ("held", Json::Arr(lane_held)),
            ]),
            false,
        );
        write_json(out_dir, "round10-alias-changes.json", &alias_report, false);
        write_changes(out_dir, "round10-deref-changes.json", &deref_changes);
    }

    rss_trace("late-pre-round11");
    // round11
    let mut round11_summaries = obj(vec![]);
    {
        let (twin_changes, twin_held) = if masked("twin") {
            (Vec::new(), Vec::new())
        } else {
            apply_twin_agreement_promotion(&mut results, &analyses)
        };
        round11_summaries.set(
            "twin_agreement",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(twin_changes.len() as i64)),
                ("held", Json::int(twin_held.len() as i64)),
            ]),
        );
        progress(&format!(
            "round11-twin: {} promotions, {} held",
            twin_changes.len(),
            twin_held.len()
        ));
        write_json(
            out_dir,
            "round11-twin-agreement-changes.json",
            &obj(vec![
                ("changes", Json::Arr(twin_changes)),
                ("held", Json::Arr(twin_held)),
            ]),
            false,
        );
    }

    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, true); // -> renamed
    // round12 (run twice: before/after twin-owncode)
    let run_round12 = |results: &mut Json,
                       suffix: &str,
                       label: &str,
                       progress: &mut dyn FnMut(&str)|
     -> Json {
        let mut summaries = obj(vec![]);
        let ic_changes = apply_internal_callee_rule(
            results,
            &analyses,
            Some(&measured_argc),
            &round9_veto,
        );
        rss_trace(&format!("r12{suffix}-after-ic"));
        let cz_changes = apply_internal_callee_confirm_zero(
            results,
            &analyses,
            ghidra_argc.as_ref(),
            Some(&measured_argc),
            &round9_veto,
        );
        // Setup-tailcall constituents: own-body setup record +
        // ghidra agreement (both body evidence; not caller
        // evidence despite the tag name).  Explicit gate
        // (cycle 69, W4); forwarder copies are twin transfer
        // and are suppressed under a twin mask.
        rss_trace(&format!("r12{suffix}-after-cz"));
        let st_changes = if masked("owncode") || masked("ghidra") {
            Vec::new()
        } else {
            apply_setup_tailcall_rewrite(
                results,
                &analyses,
                ghidra_argc.as_ref(),
                retdec_argc.as_ref(),
                Some(&measured_argc),
                &round9_veto,
                !masked("twin"),
            )
        };
        rss_trace(&format!("r12{suffix}-after-st"));
        let prop_changes = if masked("twin") {
            Vec::new()
        } else {
            apply_forwarder_propagation_promotion(
                results,
                &analyses,
                &round9_veto,
                &HashSet::new(),
            )
        };
        rss_trace(&format!("r12{suffix}-after-prop"));
        let argc_correct_changes = apply_internal_callee_argc_correction(
            results,
            &analyses,
            ghidra_argc.as_ref(),
            retdec_argc.as_ref(),
            Some(&measured_argc),
            &round9_veto,
        );
        rss_trace(&format!("r12{suffix}-after-argc-correct"));
        let argc_correct_med_changes = apply_internal_callee_argc_correction_medium(
            results,
            &analyses,
            ghidra_argc.as_ref(),
            retdec_argc.as_ref(),
            Some(&measured_argc),
            Some(&qemu_pass_argc),
            &round9_veto,
        );
        rss_trace(&format!("r12{suffix}-after-argc-correct-med"));
        summaries.set("internal_callee", applied_changes(&ic_changes));
        summaries.set(
            "internal_callee_confirm_zero",
            applied_changes(&cz_changes),
        );
        summaries.set("setup_tailcall", applied_changes(&st_changes));
        summaries.set("forwarder_propagation", applied_changes(&prop_changes));
        summaries.set(
            "internal_callee_argc_correct",
            applied_changes(&argc_correct_changes),
        );
        summaries.set(
            "internal_callee_argc_correct_medium",
            applied_changes(&argc_correct_med_changes),
        );
        let jt_changes = if masked("twin") {
            Vec::new()
        } else {
            apply_jumpthrough_forwarding(
                results,
                &analyses,
                Some(&measured_argc),
                &round9_veto,
            )
        };
        summaries.set("jumpthrough_forwarding", applied_changes(&jt_changes));
        rss_trace(&format!("r12{suffix}-after-jt"));
        progress(&format!(
            "{label}-internal-callee: {} promotions",
            ic_changes.len()
        ));
        progress(&format!(
            "{label}-internal-callee-confirm-zero: {} promotions",
            cz_changes.len()
        ));
        progress(&format!(
            "{label}-setup-tailcall: {} rewrites",
            st_changes.len()
        ));
        progress(&format!(
            "{label}-propagation: {} promotions",
            prop_changes.len()
        ));
        progress(&format!(
            "{label}-internal-callee-argc-correct: {} corrections",
            argc_correct_changes.len()
        ));
        progress(&format!(
            "{label}-internal-callee-argc-correct-medium: {} corrections",
            argc_correct_med_changes.len()
        ));
        progress(&format!(
            "{label}-jumpthrough-forwarding: {} rewrites",
            jt_changes.len()
        ));
        let wrap = |changes: Vec<Json>| obj(vec![("changes", Json::Arr(changes))]);
        write_json(
            out_dir,
            &format!("round12{suffix}-internal-callee-changes.json"),
            &wrap(ic_changes),
            false,
        );
        write_json(
            out_dir,
            &format!("round12{suffix}-internal-callee-confirm-zero-changes.json"),
            &wrap(cz_changes),
            false,
        );
        write_json(
            out_dir,
            &format!("round12{suffix}-setup-tailcall-changes.json"),
            &wrap(st_changes),
            false,
        );
        write_json(
            out_dir,
            &format!("round12{suffix}-internal-callee-argc-correct-changes.json"),
            &wrap(argc_correct_changes),
            false,
        );
        write_json(
            out_dir,
            &format!("round12{suffix}-internal-callee-argc-correct-medium-changes.json"),
            &wrap(argc_correct_med_changes),
            false,
        );
        write_json(
            out_dir,
            &format!("round12{suffix}-jumpthrough-forwarding-changes.json"),
            &wrap(jt_changes),
            false,
        );
        summaries
    };
    rss_trace("late-pre-round12");
    let round12_summaries = run_round12(&mut results, "", "round12", progress);

    let r12_left: BTreeSet<(String, String)> = jt_set
        .iter()
        .filter(|(m, k)| {
            results
                .get(m)
                .and_then(|mod_out| mod_out.get(k))
                .and_then(|e| fs(e, "sig_confidence"))
                == Some("none")
        })
        .cloned()
        .collect();
    let r12_recovery_changes = if !r12_left.is_empty() && !masked("twin") {
        apply_twin_transfer_rule(
            &mut results,
            None,
            Some("round23:r12-recovery"),
            Some(&r12_left),
        )
    } else {
        Vec::new()
    };
    let r12_recovery_summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(r12_recovery_changes.len() as i64)),
        ("candidates", Json::int(r12_left.len() as i64)),
        ("guarded_total", Json::int(jt_set.len() as i64)),
    ]);
    progress(&format!(
        "r12-recovery: {} transfers ({} guarded still none)",
        r12_recovery_changes.len(),
        r12_left.len()
    ));
    write_changes(out_dir, "r12-recovery-changes.json", &r12_recovery_changes);
    rss_trace("late-post-r12-recovery");

    let rule_e_n: i64 = results
        .fields()
        .iter()
        .flat_map(|(_, mod_out)| mod_out.fields().iter())
        .flat_map(|(_, e)| evidence_of(e))
        .filter(|t| t.starts_with("round23:rule-e-"))
        .count() as i64;
    let rule_e_summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(rule_e_n)),
    ]);

    rss_trace("late-pre-tier-floor");
    let mut tier_floor_summary = not_applied();
    let mut tier_floor_changes: Vec<Json> = Vec::new();
    {
        let corrections: Vec<Json> = transfer_read_changes
            .iter()
            .chain(proto_correct_changes.iter())
            .cloned()
            .collect();
        let (changes, _held, stats) = apply_tier_floor_corrections(
            &mut results,
            &analyses,
            &corrections,
            retdec_argc.as_ref(),
            ghidra_argc.as_ref(),
            Some(&measured_argc),
        );
        tier_floor_changes = changes;
        tier_floor_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("changes", Json::int(tier_floor_changes.len() as i64)),
            (
                "candidates",
                stats.get("candidates").cloned().unwrap_or(Json::int(0)),
            ),
            ("held", stats.get("held").cloned().unwrap_or(Json::int(0))),
        ]);
        progress(&format!(
            "tier-floor: {} promotions",
            tier_floor_changes.len()
        ));
        write_changes(out_dir, "tier-floor-changes.json", &tier_floor_changes);
    }

    let mut qemu_split_summary = not_applied();
    let mut qemu_split_changes: Vec<Json> = Vec::new();
    match &opts.qemu_split_adjudication_path {
        None => {
            qemu_split_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str("no-split-adjudication-file")),
            ]);
        }
        Some(path) => match load_qemu_split(path) {
            Ok(rows) => {
                let (changes, stats) =
                    apply_qemu_split_adjudication(&mut results, &rows, &analyses);
                qemu_split_changes = changes;
                qemu_split_summary = obj(vec![
                    ("applied", Json::Bool(true)),
                    ("changes", Json::int(qemu_split_changes.len() as i64)),
                    (
                        "candidates",
                        stats.get("candidates").cloned().unwrap_or(Json::int(0)),
                    ),
                    ("held", stats.get("held").cloned().unwrap_or(Json::int(0))),
                ]);
                progress(&format!(
                    "qemu-split: {} promotions",
                    qemu_split_changes.len()
                ));
                write_changes(out_dir, "qemu-split-changes.json", &qemu_split_changes);
            }
            Err(LoadError::NotFound(m)) => return Err(m),
            Err(LoadError::Invalid(m)) => {
                progress(&format!("qemu-split: pass failed ({m})"));
                qemu_split_summary = obj(vec![
                    ("applied", Json::Bool(false)),
                    ("reason", Json::str(&m)),
                ]);
            }
        },
    }

    rss_trace("late-pre-twin-layers");
    let twin_owncode_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_twin_owncode_agreement_rule(&mut results, &analyses)
    };
    let twin_owncode_summary = applied_changes(&twin_owncode_changes);
    progress(&format!(
        "round22-twin-owncode: {} promotions",
        twin_owncode_changes.len()
    ));
    write_changes(
        out_dir,
        "round22-twin-owncode-agreement-changes.json",
        &twin_owncode_changes,
    );

    let round12_rerun_summaries =
        run_round12(&mut results, "-rerun", "round12-rerun", progress);

    let twin_type_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_twin_type_transfer_rule(&mut results, &analyses)
    };
    let twin_type_summary = applied_changes(&twin_type_changes);
    progress(&format!(
        "round22-twin-type: {} transfers",
        twin_type_changes.len()
    ));
    write_changes(
        out_dir,
        "round22-twin-type-transfer-changes.json",
        &twin_type_changes,
    );

    let twin_jumpthrough_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_twin_jumpthrough_adjudication_rule(&mut results, &analyses)
    };
    let twin_jumpthrough_summary = applied_changes(&twin_jumpthrough_changes);
    progress(&format!(
        "round23-twin-jumpthrough: {} promotions",
        twin_jumpthrough_changes.len()
    ));
    write_changes(
        out_dir,
        "round23-twin-jumpthrough-changes.json",
        &twin_jumpthrough_changes,
    );

    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, false); // -> unrenamed
    let twin_ceiling_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_twin_body_ceiling(&mut results, &analyses)
    };
    let twin_ceiling_summary = applied_changes(&twin_ceiling_changes);
    progress(&format!(
        "round24-twin-ceiling: {} caps",
        twin_ceiling_changes.len()
    ));
    let r24_sections = sections_by_module(&modules, progress, "round24-mangled-data");
    let mangled_data_changes = if masked("demangle") {
        Vec::new()
    } else {
        apply_mangled_data_reclassification(&mut results, &analyses, &r24_sections)
    };
    let mangled_data_summary = applied_changes(&mangled_data_changes);
    progress(&format!(
        "round24-mangled-data: {} reclassified",
        mangled_data_changes.len()
    ));
    write_changes(
        out_dir,
        "round24-twin-ceiling-changes.json",
        &twin_ceiling_changes,
    );
    write_changes(
        out_dir,
        "round24-mangled-data-changes.json",
        &mangled_data_changes,
    );
    // Data-export size upper bounds (next-export distance)
    // and vtable exact sizes, now that both data classes
    // (section and mangled) are marked.
    let data_size_changes =
        apply_data_size_bounds(&mut results, &analyses, &modules);
    progress(&format!(
        "data-size-bounds: {} data exports bounded",
        data_size_changes.len()
    ));
    write_changes(
        out_dir,
        "data-size-bounds-changes.json",
        &data_size_changes,
    );

    // ROM module Mods shared by trap/dynreg/dispatch/round30/stub/fw.
    rss_trace("late-pre-rom-mods");
    let rom_mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(name, pe_bytes)| Mod::new(name.clone(), pe_bytes.clone()))
        .collect();
    let trap_drv = crate::trap::derive_from_mods(&rom_mods);

    let (trap_dispatch_changes, trap_dispatch_held, trap_dispatch_summary) =
        if masked("contract") || masked("owncode") {
            (Vec::new(), Vec::new(), not_applied())
        } else {
            crate::trap::apply_trap_dispatch_derived(&mut results, &rom_mods, &trap_drv)
        };
    progress(&format!(
        "round27-trap-dispatch: {} adoptions",
        trap_dispatch_changes.len()
    ));
    write_changes(
        out_dir,
        "round27-trap-dispatch-changes.json",
        &trap_dispatch_changes,
    );
    write_changes(
        out_dir,
        "round27-trap-dispatch-held.json",
        &trap_dispatch_held,
    );

    let (dynamic_registration_changes, dynamic_registration_held, dynamic_registration_summary) =
        if masked("contract") || masked("owncode") {
            (Vec::new(), Vec::new(), not_applied())
        } else if opts.apply_dynamic_registration {
            match &opts.dynamic_registration_evidence {
                Some(path) => {
                    let doc = load_doc(Some(path), "dynamic-registration")
                        .map_err(|e| e.message().to_string())?;
                    match crate::dynreg::load_dynamic_registration_evidence(&doc) {
                        Ok(apply_doc) => crate::dynreg::apply_dynamic_registration(
                            &mut results,
                            &rom_mods,
                            &trap_drv,
                            &apply_doc,
                            "evidence-file",
                        ),
                        Err(e) => (
                            Vec::new(),
                            vec![obj(vec![(
                                "reason",
                                Json::str(&format!(
                                    "dynamic-registration derivation failed: {e}"
                                )),
                            )])],
                            obj(vec![
                                ("applied", Json::Bool(false)),
                                (
                                    "reason",
                                    Json::str(&format!(
                                        "dynamic-registration derivation failed: {e}"
                                    )),
                                ),
                            ]),
                        ),
                    }
                }
                None => {
                    let doc =
                        crate::dynreg::derive_dynamic_registration(&rom_mods, &trap_drv);
                    let apply_doc = crate::dynreg::dyn_doc_to_apply_doc(&doc);
                    crate::dynreg::apply_dynamic_registration(
                        &mut results,
                        &rom_mods,
                        &trap_drv,
                        &apply_doc,
                        "internal-derivation",
                    )
                }
            }
        } else {
            let doc = crate::dynreg::derive_dynamic_registration(&rom_mods, &trap_drv);
            let apply_doc = crate::dynreg::dyn_doc_to_apply_doc(&doc);
            crate::dynreg::apply_dynamic_registration(
                &mut results,
                &rom_mods,
                &trap_drv,
                &apply_doc,
                "internal-derivation",
            )
        };
    progress(&format!(
        "round28-dynamic-registration: {} adoptions",
        dynamic_registration_changes.len()
    ));
    write_changes(
        out_dir,
        "round28-dynamic-registration-changes.json",
        &dynamic_registration_changes,
    );
    write_changes(
        out_dir,
        "round28-dynamic-registration-held.json",
        &dynamic_registration_held,
    );

    let mut qemu_pass_2_summary = not_applied();
    if opts.apply_qemu_pass {
        if opts.qemu_pass_evidence.is_none() {
            qemu_pass_2_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str("no-evidence-file")),
                ("evidence_path", Json::str("")),
                ("rows", Json::int(0)),
                ("verified_entries", Json::int(0)),
                ("changes", Json::int(0)),
            ]);
        } else {
            let calls = load_qemu_pass_calls(opts.qemu_pass_evidence.as_deref())
                .map_err(|e| e.message().to_string())?;
            let strong_entries = opts
                .qemu_strong_proof_path
                .as_deref()
                .and_then(|p| load_strong_proof(Some(p)).ok());
            let strong = strong_entries.as_ref().map(|entries| {
                (
                    entries.as_slice(),
                    opts.qemu_strong_proof_path.as_deref().unwrap_or(""),
                )
            });
            let (changes, summary) = apply_qemu_pass_to_results(
                &mut results,
                &calls,
                opts.qemu_pass_evidence.as_deref().unwrap_or(""),
                strong,
            );
            progress(&format!(
                "qemu-pass-2: {} promotions ({} verified entries)",
                summary.get("changes").and_then(|v| v.as_i64()).unwrap_or(0),
                summary
                    .get("verified_entries")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
            ));
            write_changes(out_dir, "qemu-pass-2-changes.json", &changes);
            qemu_pass_2_summary = summary;
        }
    } else {
        qemu_pass_2_summary = obj(vec![
            ("applied", Json::Bool(false)),
            ("reason", Json::str("qemu-pass-disabled")),
        ]);
    }

    rss_trace("late-post-dynreg");
    let jt_set_3 = jt_exclude(&analyses);
    let jt_guarded_3 = jt_set_3
        .iter()
        .filter(|(m, k)| {
            results
                .get(m)
                .and_then(|mod_out| mod_out.get(k))
                .and_then(|e| fs(e, "sig_confidence"))
                == Some("none")
        })
        .count();
    let twin_transfer_3_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_twin_transfer_rule(
            &mut results,
            Some(&jt_set_3),
            Some("round26:twin-transfer-post-qemu-2"),
            None,
        )
    };
    let twin_transfer_3_summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(twin_transfer_3_changes.len() as i64)),
        ("jumpthrough_guarded", Json::int(jt_guarded_3 as i64)),
    ]);
    progress(&format!(
        "twin-transfer-3: {} transfers",
        twin_transfer_3_changes.len()
    ));
    write_changes(out_dir, "twin-transfer-3-changes.json", &twin_transfer_3_changes);

    let measured_twin_late_changes = match &opts.qemu_pass_evidence {
        Some(path) if Path::new(path).exists() => {
            let calls = load_qemu_pass_calls(Some(path))
                .map_err(|e| e.message().to_string())?;
            let verified = build_qemu_pass_verified(&calls, &results);
            if masked("twin") {
                Vec::new()
            } else {
                apply_measured_twin_promotion(&mut results, &verified, &HashSet::new())
            }
        }
        _ => Vec::new(),
    };
    let measured_twin_late_summary = applied_changes(&measured_twin_late_changes);
    progress(&format!(
        "round24-measured-twin-late: {} promotions",
        measured_twin_late_changes.len()
    ));
    write_changes(
        out_dir,
        "round24-measured-twin-late-changes.json",
        &measured_twin_late_changes,
    );

    let mut qemu_zeroarg_summary = not_applied();
    match load_doc(opts.qemu_zeroarg_evidence.as_deref(), "qemu-zeroarg") {
        Ok(doc) => {
            let changes = apply_qemu_zeroarg(&mut results, &doc);
            qemu_zeroarg_summary = applied_changes(&changes);
            progress(&format!(
                "round24-qemu-zeroarg: {} certified",
                changes.len()
            ));
            write_changes(out_dir, "round24-qemu-zeroarg-changes.json", &changes);
        }
        Err(e) => {
            qemu_zeroarg_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(e.message())),
            ]);
            progress(&format!(
                "round24: qemu-zeroarg pass failed ({})",
                e.message()
            ));
        }
    }

    rss_trace("late-pre-cxx-demangle");
    let cxx_demangle_changes = if masked("demangle") {
        Vec::new()
    } else {
        apply_demangle_adjudication(&mut results)
    };
    let cxx_demangle_summary = applied_changes(&cxx_demangle_changes);
    progress(&format!(
        "round25-cxx-demangle: {} adjudicated",
        cxx_demangle_changes.len()
    ));
    write_changes(
        out_dir,
        "round25-cxx-demangle-changes.json",
        &cxx_demangle_changes,
    );

    let wrapper_shift_changes = if masked("demangle") {
        Vec::new()
    } else {
        apply_wrapper_shift_demangle(&mut results, &analyses)
    };
    let wrapper_shift_summary = applied_changes(&wrapper_shift_changes);
    progress(&format!(
        "round26-wrapper-shift: {} adjudicated",
        wrapper_shift_changes.len()
    ));
    write_changes(
        out_dir,
        "round26-wrapper-shift-changes.json",
        &wrapper_shift_changes,
    );

    let mut measured_arity_summary = not_applied();
    match load_doc(
        opts.qemu_measured_arity_evidence.as_deref(),
        "qemu-measured-arity",
    ) {
        Ok(doc) => {
            let (changes, held) = apply_qemu_measured_arity(&mut results, &analyses, &doc);
            measured_arity_summary = obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(changes.len() as i64)),
                ("held", Json::int(held.len() as i64)),
            ]);
            progress(&format!(
                "round26-measured-arity: {} certified, {} held",
                changes.len(),
                held.len()
            ));
            write_json(
                out_dir,
                "round26-measured-arity-changes.json",
                &obj(vec![
                    ("changes", Json::Arr(changes)),
                    ("held", Json::Arr(held)),
                ]),
                false,
            );
        }
        Err(e) => {
            measured_arity_summary = obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(e.message())),
            ]);
            progress(&format!(
                "round26: measured-arity pass failed ({})",
                e.message()
            ));
        }
    }

    rss_trace("late-pre-dispatch");
    // dispatch / round30 / stub operate on the Results type.
    let owncode_map_analyses = owncode_map_from_analyses(&analyses);
    crate::infer::apply_rename_patch(&mut analyses, &rename_patch, true); // -> renamed
    let mut results_typed = Results::from_json(&results);
    let (mut dispatch_argc_changes, mut dispatch_argc_held, dispatch_argc_summary) =
        if masked("contract") || masked("owncode") {
            (Vec::new(), Vec::new(), not_applied())
        } else {
            crate::dispatch::apply_dispatch_info_zero(&mut results_typed, &rom_mods)
        };
    // Forwarded-identity constituents are trap dispatch table
    // (contract) + wrapper/impl body (owncode) + same-name donor
    // types (twin); gate on all three like the sibling dispatch
    // layers (cycle 69, W4: twin-only gating leaked through a
    // contract mask).
    let (fwd_changes, fwd_held, dispatch_forwarded_summary) =
        if masked("contract") || masked("owncode") || masked("twin") {
            (Vec::new(), Vec::new(), not_applied())
        } else {
            crate::dispatch::apply_forwarded_identity(
                &mut results_typed,
                &owncode_map_analyses,
                &rom_mods,
            )
        };
    dispatch_argc_changes.extend(fwd_changes);
    dispatch_argc_held.extend(fwd_held);
    let (vt_changes, vt_held, dispatch_vtable_summary) =
        if masked("contract") || masked("owncode") {
            (Vec::new(), Vec::new(), not_applied())
        } else {
            crate::dispatch::apply_vtable_slot_arity(
                &mut results_typed,
                &owncode_map_analyses,
                &rom_mods,
            )
        };
    dispatch_argc_changes.extend(vt_changes);
    dispatch_argc_held.extend(vt_held);
    progress(&format!(
        "dispatch-argc: {} corrections, {} held",
        dispatch_argc_changes.len(),
        dispatch_argc_held.len()
    ));
    write_changes(out_dir, "dispatch-argc-changes.json", &dispatch_argc_changes);
    write_changes(out_dir, "dispatch-argc-held.json", &dispatch_argc_held);
    results = results_typed.to_json();

    let zeroarg_evidence: Result<Vec<Json>, String> =
        match &opts.qemu_zeroarg_evidence {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(text) => crate::round30::load_zeroarg_evidence(&text),
                Err(e) => Err(e.to_string()),
            },
            None => Err("no zeroarg evidence file".to_string()),
        };
    let mut results_typed = Results::from_json(&results);
    let (wf_changes, wf_held, zt_changes, zt_held, r30_summary) =
        if masked("contract") || masked("twin") || masked("owncode") {
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), obj(vec![]))
        } else {
            crate::round30::apply_round30_shared_trap(
                &mut results_typed,
                &rom_mods,
                opts.apply_wrapper_forward_argc,
                opts.apply_zeroarg_twin,
                &zeroarg_evidence,
            )
        };
    results = results_typed.to_json();
    let wrapper_forward_summary = r30_summary
        .get("wrapper_forward_argc")
        .cloned()
        .unwrap_or_else(not_applied);
    let zeroarg_twin_summary = r30_summary
        .get("zeroarg_twin")
        .cloned()
        .unwrap_or_else(not_applied);
    progress(&format!(
        "round30-wrapper-forward: {} promoted, {} held; round30-zeroarg-twin: {} propagated, {} held",
        wf_changes.len(),
        wf_held.len(),
        zt_changes.len(),
        zt_held.len()
    ));
    write_changes(out_dir, "round30-wrapper-forward-changes.json", &wf_changes);
    write_changes(out_dir, "round30-wrapper-forward-held.json", &wf_held);
    write_changes(out_dir, "round30-zeroarg-twin-changes.json", &zt_changes);
    write_changes(out_dir, "round30-zeroarg-twin-held.json", &zt_held);

    let mut results_typed = Results::from_json(&results);
    let (stub_impl_changes, stub_impl_held, stub_impl_summary) =
        if masked("contract") || masked("owncode") {
            (Vec::new(), Vec::new(), not_applied())
        } else {
            crate::stub_impl::apply_stub_impl_masked(
                &mut results_typed,
                &rom_mods,
                !masked("twin"),
            )
        };
    results = results_typed.to_json();
    progress(&format!(
        "stub-impl: {} adoptions, {} held",
        stub_impl_changes.len(),
        stub_impl_held.len()
    ));
    write_changes(out_dir, "stub-impl-changes.json", &stub_impl_changes);
    write_changes(out_dir, "stub-impl-held.json", &stub_impl_held);

    rss_trace("late-pre-drop-analyses");
    rss_trim();
    let (cs_changes, cs_held, callsite_consensus_summary) =
        apply_callsite_consensus(&mut results, &analyses);
    progress(&format!(
        "callsite-consensus: {} promotions, {} held",
        cs_changes.len(),
        cs_held.len()
    ));
    write_changes(out_dir, "callsite-consensus-changes.json", &cs_changes);
    write_changes(out_dir, "callsite-consensus-held.json", &cs_held);

    // pseudo-dynamic
    let mut module_pe: Vec<(String, Vec<u8>)> = Vec::new();
    let mut module_pe_seen: HashSet<String> = HashSet::new();
    for (name, pe_bytes) in &modules {
        if module_pe_seen.insert(name.to_lowercase()) {
            module_pe.push((name.to_lowercase(), pe_bytes.clone()));
        }
    }
    for ex in extras.iter().chain(caller_extras.iter()) {
        if module_pe_seen.insert(ex.name.to_lowercase()) {
            module_pe.push((ex.name.to_lowercase(), ex.pe.clone()));
        }
    }
    // PE bytes now live only in module_pe; drop the module list
    // and extras (each held its own PE copies; the ROM image was
    // already dropped right after the global VA map was built).
    drop(extras);
    drop(caller_extras);
    drop(all_extras);
    drop(modules);
    rss_trim();
    rss_trace("pre-pseudo");
    let (pseudo_dynamic_changes, pseudo_dynamic_summary, pseudo_detail) =
        if masked("pseudo") || masked("owncode") {
            (Vec::new(), not_applied(), Vec::new())
        } else {
            crate::pseudo::apply_pseudo_dynamic(
                &mut results,
                &analyses,
                &module_pe,
                cache_dir.as_deref(),
                progress,
            )
        };
    progress(&format!(
        "pseudo-dynamic: {} lifts ({} candidates, {} observed)",
        pseudo_dynamic_summary
            .get("lifted")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        pseudo_dynamic_summary
            .get("candidates")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        pseudo_dynamic_summary
            .get("observed")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
    ));
    write_changes(
        out_dir,
        "pseudo-dynamic-changes.json",
        &pseudo_dynamic_changes,
    );
    write_json(
        out_dir,
        "pseudo-dynamic-detail.json",
        &Json::Arr(pseudo_detail.clone()),
        false,
    );

    rss_trace("late-pre-pseudo-zero");
    // pseudo-zero
    let owncode_map_layer = owncode_map_from_analyses(&analyses);
    let mut results_typed = Results::from_json(&results);
    let (pz_changes, pz_held, pseudo_zero_summary) =
        if masked("pseudo") || masked("owncode") {
            (Vec::new(), Vec::new(), not_applied())
        } else {
            crate::dispatch::apply_pseudo_zero_correction(
                &mut results_typed,
                &owncode_map_layer,
                &pseudo_detail,
            )
        };
    results = results_typed.to_json();
    progress(&format!(
        "pseudo-zero-correct: {} corrections, {} held",
        pz_changes.len(),
        pz_held.len()
    ));
    write_changes(out_dir, "pseudo-zero-correct-changes.json", &pz_changes);
    write_changes(out_dir, "pseudo-zero-correct-held.json", &pz_held);

    // final-witness measures in registry order
    let fw_mods: Vec<Mod> = module_pe
        .iter()
        .filter_map(|(name, pe_bytes)| Mod::new(name.clone(), pe_bytes.clone()))
        .collect();
    // Return typing from typed consumer positions first, so
    // the consumer types it reads are not flow-derived in the
    // same pass; the argument-flow rules below can then use
    // the newly typed producers.
    let return_flow_changes = apply_return_flow_typing(&mut results, &analyses);
    progress(&format!(
        "return-flow-typing: {} returns typed",
        return_flow_changes.len()
    ));
    write_changes(out_dir, "return-flow-typing-changes.json", &return_flow_changes);
    // Handle-argument typing from HANDLE-producer flow (needs
    // the callsite analyses; twin reconciliation afterwards
    // spreads the specific type to the twin copy).
    let handle_arg_changes = apply_handle_arg_flow(&mut results, &analyses);
    progress(&format!(
        "handle-arg-flow: {} argument positions typed",
        handle_arg_changes.len()
    ));
    write_changes(out_dir, "handle-arg-flow-changes.json", &handle_arg_changes);
    // BOOL-argument second witnesses that need the analyses:
    // BOOL-producer return flow and forwarding-target body.
    let bool_arg_flow_changes = apply_bool_arg_flow(&mut results, &analyses);
    progress(&format!(
        "bool-arg-flow: {} argument positions typed",
        bool_arg_flow_changes.len()
    ));
    write_changes(out_dir, "bool-arg-flow-changes.json", &bool_arg_flow_changes);
    let bool_forward_changes =
        apply_bool_forward_witness(&mut results, &analyses);
    progress(&format!(
        "bool-forward-witness: {} argument positions typed",
        bool_forward_changes.len()
    ));
    write_changes(
        out_dir,
        "bool-forward-witness-changes.json",
        &bool_forward_changes,
    );
    // 64-bit width typing (DOUBLE/LONGLONG/ULONGLONG return
    // slots and folded argument pairs; see
    // infer::apply_width_types).  Needs both body-shape
    // (owncode) and caller pair-consumption (callsites)
    // witnesses, so it is disabled when either source is
    // masked.  Before twin reconciliation so twins spread
    // the typed slot.
    let width_type_changes = if masked("owncode") || masked("callsites") {
        Vec::new()
    } else {
        crate::infer::apply_width_types(&mut results, &analyses)
    };
    progress(&format!(
        "width-types: {} slots typed",
        width_type_changes.len()
    ));
    write_changes(out_dir, "width-types-changes.json", &width_type_changes);
    // Original-evidence anchors (R5 stages 1-2, record only):
    // index built from the post-LOSO-strip analyses; attached
    // after every layer, before inference.json is written.
    // No consumer reads them.
    rss_trace("late-post-width-types");
    rss_trace("late-pre-anchor-index");
    let anchor_index =
        crate::anchors::build_index_with_pooling(&analyses, !masked("twin"));
    // fw_callsites/ghidra map are built only after the anchor
    // index (cycle 103): both derive from `analyses`, and
    // building the ~145MB callsite copy first made it coexist
    // with the anchor-index transient at the parent peak.
    // Neither is read by the return/handle/bool/width layers
    // above; first use is FwInputs below.  Order of derivation
    // only -- inputs and outputs are unchanged.
    rss_trace("late-pre-fw-callsites");
    let fw_callsites = fw_callsites_from_analyses(&analyses);
    rss_trace("late-post-fw-callsites");
    let ghidra_map_typed: Option<HashMap<String, HashMap<String, Json>>> =
        ghidra_argc.as_ref().map(|g| {
            g.fields()
                .iter()
                .map(|(module, entries)| {
                    (
                        module.clone(),
                        entries
                            .fields()
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                    )
                })
                .collect()
        });
    rss_trace("late-post-ghidra-map");
    drop(analyses);
    rss_trim();
    rss_trace("pre-fw");
    let fw_inputs = FwInputs {
        owncode: &owncode_map_layer,
        callsites: &fw_callsites,
        pseudo_detail: &pseudo_detail,
        ghidra_argc: ghidra_map_typed.as_ref(),
        mods: &fw_mods,
        ce_version,
        loso_mask,
    };
    let mut final_witness_summaries = obj(vec![]);
    {
        use crate::final_witness as fw;
        type RuleFn = fn(&mut Results, &FwInputs) -> fw::RuleOut;
        let layers: Vec<(&str, RuleFn)> = vec![
            ("placeholder_noargc_sealed", fw::apply_placeholder_noargc_sealed),
            ("stream_family_corroboration", fw::apply_stream_family_corroboration),
            ("stream_verbset_corroboration", fw::apply_stream_verbset_corroboration),
            ("filed_correction_donor", fw::apply_filed_correction_donor),
            ("same_name_donor", fw::apply_same_name_donor_transfer),
            ("sealed_sites_extension", fw::apply_sealed_sites_extension),
            ("pseudo_top_consumption", fw::apply_pseudo_top_consumption),
            ("pseudo_top_consumption_2pos", fw::apply_pseudo_top_consumption_2pos),
            ("pseudo_top_consumption_diverge", fw::apply_pseudo_top_consumption_diverge),
            ("pseudo_top_consumption_cycle", fw::apply_pseudo_top_consumption_cycle),
            ("static_stack_top_pseudo", fw::apply_static_stack_top_pseudo),
            ("filed0_pseudo_noargc", fw::apply_filed0_pseudo_noargc),
            ("placeholder_pseudo_noargc", fw::apply_placeholder_pseudo_noargc),
            ("placeholder_body_witness_noargc", fw::apply_placeholder_body_witness_noargc),
            ("sibling_aggregate_callsites", fw::apply_sibling_aggregate_callsites),
            ("sealed_sites_second_witness", fw::apply_sealed_sites_second_witness),
            ("twin_tailcall_transfer", fw::apply_twin_tailcall_transfer),
            ("pseudo_exact_consumption_diverge", fw::apply_pseudo_exact_consumption_diverge),
            ("static_stack_top_pseudo_2pos", fw::apply_static_stack_top_pseudo_2pos),
            ("twin_trap_forward_aggregate", fw::apply_twin_trap_forward_aggregate),
            ("tailcall_alias_pseudo", fw::apply_tailcall_alias_pseudo),
            ("stream_contract_independent_filed", fw::apply_stream_contract_independent_filed),
            ("twin_forward_aggregate_mixed", fw::apply_twin_forward_aggregate_mixed),
            ("tailcall_alias_import_transfer", fw::apply_tailcall_alias_import_transfer),
            ("setup_tailcall_target_witness", fw::apply_setup_tailcall_target_witness),
            ("split_internal_callee_pseudo", fw::apply_split_internal_callee_pseudo),
            ("stub_jumpthrough_import_transfer", fw::apply_stub_jumpthrough_import_transfer),
            ("placeholder_targeted_ghidra_zero", fw::apply_placeholder_targeted_ghidra_zero),
            ("forwarding_family_donor", fw::apply_forwarding_family_donor),
            ("jump_entry_alias", fw::apply_jump_entry_alias),
            ("alias_target_zero", fw::apply_alias_target_zero),
            ("placeholder_cycle_ghidra_zero", fw::apply_placeholder_cycle_ghidra_zero),
            ("gpa_slot_callsite", fw::apply_gpa_slot_callsite),
            ("ensemble_witness", fw::apply_ensemble_witness),
            ("same_name_donor_2", fw::apply_same_name_donor_transfer),
            ("aw_pair_donor", fw::apply_aw_pair_donor),
            ("stub_variadic", fw::apply_stub_variadic),
        ];
        let mut results_typed = Results::from_json(&results);
        for (name, rule) in layers {
            let (changes, held, summary) =
                if crate::loso::fw_rule_masked(name, loso_mask) {
                    (Vec::new(), Vec::new(), not_applied())
                } else {
                    rule(&mut results_typed, &fw_inputs)
                };
            progress(&format!(
                "final-witness {name}: {} promotions, {} held",
                changes.len(),
                held.len()
            ));
            let file_name = name.replace('_', "-");
            write_changes(
                out_dir,
                &format!("final-witness-{file_name}-changes.json"),
                &changes,
            );
            write_changes(
                out_dir,
                &format!("final-witness-{file_name}-held.json"),
                &held,
            );
            final_witness_summaries.set(name, summary);
        }
        results = results_typed.to_json();
    }

    // Late twin reconciliation: slot-wise specificity merge of
    // user/kernel twin prototypes (see layers_twin).
    let bool_return_changes = apply_bool_return(&mut results);
    progress(&format!(
        "bool-return: {} returns typed",
        bool_return_changes.len()
    ));
    write_changes(out_dir, "bool-return-changes.json", &bool_return_changes);
    // Return-semantics two-witness layer (BOOL/HANDLE/LPVOID),
    // before twin reconciliation so twins spread the class.
    let return_semantics_changes = apply_return_semantics(&mut results);
    progress(&format!(
        "return-semantics: {} returns typed",
        return_semantics_changes.len()
    ));
    write_changes(
        out_dir,
        "return-semantics-changes.json",
        &return_semantics_changes,
    );
    // String-type layer (direct/transfer stride + A/W pair),
    // before twin reconciliation so twins spread the class.
    let string_type_changes =
        crate::infer::apply_string_types_masked(&mut results, !masked("twin"));
    progress(&format!(
        "string-types: {} argument positions typed",
        string_type_changes.len()
    ));
    write_changes(
        out_dir,
        "string-types-changes.json",
        &string_type_changes,
    );
    let twin_reconcile_changes = if masked("twin") {
        Vec::new()
    } else {
        apply_twin_reconcile(&mut results)
    };
    progress(&format!(
        "twin-reconcile: {} entries reconciled",
        twin_reconcile_changes.len()
    ));
    write_changes(
        out_dir,
        "twin-reconcile-changes.json",
        &twin_reconcile_changes,
    );
    // Interface-family reconciliation (see layers_twin):
    // same-name prototypes across strongly-overlapping export
    // name sets, guarded slot merge, argc conflicts held.
    let (family_reconcile_changes, family_reconcile_held) =
        if masked("contract") || masked("twin") {
            (Vec::new(), Vec::new())
        } else {
            apply_family_reconcile(&mut results)
        };
    progress(&format!(
        "family-reconcile: {} entries reconciled, {} held",
        family_reconcile_changes.len(),
        family_reconcile_held.len()
    ));
    write_changes(
        out_dir,
        "family-reconcile-changes.json",
        &family_reconcile_changes,
    );
    write_changes(
        out_dir,
        "family-reconcile-held.json",
        &family_reconcile_held,
    );

    // Family-contract gate: stream-family members filed below
    // their contract argc (owncode under-estimation of unused
    // trailing parameters) are raised to the contract argc.
    // Runs last among adoption layers so no later layer can
    // reintroduce a contract violation; strong counter-evidence
    // holds a row instead (see infer::apply_stream_family_contract_gate).
    let (family_contract_changes, family_contract_held) = if masked("contract") {
        (Vec::new(), Vec::new())
    } else {
        apply_stream_family_contract_gate(&mut results, ce_version)
    };
    progress(&format!(
        "family-contract-gate: {} entries raised, {} held",
        family_contract_changes.len(),
        family_contract_held.len()
    ));
    write_changes(
        out_dir,
        "family-contract-gate-changes.json",
        &family_contract_changes,
    );
    write_changes(
        out_dir,
        "family-contract-gate-held.json",
        &family_contract_held,
    );

    // Provider-contract gate (cycle 57, V2): contract argc
    // derived from the image's provider registration table +
    // loader + dispatch setup (see provider_contract).  Same
    // adoption position as the family-contract gate; strong
    // counter-evidence holds a row.  Masking is by constituent
    // (cycle 69, W4): the table half is contract evidence and
    // the dispatch-setup half is caller evidence read directly
    // from module bytes, so `contract` and `callsites` masks
    // each disable the gate via the provider-table /
    // provider-setup sources; either half alone derives nothing.
    let (provider_contract_changes, provider_contract_held) =
        crate::provider_contract::apply_provider_contract_gate(
            &mut results,
            &module_pe,
            !masked("provider-table"),
            !masked("provider-setup"),
        );
    progress(&format!(
        "provider-contract-gate: {} entries raised, {} held",
        provider_contract_changes.len(),
        provider_contract_held.len()
    ));
    write_changes(
        out_dir,
        "provider-contract-gate-changes.json",
        &provider_contract_changes,
    );
    write_changes(
        out_dir,
        "provider-contract-gate-held.json",
        &provider_contract_held,
    );

    // Pointer-type layer (scalar out / in-out length +
    // contract position types), after the family-contract
    // gate so appended contract positions are typed too.
    let pointer_type_changes =
        crate::infer::apply_pointer_types_masked(&mut results, ce_version, loso_mask);
    progress(&format!(
        "pointer-types: {} argument positions typed",
        pointer_type_changes.len()
    ));
    write_changes(
        out_dir,
        "pointer-types-changes.json",
        &pointer_type_changes,
    );

    // Format-variadic layer (P09, cycle 32): declarations whose
    // call sites prove format consumption (literal specifiers
    // tracking setup argc) become `(fixed, ...)`.  Last among
    // adoption layers so twin/family merges cannot undo the
    // conversion; caller evidence only, so masking callsites
    // disables it.
    let (format_variadic_changes, format_variadic_held) =
        if masked("callsites") {
            (Vec::new(), Vec::new())
        } else {
            crate::format_string::apply_format_variadic(
                &mut results,
                &fw_callsites,
            )
        };
    progress(&format!(
        "format-variadic: {} declarations converted, {} held",
        format_variadic_changes.len(),
        format_variadic_held.len()
    ));
    write_changes(
        out_dir,
        "format-variadic-changes.json",
        &format_variadic_changes,
    );
    write_changes(
        out_dir,
        "format-variadic-held.json",
        &format_variadic_held,
    );

    // Confidence recalibration (display only; see
    // recalibrate_confidence).  Must stay after every adoption
    // layer: gates read the pre-recalibration tier.
    let confidence_recalibration_changes =
        recalibrate_confidence_masked(&mut results, ce_version, loso_mask);
    progress(&format!(
        "confidence-recalibration: {} display tiers moved",
        confidence_recalibration_changes.len()
    ));
    write_changes(
        out_dir,
        "confidence-recalibration-changes.json",
        &confidence_recalibration_changes,
    );

    // Final audit-shape normalization.  Data exports carry a
    // function-shaped prototype only because their bytes were
    // read as code during inference; the header already
    // declares them as byte arrays.  Normalize the inference
    // prototype to the canonical data form so twin/family
    // audits stop reporting phantom mismatches.  Also grade
    // the argc>=5 no-callsite-agree population by its second
    // witness, which already exists in the evidence tags but
    // was not named as a class.
    let mut final_shape_changes: Vec<Json> = Vec::new();
    for (module, mod_out) in results.fields_mut() {
        let module = module.clone();
        for (key, entry) in mod_out.fields_mut() {
            let key = key.clone();
            let mut ev = evidence_of(entry);
            if fs(entry, "export_kind") == Some("data") {
                let proto = fs(entry, "prototype").unwrap_or("").to_string();
                let name = proto
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .rsplit(|c: char| c.is_whitespace() || c == '*')
                    .next()
                    .unwrap_or(&key)
                    .to_string();
                let canonical = format!("void *{name}(void);");
                if proto != canonical {
                    final_shape_changes.push(obj(vec![
                        ("module", Json::str(&module)),
                        ("export", Json::str(&key)),
                        ("old_prototype", Json::str(&proto)),
                        ("new_prototype", Json::str(&canonical)),
                        ("mechanism", Json::str("data-proto-normalize")),
                    ]));
                    entry.set("prototype", Json::str(&canonical));
                    ev.push("data:proto-normalized".to_string());
                }
            }
            if ev.iter().any(|t| {
                t.starts_with("argc-witness:") && t.ends_with("-agree-0")
            }) {
                let grade = if ev.iter().any(|t| {
                    t == "layers:retdec-analyzer:agree"
                        || t == "layers:ghidra-analyzer:agree"
                        || t == "layers:internal-callee:agree"
                        || t == "layers:pseudo-dynamic:agree"
                }) {
                    "decompiler"
                } else if ev
                    .iter()
                    .any(|t| t == "joint:fixpoint:twin-arity")
                {
                    "twin-body"
                } else if ev.iter().any(|t| {
                    t.contains("final-witness:pseudo")
                        || t.contains("final-witness:static-stack-top-pseudo")
                }) {
                    "pseudo"
                } else {
                    "twin-tag"
                };
                ev.push(format!("argc-witness:second-{grade}"));
            }
            set_evidence(entry, ev);
        }
    }
    progress(&format!(
        "final-shape: {} data prototypes normalized",
        final_shape_changes.len()
    ));
    write_changes(
        out_dir,
        "final-shape-changes.json",
        &final_shape_changes,
    );

    // used / needed types + final writes
    let mut used_types: BTreeSet<String> = BTreeSet::new();
    let mut inferred_only: BTreeSet<String> = BTreeSet::new();
    for (_, mod_out) in results.fields() {
        for (_, entry) in mod_out.fields() {
            let proto = fs(entry, "prototype").unwrap_or("");
            let (ret, types, _argc) = parse_prototype(proto.trim_end_matches(';'));
            if let Some(ret) = &ret {
                used_types.insert(norm_type(ret));
            }
            for t in &types {
                used_types.insert(norm_type(t));
            }
            if fs(entry, "sig_source") == Some("inferred") {
                if let Some(ret) = &ret {
                    inferred_only.insert(norm_type(ret));
                }
                for t in &types {
                    inferred_only.insert(norm_type(t));
                }
            }
        }
    }
    let needed_inferred: Vec<String> = inferred_only
        .iter()
        .filter(|t| !t.is_empty() && !BASIC_TYPES.contains(&t.as_str()) && *t != "...")
        .cloned()
        .collect();
    // Leave-one-source-out held-out claims (masked runs only):
    // the claims each source makes about each export, captured
    // without feeding them back into inference.  Analysis
    // checks masked predictions against these.
    if let Some(mut claims) = loso_claims {
        claims.set(
            "mask",
            Json::Arr(
                loso_mask
                    .iter()
                    .map(|s| Json::str(s))
                    .collect(),
            ),
        );
        claims.set(
            "retdec",
            retdec_argc.clone().unwrap_or_else(|| obj(vec![])),
        );
        claims.set(
            "ghidra",
            ghidra_argc.clone().unwrap_or_else(|| obj(vec![])),
        );
        claims.set("pseudo_detail", Json::Arr(pseudo_detail.clone()));
        let mut contract_rows: Vec<(String, Json)> = Vec::new();
        let mut contract_by_mod: std::collections::BTreeMap<
            String,
            Vec<(String, Json)>,
        > = std::collections::BTreeMap::new();
        for ((module, key), verb) in stream_family_members(&results) {
            if let Some(argc) = stream_contract_argc(verb, ce_version) {
                contract_by_mod.entry(module).or_default().push((
                    key,
                    obj(vec![
                        ("verb", Json::str(verb)),
                        ("argc", Json::int(argc)),
                    ]),
                ));
            }
        }
        for (module, rows) in contract_by_mod {
            contract_rows.push((module, Json::Obj(rows)));
        }
        claims.set("contract", Json::Obj(contract_rows));
        let mut demangle_rows: Vec<(String, Json)> = Vec::new();
        for (module, mod_out) in results.fields() {
            let mut rows: Vec<(String, Json)> = Vec::new();
            for (key, _) in mod_out.fields() {
                if let Some((ret, args, _mem, _stat, _ctor)) =
                    crate::msvc_demangle::demangle_msvc(key)
                {
                    rows.push((
                        key.clone(),
                        obj(vec![
                            (
                                "ret",
                                ret.map(Json::str).unwrap_or(Json::Null),
                            ),
                            (
                                "args",
                                Json::Arr(
                                    args.iter().map(|a| Json::str(a)).collect(),
                                ),
                            ),
                            ("argc", Json::int(args.len() as i64)),
                        ]),
                    ));
                }
            }
            if !rows.is_empty() {
                demangle_rows.push((module.clone(), Json::Obj(rows)));
            }
        }
        claims.set("demangle", Json::Obj(demangle_rows));
        write_json(out_dir, "loso-claims.json", &claims, true);
    }
    let (anchored_entries, anchor_records) =
        crate::anchors::attach(&mut results, &anchor_index);
    progress(&format!(
        "anchors: {anchored_entries} entries with anchors, {anchor_records} records (record only)"
    ));
    write_json(out_dir, "inference.json", &results, true);
    write_changes(out_dir, "qemu-pass-changes.json", &qemu_pass_changes);
    let qemu_pass_none_changes: Vec<Json> = qemu_pass_changes
        .iter()
        .filter(|c| {
            fs(c, "mechanism")
                .map(|m| m.starts_with("qemu-pass-fresh-none-"))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    write_changes(
        out_dir,
        "qemu-pass-none-changes.json",
        &qemu_pass_none_changes,
    );
    write_changes(out_dir, "qemu-arity-changes.json", &qemu_arity_changes);
    write_changes(
        out_dir,
        "slot-passthrough-changes.json",
        &slot_passthrough_changes,
    );
    write_changes(out_dir, "suspend-enum-changes.json", &suspend_enum_changes);
    write_changes(
        out_dir,
        "suspend-enum-skipped.json",
        &suspend_enum_skipped,
    );
    write_changes(out_dir, "retdec-changes.json", &retdec_changes);
    write_changes(out_dir, "ghidra-changes.json", &ghidra_changes);
    write_changes(
        out_dir,
        "layer-agreement-changes.json",
        &layer_agreement_changes,
    );
    write_changes(out_dir, "void-sig-changes.json", &void_sig_changes);
    write_changes(out_dir, "proto-correct-changes.json", &proto_correct_changes);
    write_changes(
        out_dir,
        "transfer-read-changes.json",
        &transfer_read_changes,
    );
    write_changes(
        out_dir,
        "round9-fixpoint-changes.json",
        &round9_fixpoint_changes,
    );
    let empty_obj = obj(vec![]);
    write_json(
        out_dir,
        "qemu-data-changes.json",
        if qemu_data_summary
            .get("applied")
            .map(|v| v.truthy())
            .unwrap_or(false)
        {
            &data_report
        } else {
            &empty_obj
        },
        false,
    );
    {
        let mut text = String::from(
            "# Types used by inferred prototypes that are NOT in the\n\
             # shared wince_types set (BASIC_TYPES in extract/infer.py).\n\
             # The SDK generator (types.py owner) should add these.\n",
        );
        if needed_inferred.is_empty() {
            text.push_str(
                "# (none: all inferred prototypes use only types already\n\
                 #  in the shared set)\n",
            );
        } else {
            for t in &needed_inferred {
                text.push_str(t);
                text.push('\n');
            }
        }
        let _ = std::fs::create_dir_all(out_dir);
        let _ = std::fs::write(Path::new(out_dir).join("needed-types.txt"), text);
    }

    let mut counts: Vec<(String, i64)> = Vec::new();
    let mut conf_counts: Vec<(String, i64)> = Vec::new();
    let mut gate_counts: Vec<(String, i64)> = Vec::new();
    let mut func_counts: Vec<(String, i64)> = Vec::new();
    let mut func_usable_count: i64 = 0;
    let mut bump = |list: &mut Vec<(String, i64)>, key: &str| {
        match list.iter_mut().find(|(k, _)| k == key) {
            Some((_, c)) => *c += 1,
            None => list.push((key.to_string(), 1)),
        }
    };
    let mut total: i64 = 0;
    for (_, mod_out) in results.fields() {
        for (_, entry) in mod_out.fields() {
            total += 1;
            bump(&mut counts, fs(entry, "sig_source").unwrap_or(""));
            bump(&mut conf_counts, fs(entry, "sig_confidence").unwrap_or(""));
            bump(
                &mut gate_counts,
                fs(entry, "sig_confidence_gate").unwrap_or(""),
            );
            if fs(entry, "export_kind") != Some("data") {
                bump(&mut func_counts, fs(entry, "sig_confidence").unwrap_or(""));
                if entry
                    .get("sig_usable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    func_usable_count += 1;
                }
            }
        }
    }
    let counter_json = |list: &[(String, i64)]| -> Json {
        Json::Obj(
            list.iter()
                .map(|(k, c)| (k.clone(), Json::int(*c)))
                .collect(),
        )
    };
    // Usable is the sig_usable contract flag, not the display
    // tier distribution (recalibrated low can still be usable).
    let func_usable: i64 = func_usable_count;
    let joint_summary = obj(vec![
        (
            "n_mode_pin_lifts",
            joint_stats
                .get("n_mode_pin_lifts")
                .cloned()
                .unwrap_or(Json::int(0)),
        ),
        (
            "mode_pin_lifts",
            joint_stats
                .get("mode_pin_lifts")
                .cloned()
                .unwrap_or(Json::Arr(vec![])),
        ),
        (
            "widened_sccs",
            joint_stats.get("widened_sccs").cloned().unwrap_or(Json::Null),
        ),
        (
            "conflicts",
            joint_stats.get("conflicts").cloned().unwrap_or(Json::Null),
        ),
        (
            "round_changes",
            joint_stats
                .get("round_changes")
                .cloned()
                .unwrap_or(Json::Arr(vec![])),
        ),
        (
            "scc_iteration_changes",
            joint_stats
                .get("scc_iteration_changes")
                .cloned()
                .unwrap_or(Json::Arr(vec![])),
        ),
        (
            "scc_iterations_max",
            joint_stats
                .get("scc_iterations_max")
                .cloned()
                .unwrap_or(Json::Null),
        ),
    ]);
    let summary = obj(vec![
        (
            "loso_mask",
            Json::Arr(loso_mask.iter().map(|s| Json::str(s)).collect()),
        ),
        ("total_exports", Json::int(total)),
        ("modules", Json::int(results.fields().len() as i64)),
        ("by_source", counter_json(&counts)),
        ("by_confidence", counter_json(&conf_counts)),
        ("by_confidence_gate", counter_json(&gate_counts)),
        (
            "confidence_recalibration",
            obj(vec![
                ("applied", Json::Bool(true)),
                (
                    "changes",
                    Json::int(confidence_recalibration_changes.len() as i64),
                ),
            ]),
        ),
        ("function_by_confidence", counter_json(&func_counts)),
        ("function_usable", Json::int(func_usable)),
        (
            "ce_version",
            Json::str(
                &ce_version
                    .map(|(maj, min)| format!("{maj}.{min}"))
                    .unwrap_or_else(|| "unknown".to_string()),
            ),
        ),
        ("resolutions_applied", Json::int(resolutions.len() as i64)),
        (
            "needed_types_inferred",
            Json::Arr(needed_inferred.iter().map(|t| Json::str(t)).collect()),
        ),
        (
            "all_types_used",
            Json::Arr(used_types.iter().map(|t| Json::str(t)).collect()),
        ),
        ("qemu_pass", qemu_pass_summary.clone()),
        ("qemu_pass_2", qemu_pass_2_summary),
        (
            "qemu_pass_none",
            qemu_pass_summary
                .get("none_lane")
                .cloned()
                .unwrap_or_else(|| {
                    obj(vec![
                        ("applied", Json::Bool(false)),
                        ("reason", Json::str("no-strong-proof-file")),
                    ])
                }),
        ),
        ("qemu_arity", qemu_arity_summary),
        ("slot_passthrough", slot_passthrough_summary),
        ("suspend_enum", suspend_enum_summary),
        ("retdec", retdec_summary),
        ("ghidra", ghidra_summary),
        ("layer_agreement", layer_agreement_summary),
        ("void_sig", void_sig_summary),
        ("proto_correct", proto_correct_summary),
        ("transfer_read", transfer_read_summary),
        ("round9_fixpoint", round9_fixpoint_summary),
        ("qemu_data", qemu_data_summary),
        ("round10", round10_summaries),
        ("round11", round11_summaries),
        ("round12", round12_summaries),
        ("round12_rerun", round12_rerun_summaries),
        ("tier_floor", tier_floor_summary),
        ("qemu_split", qemu_split_summary),
        ("twin_transfer_2", twin_transfer_2_summary),
        ("twin_transfer_3", twin_transfer_3_summary),
        ("r12_recovery", r12_recovery_summary),
        ("rule_e", rule_e_summary),
        ("twin_owncode_agreement", twin_owncode_summary),
        ("twin_type_transfer", twin_type_summary),
        (
            "handle_arg_flow",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(handle_arg_changes.len() as i64)),
            ]),
        ),
        (
            "bool_arg_flow",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(bool_arg_flow_changes.len() as i64)),
            ]),
        ),
        (
            "bool_forward_witness",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(bool_forward_changes.len() as i64)),
            ]),
        ),
        (
            "string_types",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(string_type_changes.len() as i64)),
            ]),
        ),
        (
            "twin_reconcile",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(twin_reconcile_changes.len() as i64)),
            ]),
        ),
        (
            "family_reconcile",
            obj(vec![
                ("applied", Json::Bool(true)),
                (
                    "changes",
                    Json::int(family_reconcile_changes.len() as i64),
                ),
                ("held", Json::int(family_reconcile_held.len() as i64)),
            ]),
        ),
        (
            "family_contract_gate",
            obj(vec![
                ("applied", Json::Bool(true)),
                (
                    "changes",
                    Json::int(family_contract_changes.len() as i64),
                ),
                ("held", Json::int(family_contract_held.len() as i64)),
            ]),
        ),
        (
            "pointer_types",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(pointer_type_changes.len() as i64)),
            ]),
        ),
        ("twin_jumpthrough_adjudication", twin_jumpthrough_summary),
        ("measured_twin_late", measured_twin_late_summary),
        ("twin_ceiling", twin_ceiling_summary),
        ("mangled_data", mangled_data_summary),
        (
            "data_size_bounds",
            obj(vec![
                ("applied", Json::Bool(true)),
                ("changes", Json::int(data_size_changes.len() as i64)),
            ]),
        ),
        ("trap_dispatch", trap_dispatch_summary),
        ("dynamic_registration", dynamic_registration_summary),
        ("stub_impl", stub_impl_summary),
        ("dispatch_argc", dispatch_argc_summary),
        ("dispatch_forwarded", dispatch_forwarded_summary),
        ("dispatch_vtable", dispatch_vtable_summary),
        ("callsite_consensus", callsite_consensus_summary),
        ("pseudo_dynamic", pseudo_dynamic_summary),
        ("pseudo_zero_correct", pseudo_zero_summary),
        ("final_witness", final_witness_summaries),
        ("wrapper_forward_argc", wrapper_forward_summary),
        ("zeroarg_twin", zeroarg_twin_summary),
        ("qemu_zeroarg", qemu_zeroarg_summary),
        ("cxx_runtime_demangle", cxx_demangle_summary),
        ("round26_wrapper_shift_demangle", wrapper_shift_summary),
        ("round26_qemu_measured_arity", measured_arity_summary),
        ("joint_fixpoint", joint_summary),
    ]);
    write_json(out_dir, "summary.json", &summary, true);
    rss_trace("end");
    Ok((results, summary))
}
