//! Per-module analysis driver: Rust port of `analyze_module` in
//! `extract/infer_module.py` (1,483 lines with the scan helpers it
//! drives; the scan/callsite/count-field/alias helpers live in
//! `scan.rs` / `callsites.rs` / `module_scan.rs`).
//!
//! Passes, in Python order: per-start own-code sweep + IAT thunk
//! map, P8 consumed-set fixpoint, transfer-deref fixpoint,
//! per-export owncode, P4 tail-call alias fixpoint, round-20
//! count-field rule, P6 callee-aware sealing, P8 wrapper
//! pass-through, P8b none-argc pass-through (+ gapped-direct
//! fallback), round-21 shared-callee unanimity, round-12 internal
//! callee / setup tail call (stub chains included), jump-through
//! call liveness + IAT target resolution, call-site scan.
//!
//! The result mirrors the Python dict field for field, including
//! conditionally-present passthrough keys (None = key absent).

use crate::arm::disasm_arm;
use crate::callsites::{export_key, import_iat_map, scan_callsites, CallSite, IatMap};
use crate::model::Json;
use crate::module_scan::{apply_count_field_rule, resolve_alias_chain, resolve_iat_thunk_target};
use crate::opstr::format_operands;
use crate::owncode::{apcs_total_argc, parse_imm};
use crate::pdata::{parse_pdata, PdataResult};
use crate::pe::{parse_pe, Export, PEFile};
use crate::scan::{scan_function_owncode, OwnCode};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub struct ExportInfo {
    pub key: String,
    pub ordinal: u32,
    pub rva: u32,
    pub name: Option<String>,
    pub forwarder: Option<String>,
}

/// The `analyze_module` result dict, typed.
#[derive(Debug, Clone)]
pub struct ModuleAnalysis {
    pub module: String,
    pub exports: Vec<ExportInfo>,
    /// Export key -> owncode, in export order (Python dict order;
    /// a duplicate key overwrites in place).
    pub owncode: Vec<(String, OwnCode)>,
    pub callsites: Vec<CallSite>,
    /// Format-like string occurrences in the module bytes
    /// (P89, cycle 237, record-only; no type decision reads
    /// this -- it is the unconsumed-format denominator).
    pub format_occurrences: Vec<crate::format_string::FormatOccurrence>,
    /// RTTI structure chains in the module bytes (P88, cycle
    /// 238, record-only; no type decision reads this -- it is
    /// the internal slot-contract denominator).
    pub rtti_classes: Vec<crate::rtti::RttiClass>,
    pub thunk_map: BTreeMap<i64, (String, String)>,
    pub pdb: Option<String>,
    pub n_funcs: usize,
}

impl ModuleAnalysis {
    pub fn owncode_get(&self, key: &str) -> Option<&OwnCode> {
        self.owncode.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

fn next_start(sorted_starts: &[i64], start: i64) -> i64 {
    for s in sorted_starts {
        if *s > start {
            return *s;
        }
    }
    start + 4096
}

fn read_u32(pe: &PEFile, data: &[u8], rva: i64) -> Option<u32> {
    if rva < 0 {
        return None;
    }
    let off = pe.rva_to_offset(rva as u32)?;
    if off + 4 > data.len() {
        return None;
    }
    Some(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()))
}

/// `_literal_target_rva`: (literal RVA, stored value as RVA).
fn literal_target_rva(
    pe: &PEFile,
    data: &[u8],
    insn_rva: i64,
    op_str: &str,
    is_thumb: bool,
) -> (Option<i64>, Option<i64>) {
    // Post-index [pc], #imm reads the literal at offset 0;
    // register-offset [pc, rm] is not a literal (cycle 98).
    if op_str.contains("[pc],") {
        let lit_rva = insn_rva + if is_thumb { 4 } else { 8 };
        return match read_u32(pe, data, lit_rva) {
            Some(v) => (Some(lit_rva), Some(v as i64 - pe.image_base as i64)),
            None => (Some(lit_rva), None),
        };
    }
    if op_str.contains("[pc,") && !op_str.contains("[pc, #") {
        return (None, None);
    }
    // "[pc]" with no #imm is offset 0 (cycle 91).
    let imm = match parse_imm(op_str) {
        Some(v) => v,
        None if op_str.contains("[pc]") => 0,
        None => return (None, None),
    };
    let lit_rva = insn_rva + if is_thumb { 4 } else { 8 } + imm;
    match read_u32(pe, data, lit_rva) {
        Some(v) => (Some(lit_rva), Some(v as i64 - pe.image_base as i64)),
        None => (Some(lit_rva), None),
    }
}

fn ascii_replace(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| if *b < 0x80 { *b as char } else { '\u{fffd}' })
        .collect()
}

fn pdb_path_from_blob(blob: &[u8]) -> Option<String> {
    if blob.len() > 24 && &blob[..4] == b"RSDS" {
        let end = blob[24..].iter().position(|b| *b == 0)? + 24;
        if end > 24 {
            return Some(ascii_replace(&blob[24..end]));
        }
    } else if blob.len() > 16 && &blob[..4] == b"NB10" {
        let end = blob[16..].iter().position(|b| *b == 0)? + 16;
        if end > 16 {
            return Some(ascii_replace(&blob[16..end]));
        }
    }
    None
}

/// `_debug_pdb`.
pub fn debug_pdb(pe: &PEFile, data: &[u8]) -> Option<String> {
    if pe.data_directories.len() <= 6 {
        return None;
    }
    let (dr, ds) = pe.data_directories[6];
    if dr == 0 || ds == 0 {
        return None;
    }
    let pos = pe.rva_to_offset(dr)?;
    for i in 0..(ds / 28) as usize {
        let off = pos + i * 28;
        if off + 28 > data.len() {
            break;
        }
        let rd = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
        let (dtype, size_data, addr_raw, ptr_data) =
            (rd(off + 12), rd(off + 16) as usize, rd(off + 20), rd(off + 24) as usize);
        if dtype != 2 || size_data < 4 {
            continue;
        }
        if let Some(blob_off) = pe.rva_to_offset(addr_raw) {
            if blob_off + size_data <= data.len() {
                if let Some(p) = pdb_path_from_blob(&data[blob_off..blob_off + size_data]) {
                    return Some(p);
                }
            }
        }
        if ptr_data + size_data <= data.len() {
            if let Some(p) = pdb_path_from_blob(&data[ptr_data..ptr_data + size_data]) {
                return Some(p);
            }
        }
    }
    None
}

/// Per-start sweep record for the P8/P6 passes (`rbw_by_start`).
#[derive(Clone, Default)]
struct RbwInfo {
    rbw: Vec<u8>,
    live: Vec<u8>,
    saw_return: bool,
    wrapper_shape: String,
    is_thunk: bool,
    is_tailcall_alias: bool,
    calls: Vec<(Option<i64>, Vec<u8>)>,
    consume: BTreeSet<u8>,
}

/// Per-start full evidence (`callee_info`).
#[derive(Clone)]
struct CalleeInfo {
    argc: Option<i64>,
    argc_stack: i64,
    frame_bytes: i64,
    saw_return: bool,
    saw_tailcall: bool,
    is_thunk: bool,
    is_tailcall_alias: bool,
    wrapper_shape: String,
    rbw: Vec<u8>,
    live: Vec<u8>,
    calls: Vec<(Option<i64>, Vec<u8>)>,
    call_const_regs: Vec<(Option<i64>, Vec<u8>)>,
    call_synth_addr_regs: Vec<(Option<i64>, Vec<u8>)>,
    call_arg_origin: Vec<(Option<i64>, Vec<Option<u8>>)>,
    call_synth_addr_bases: Vec<(Option<i64>, Vec<(u8, i64)>)>,
    call_stack_stores: Vec<(Option<i64>, Vec<(i64, String, Option<i64>)>)>,
    tail_b_target_va: Option<i64>,
    returns_value: bool,
    returns_boolish: bool,
    returns_ptr: bool,
    returns_arg0: bool,
    arg_deref: Vec<u8>,
    arg_deref_subidx: Vec<u8>,
    arg_deref_detail: Vec<String>,
    stack_ptr: Vec<i64>,
    is_thumb: bool,
    consume: BTreeSet<u8>,
    /// Scan end RVA (for lazy return-passthrough decoding).
    end_rva: i64,
    /// Direct body width-shape census (owncode::width_shape_census).
    width_shape: Vec<String>,
    /// Direct CFG width facts (cfg_width::cfg_width_facts).
    cfg_width: Vec<String>,
    /// Transfer width facts (cycle 113, P76 record-only):
    /// fact string -> minimum hop count.  Fact strings carry
    /// the immediate callee RVA as provenance
    /// ("{fact}@x{callee_rva:x}"); the hop count is appended
    /// when the fact is copied to the export owncode record.
    transfer_width: BTreeMap<String, u8>,
    /// Per-call edge record from the scan (cycle 119,
    /// record-only), aligned with call_arg_origin.
    call_edge_record: Vec<String>,
    /// Indirect-transfer facts (cycle 119, record-only;
    /// cycle 121 adds the terminal ordinal):
    /// (dll, key, ordinal, terminal_pos, pos) -> (min hops, via).
    /// ordinal is -1 for name imports (resolved against the
    /// terminal module's export table downstream).
    /// pos/terminal_pos -1 means the return value.
    indirect_transfer:
        BTreeMap<(String, String, i64, i64, i64), (u8, String)>,
    /// Per-call resolved edge classes (cycle 119, record-only).
    call_edge_resolved: Vec<String>,
    /// Per-call extended identity from the scan (cycle 232,
    /// P85 record-only), aligned with call_arg_origin.
    call_arg_origin_ext: Vec<String>,
    /// Extended-identity deref detail (cycle 232, P85
    /// record-only): "pos:delta:offset:width:rw", seeded
    /// with the direct detail at delta 0 and propagated by
    /// the parallel fixpoint under extended identity.
    arg_deref_detail_ext: Vec<String>,
}

impl CalleeInfo {
    fn from_owncode(oc: &OwnCode, is_thumb: bool, end_rva: i64) -> Self {
        CalleeInfo {
            argc: oc.argc,
            argc_stack: oc.argc_stack,
            frame_bytes: oc.frame_bytes,
            saw_return: oc.saw_return,
            saw_tailcall: oc.saw_tailcall,
            is_thunk: oc.is_thunk,
            is_tailcall_alias: oc.is_tailcall_alias,
            wrapper_shape: oc.wrapper_shape.clone(),
            rbw: oc.rbw_regs.clone(),
            live: oc.live_at_call.clone(),
            calls: oc.call_live.clone(),
            call_const_regs: oc.call_const_regs.clone(),
            call_synth_addr_regs: oc.call_synth_addr_regs.clone(),
            call_arg_origin: oc.call_arg_origin.clone(),
            call_synth_addr_bases: oc.call_synth_addr_bases.clone(),
            call_stack_stores: oc.call_stack_stores.clone(),
            tail_b_target_va: oc.tail_b_target_va,
            returns_value: oc.returns_value,
            returns_boolish: oc.returns_boolish,
            returns_ptr: oc.returns_ptr,
            returns_arg0: oc.returns_arg0,
            arg_deref: oc.arg_deref.clone(),
            arg_deref_subidx: oc.arg_deref_subidx.clone(),
            arg_deref_detail: oc.arg_deref_detail.clone(),
            stack_ptr: oc.stack_ptr.clone(),
            is_thumb,
            consume: oc.rbw_regs.iter().copied().collect(),
            end_rva,
            width_shape: oc.width_shape.clone(),
            cfg_width: oc.cfg_width.clone(),
            transfer_width: BTreeMap::new(),
            call_edge_record: oc.call_edge_record.clone(),
            indirect_transfer: BTreeMap::new(),
            call_edge_resolved: Vec::new(),
            call_arg_origin_ext: oc.call_arg_origin_ext.clone(),
            arg_deref_detail_ext: oc
                .arg_deref_detail
                .iter()
                .filter_map(|d| {
                    let p: Vec<&str> = d.split(':').collect();
                    if p.len() == 4 {
                        Some(format!("{}:0:{}:{}:{}", p[0], p[1], p[2], p[3]))
                    } else {
                        None
                    }
                })
                .collect(),
        }
    }
}

fn set(v: &[u8]) -> BTreeSet<u8> {
    v.iter().copied().collect()
}

fn sorted(v: &BTreeSet<u8>) -> Vec<u8> {
    v.iter().copied().collect()
}

fn is_prefix(s: &BTreeSet<u8>, k: u8) -> bool {
    s.len() == k as usize && s.iter().enumerate().all(|(i, r)| *r == i as u8)
}

/// Transfer width facts for one internal call edge (cycle 113,
/// P76 record-only).  `origin[j]` is the wrapper argument slot
/// forwarded unchanged into callee slot `j` (call_arg_origin);
/// `ret_pass` is the CFG return-passthrough verdict for this
/// edge.  Returns (fact, hops) pairs; fact strings carry the
/// immediate callee RVA as provenance.  Slot-attributed facts
/// (argument-pair / return-pair cfg facts, direct or already
/// transferred into the callee) propagate only under the
/// matching identity condition; body idioms propagate with an
/// edge class and stay slot-unattributed.  Nonaligned and
/// partial argument-pair records do not re-propagate.
fn edge_transfer_facts(
    callee_cfg: &[String],
    callee_body: &[String],
    callee_transfer: &BTreeMap<String, u8>,
    origin: &[Option<u8>],
    ret_pass: bool,
    trva: i64,
) -> Vec<(String, u8)> {
    // (base fact, hops from callee) for slot facts and body
    // idioms, direct (hops 0) and transferred into the callee.
    let mut arg_facts: Vec<(usize, String, u8)> = Vec::new(); // (pos, kind, hops)
    let mut ret_facts: Vec<(String, u8)> = Vec::new();
    let mut body_facts: Vec<(String, u8)> = Vec::new(); // (idiom, hops)
    let mut note_cfg = |fact: &str, hops: u8| {
        for pos in [0usize, 2] {
            for kind in ["double", "int64", "cmp64"] {
                if fact == format!("arg{pos}-pair-{kind}") {
                    arg_facts.push((pos, kind.to_string(), hops));
                }
            }
        }
        if matches!(fact, "ret-pair" | "ret-pair-int64" | "ret-pair-buffer") {
            ret_facts.push((fact.to_string(), hops));
        }
    };
    for f in callee_cfg {
        note_cfg(f, 0);
    }
    for d in callee_body {
        body_facts.push((d.replace(':', "-"), 0));
    }
    for (fact, hops) in callee_transfer {
        let Some((base, _prov)) = fact.rsplit_once("@x") else {
            continue;
        };
        if let Some(idiom) = base
            .strip_prefix("body-")
            .and_then(|b| b.rsplit_once(":via-").map(|(i, _)| i))
        {
            body_facts.push((idiom.to_string(), *hops));
        } else {
            note_cfg(base, *hops);
        }
    }
    let org = |j: usize| origin.get(j).copied().flatten();
    // Structural pair forwarding on this edge, independent of
    // whether the callee carries a slot fact for the pair.
    let mut pair_forwarded = [0usize, 2].iter().any(|&j| {
        matches!((org(j), org(j + 1)), (Some(o), Some(o2)) if o2 == o + 1 && o % 2 == 0)
    });
    let mut out: Vec<(String, u8)> = Vec::new();
    for (pos, kind, hops) in &arg_facts {
        let (lo, hi) = (org(*pos), org(pos + 1));
        match (lo, hi) {
            (Some(o), Some(o2)) if o2 == o + 1 => {
                pair_forwarded = true;
                if o == 0 || o == 2 {
                    out.push((
                        format!("arg{o}-pair-{kind}@x{trva:x}"),
                        hops + 1,
                    ));
                } else {
                    out.push((
                        format!("arg{o}-pair-{kind}-nonaligned@x{trva:x}"),
                        hops + 1,
                    ));
                }
            }
            (Some(o), _) | (_, Some(o)) => {
                out.push((
                    format!("partial-arg{pos}-pair-{kind}-o{o}@x{trva:x}"),
                    hops + 1,
                ));
            }
            _ => {}
        }
    }
    if ret_pass {
        for (fact, hops) in &ret_facts {
            out.push((format!("{fact}@x{trva:x}"), hops + 1));
        }
    }
    let via = match (ret_pass, pair_forwarded) {
        (true, true) => "ret-argpair",
        (true, false) => "ret",
        (false, true) => "argpair",
        (false, false) => "call",
    };
    for (idiom, hops) in &body_facts {
        out.push((
            format!("body-{idiom}:via-{via}@x{trva:x}"),
            hops + 1,
        ));
    }
    out
}

/// `analyze_module(name, pe_bytes, global_va_map)`.
pub fn analyze_module(
    name: &str,
    pe_bytes: &[u8],
    global_va_map: &HashMap<i64, (String, String)>,
) -> Result<ModuleAnalysis, String> {
    let pe = parse_pe(pe_bytes).map_err(|e| e.0)?;
    Ok(analyze_module_pe(name, &pe, pe_bytes, global_va_map))
}

/// As above with an already-parsed PE (the sweep re-parses nothing).
pub fn analyze_module_pe(
    name: &str,
    pe: &PEFile,
    pe_bytes: &[u8],
    global_va_map: &HashMap<i64, (String, String)>,
) -> ModuleAnalysis {
    let module_lower = name.to_lowercase();
    let exports = &pe.exports;
    let mut exports_by_rva: HashMap<i64, &Export> = HashMap::new();
    for e in exports {
        if e.forwarder.is_none() {
            exports_by_rva.entry((e.rva & !1) as i64).or_insert(e);
        }
    }
    let pdata: PdataResult = parse_pdata(pe, pe_bytes);
    let mut func_starts: BTreeSet<i64> =
        pdata.starts().iter().map(|s| *s as i64).collect();
    for e in exports {
        if e.forwarder.is_none() {
            func_starts.insert((e.rva & !1) as i64);
        }
    }
    if pe.entry_rva != 0 {
        func_starts.insert((pe.entry_rva & !1) as i64);
    }
    let sorted_starts: Vec<i64> = func_starts.iter().copied().collect();
    let iat_map: IatMap = import_iat_map(pe, pe_bytes);
    let pdb = debug_pdb(pe, pe_bytes);
    let image_base = pe.image_base as i64;

    // --- per-start sweep + thunk map ---
    let mut thunk_map: BTreeMap<i64, (String, String)> = BTreeMap::new();
    // Terminal ordinal per thunk start (cycle 121): the IAT
    // ordinal for ordinal imports, -1 for name imports.
    // thunk_map itself keeps its (dll, key) shape for its
    // existing consumers.
    let mut thunk_ord_map: BTreeMap<i64, i64> = BTreeMap::new();
    let mut rbw_by_start: HashMap<i64, RbwInfo> = HashMap::new();
    let mut callee_info: HashMap<i64, CalleeInfo> = HashMap::new();
    for start in &sorted_starts {
        let start = *start;
        let (end, is_thumb) =
            pdata.scan_bounds(start as u32, next_start(&sorted_starts, start) as u32);
        let oc0 = scan_function_owncode(pe, pe_bytes, start as u32, end, is_thumb);
        rbw_by_start.insert(
            start,
            RbwInfo {
                rbw: oc0.rbw_regs.clone(),
                live: oc0.live_at_call.clone(),
                saw_return: oc0.saw_return,
                wrapper_shape: oc0.wrapper_shape.clone(),
                is_thunk: oc0.is_thunk,
                is_tailcall_alias: oc0.is_tailcall_alias,
                calls: oc0.call_live.clone(),
                consume: set(&oc0.rbw_regs),
            },
        );
        callee_info.insert(start, CalleeInfo::from_owncode(&oc0, is_thumb, end as i64));
        if oc0.is_thunk && oc0.thunk_kind == "iat" {
            if let Some(off) = pe.rva_to_offset(start as u32) {
                let code = &pe_bytes[off..(off + 32).min(pe_bytes.len())];
                for ins in disasm_arm(code, pe.image_base.wrapping_add(start as u32)) {
                    let op = format_operands(&ins);
                    if ins.mnemonic == "ldr" && op.contains("[pc") {
                        let rva_off = ins.addr.wrapping_sub(pe.image_base) as i64 - start;
                        let (_lit, val_rva) =
                            literal_target_rva(pe, pe_bytes, start + rva_off, &op, false);
                        if let Some((dll, nm, ordinal)) =
                            val_rva.and_then(|v| iat_map.get(&v))
                        {
                            let key = match nm {
                                Some(n) if !n.is_empty() => n.clone(),
                                _ => format!("Ordinal_{}", ordinal.unwrap_or(0)),
                            };
                            thunk_map.insert(start, (dll.clone(), key));
                            thunk_ord_map.insert(
                                start,
                                ordinal.map(|o| o as i64).unwrap_or(-1),
                            );
                        }
                        break;
                    }
                }
            }
        }
    }

    // --- P8 consumed-set fixpoint ---
    // Deterministic scan order (sorted starts): HashMap key order
    // is randomized per process, and the transfer-deref fixpoint
    // below has a 128-entry detail cap, so scan order decided
    // which details survived the cap (evidence jitter, cycle19 Q7).
    for _round in 0..64 {
        let mut changed = false;
        let mut starts: Vec<i64> = rbw_by_start.keys().copied().collect();
        starts.sort_unstable();
        for start in starts {
            let calls = rbw_by_start[&start].calls.clone();
            let mut cur = rbw_by_start[&start].consume.clone();
            for (tgt_va, live_regs) in &calls {
                let tgt_va = match tgt_va {
                    Some(v) => *v,
                    None => continue,
                };
                let trva = (tgt_va - image_base) & !1;
                if let Some(exp) = exports_by_rva.get(&trva) {
                    if exp.rva & 1 == 1 {
                        continue;
                    }
                }
                let tgt = match rbw_by_start.get(&trva) {
                    Some(t) if !t.is_thunk && !t.is_tailcall_alias => t,
                    _ => continue,
                };
                let add: BTreeSet<u8> =
                    set(live_regs).intersection(&tgt.consume).copied().collect();
                if !add.is_subset(&cur) {
                    cur.extend(add);
                    changed = true;
                }
            }
            rbw_by_start.get_mut(&start).unwrap().consume = cur;
        }
        if !changed {
            break;
        }
    }

    // --- transfer-deref fixpoint ---
    for _round in 0..64 {
        let mut changed = false;
        let mut starts: Vec<i64> = callee_info.keys().copied().collect();
        starts.sort_unstable();
        for start in starts {
            let (calls, origins, cur0, detail0) = {
                let info = &callee_info[&start];
                (
                    info.calls.clone(),
                    info.call_arg_origin.clone(),
                    set(&info.arg_deref),
                    info.arg_deref_detail.clone(),
                )
            };
            let mut cur = cur0.clone();
            let mut detail: std::collections::BTreeSet<String> =
                detail0.iter().cloned().collect();
            for (ci, (tgt_va, _live)) in calls.iter().enumerate() {
                let tgt_va = match tgt_va {
                    Some(v) => *v,
                    None => continue,
                };
                let trva = (tgt_va - image_base) & !1;
                let tgt = match callee_info.get(&trva) {
                    Some(t) if t.saw_return && !t.is_thunk && !t.is_tailcall_alias => t,
                    _ => continue,
                };
                let tderef: BTreeSet<u8> = set(&tgt.arg_deref)
                    .difference(&set(&tgt.arg_deref_subidx))
                    .copied()
                    .collect();
                if tderef.is_empty() || ci >= origins.len() {
                    continue;
                }
                if origins[ci].0 != Some(tgt_va) {
                    continue;
                }
                let org = &origins[ci].1;
                for j in &tderef {
                    if (*j as usize) < org.len() {
                        if let Some(o) = org[*j as usize] {
                            if cur.insert(o) {
                                changed = true;
                            }
                        }
                    }
                }
                // Detail propagation: remap the callee's
                // per-access detail through the argument
                // origin, capped so a widely-forwarded
                // structure cannot blow up the record.
                if detail.len() < 128 {
                    for d in &tgt.arg_deref_detail {
                        let parts: Vec<&str> = d.split(':').collect();
                        if parts.len() != 4 {
                            continue;
                        }
                        let Ok(j) = parts[0].parse::<usize>() else {
                            continue;
                        };
                        if j >= org.len() || !tderef.contains(&(j as u8)) {
                            continue;
                        }
                        if let Some(o) = org[j] {
                            if detail.insert(format!(
                                "{o}:{}:{}:{}",
                                parts[1], parts[2], parts[3]
                            )) {
                                changed = true;
                            }
                        }
                    }
                }
            }
            if cur != cur0 {
                callee_info.get_mut(&start).unwrap().arg_deref = sorted(&cur);
            }
            if detail.len() != detail0.len() {
                callee_info.get_mut(&start).unwrap().arg_deref_detail =
                    detail.into_iter().collect();
            }
        }
        if !changed {
            break;
        }
    }

    // --- extended-identity detail fixpoint (cycle 232, P85
    // record-only) --- Parallel to transfer-deref above with
    // the same callee gate and tderef gate, but identity comes
    // from call_arg_origin_ext (derived/stack/x unified, delta
    // composed by addition, var absorbing) instead of
    // call_arg_origin.  Veto use only: a misattributed entry
    // can only drop a predicate candidate.  No type decision
    // reads this.
    {
        // Preparse ext identity per start: per call, per r0-r3,
        // (pos, delta) entries with delta None = var.
        let mut ext_by_start: HashMap<
            i64,
            Vec<Vec<Vec<(i64, Option<i64>)>>>,
        > = HashMap::new();
        for (start, info) in &callee_info {
            let parsed = info
                .call_arg_origin_ext
                .iter()
                .map(|call| {
                    call.split(',')
                        .map(|entry| {
                            if entry == "-" || entry.is_empty() {
                                Vec::new()
                            } else {
                                entry
                                    .split('+')
                                    .filter_map(|item| {
                                        let (p, d) =
                                            item.split_once(':')?;
                                        Some((
                                            p.parse::<i64>().ok()?,
                                            if d == "var" {
                                                None
                                            } else {
                                                Some(d.parse::<i64>().ok()?)
                                            },
                                        ))
                                    })
                                    .collect()
                            }
                        })
                        .collect()
                })
                .collect();
            ext_by_start.insert(*start, parsed);
        }
        for _round in 0..64 {
            let mut changed = false;
            let mut starts: Vec<i64> = callee_info.keys().copied().collect();
            starts.sort_unstable();
            for start in starts {
                let (calls, cur0) = {
                    let info = &callee_info[&start];
                    (
                        info.calls.clone(),
                        info.arg_deref_detail_ext
                            .iter()
                            .cloned()
                            .collect::<BTreeSet<String>>(),
                    )
                };
                let mut detail = cur0.clone();
                let ext_calls = ext_by_start
                    .get(&start)
                    .cloned()
                    .unwrap_or_default();
                for (ci, (tgt_va, _live)) in calls.iter().enumerate() {
                    let tgt_va = match tgt_va {
                        Some(v) => *v,
                        None => continue,
                    };
                    let trva = (tgt_va - image_base) & !1;
                    let tgt = match callee_info.get(&trva) {
                        Some(t)
                            if t.saw_return
                                && !t.is_thunk
                                && !t.is_tailcall_alias =>
                        {
                            t
                        }
                        _ => continue,
                    };
                    let tderef: BTreeSet<u8> = set(&tgt.arg_deref)
                        .difference(&set(&tgt.arg_deref_subidx))
                        .copied()
                        .collect();
                    if tderef.is_empty() || ci >= ext_calls.len() {
                        continue;
                    }
                    if detail.len() >= 256 {
                        continue;
                    }
                    let org = &ext_calls[ci];
                    for d in &tgt.arg_deref_detail_ext {
                        let parts: Vec<&str> = d.split(':').collect();
                        if parts.len() != 5 {
                            continue;
                        }
                        let Ok(j) = parts[0].parse::<usize>() else {
                            continue;
                        };
                        if j >= org.len()
                            || j > u8::MAX as usize
                            || !tderef.contains(&(j as u8))
                        {
                            continue;
                        }
                        let callee_delta: Option<i64> =
                            if parts[1] == "var" {
                                None
                            } else {
                                match parts[1].parse::<i64>() {
                                    Ok(v) => Some(v),
                                    Err(_) => continue,
                                }
                            };
                        for (pos, odelta) in &org[j] {
                            let delta = match (odelta, callee_delta) {
                                (Some(a), Some(b)) => {
                                    (a + b).to_string()
                                }
                                _ => "var".to_string(),
                            };
                            if detail.insert(format!(
                                "{pos}:{delta}:{}:{}:{}",
                                parts[2], parts[3], parts[4]
                            )) {
                                changed = true;
                            }
                            if detail.len() >= 256 {
                                break;
                            }
                        }
                    }
                }
                if detail.len() != cur0.len() {
                    callee_info
                        .get_mut(&start)
                        .unwrap()
                        .arg_deref_detail_ext =
                        detail.into_iter().collect();
                }
            }
            if !changed {
                break;
            }
        }
    }

    // --- transfer-width fixpoint (cycle 113, P76 record-only) ---
    // Same edge gate as transfer-deref.  Return passthrough is
    // decoded lazily, only for wrappers calling a width-shaped
    // callee, and cached per start.  Facts keep the minimum
    // hop count per (fact, immediate callee) so the same
    // original evidence is one vote however many paths reach it.
    {
        let mut pass_cache: HashMap<i64, BTreeSet<u32>> = HashMap::new();
        for _round in 0..64 {
            let mut changed = false;
            let mut starts: Vec<i64> = callee_info.keys().copied().collect();
            starts.sort_unstable();
            for start in starts {
                let (calls, origins) = {
                    let info = &callee_info[&start];
                    (info.calls.clone(), info.call_arg_origin.clone())
                };
                let mut additions: Vec<(String, u8)> = Vec::new();
                for (ci, (tgt_va, _live)) in calls.iter().enumerate() {
                    let tgt_va = match tgt_va {
                        Some(v) => *v,
                        None => continue,
                    };
                    let trva = (tgt_va - image_base) & !1;
                    if trva == start || ci >= origins.len() {
                        continue;
                    }
                    if origins[ci].0 != Some(tgt_va) {
                        continue;
                    }
                    let (cfg, body, transfer) = match callee_info.get(&trva) {
                        Some(t)
                            if t.saw_return
                                && !t.is_thunk
                                && !t.is_tailcall_alias
                                && (!t.cfg_width.is_empty()
                                    || !t.width_shape.is_empty()
                                    || !t.transfer_width.is_empty()) =>
                        {
                            (
                                t.cfg_width.clone(),
                                t.width_shape.clone(),
                                t.transfer_width.clone(),
                            )
                        }
                        _ => continue,
                    };
                    let pass_targets = pass_cache.entry(start).or_insert_with(|| {
                        let info = &callee_info[&start];
                        if info.is_thumb {
                            return BTreeSet::new();
                        }
                        let size = (info.end_rva - start).min(8192);
                        if size <= 0 {
                            return BTreeSet::new();
                        }
                        let off = match pe.rva_to_offset(start as u32) {
                            Some(o) if o < pe_bytes.len() => o,
                            _ => return BTreeSet::new(),
                        };
                        let code = &pe_bytes
                            [off..(off + size as usize).min(pe_bytes.len())];
                        let decoded = disasm_arm(
                            code,
                            pe.image_base.wrapping_add(start as u32),
                        );
                        crate::cfg_width::ret_passthrough_targets(
                            &decoded, false,
                        )
                    });
                    let ret_pass =
                        pass_targets.contains(&(tgt_va as u32 & !1));
                    additions.extend(edge_transfer_facts(
                        &cfg,
                        &body,
                        &transfer,
                        &origins[ci].1,
                        ret_pass,
                        trva,
                    ));
                }
                if additions.is_empty() {
                    continue;
                }
                let slot = &mut callee_info
                    .get_mut(&start)
                    .unwrap()
                    .transfer_width;
                for (fact, hops) in additions {
                    if hops > 16 {
                        continue;
                    }
                    match slot.get(&fact) {
                        Some(&h) if h <= hops => {}
                        _ => {
                            slot.insert(fact, hops);
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    // --- indirect-transfer attribution fixpoint (cycle 119,
    // record-only) ---
    // Terminal edges are direct calls to an IAT thunk (thunk_map
    // or inline resolution) and indirect calls whose target
    // register was loaded from an IAT slot (exact iat_map hit).
    // Internal edges use the same gate as transfer-deref
    // (saw_return, non-thunk, non-tailcall-alias).  Facts carry
    // the terminal identity (dll, key) and the forwarded
    // argument position under argument-origin identity, plus
    // return-passthrough facts under the CFG condition.  The
    // same (dll, key, terminal_pos, pos) keeps the minimum hop
    // count: one original evidence is one vote however many
    // paths reach it.  No type decision reads this.
    {
        #[derive(Clone)]
        enum Edge {
            Internal(i64, i64), // (trva, tgt_va), gate passed
            Terminal(String, String, i64, &'static str, Option<i64>),
            Other,
        }
        // Resolve every call edge once, deterministically.
        let mut starts: Vec<i64> = callee_info.keys().copied().collect();
        starts.sort_unstable();
        let mut edges_by_start: HashMap<i64, Vec<Edge>> = HashMap::new();
        for start in &starts {
            let info = &callee_info[start];
            let mut edges: Vec<Edge> = Vec::new();
            let mut resolved: Vec<String> = Vec::new();
            for (ci, (tgt_va, _origin)) in info.call_arg_origin.iter().enumerate() {
                let rec = info
                    .call_edge_record
                    .get(ci)
                    .map(|s| s.as_str())
                    .unwrap_or("");
                if let Some(rest) = rec.strip_prefix("indirect:") {
                    let parts: Vec<&str> = rest.split(':').collect();
                    let origin = parts.first().copied().unwrap_or("other");
                    let slot_va: i64 =
                        parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(-1);
                    let hit = if slot_va >= 0 {
                        iat_map.get(&(slot_va - image_base))
                    } else {
                        None
                    };
                    match hit {
                        Some((dll, nm, ordinal)) => {
                            let key = match nm {
                                Some(n) if !n.is_empty() => n.clone(),
                                _ => format!("Ordinal_{}", ordinal.unwrap_or(0)),
                            };
                            resolved.push(format!("iat|{dll}|{key}"));
                            edges.push(Edge::Terminal(
                                dll.clone(),
                                key,
                                ordinal.map(|o| o as i64).unwrap_or(-1),
                                "iat",
                                None,
                            ));
                        }
                        None => {
                            if slot_va >= 0 {
                                resolved.push(format!("indirect-slotmiss|{origin}"));
                            } else {
                                resolved.push(format!("indirect|{origin}"));
                            }
                            edges.push(Edge::Other);
                        }
                    }
                    continue;
                }
                match tgt_va {
                    None => {
                        resolved.push("direct-unresolved".into());
                        edges.push(Edge::Other);
                    }
                    Some(tgt_va) => {
                        let trva = (tgt_va - image_base) & !1;
                        if let Some((dll, key)) = thunk_map.get(&trva) {
                            resolved.push(format!("thunk|{dll}|{key}"));
                            edges.push(Edge::Terminal(
                                dll.clone(),
                                key.clone(),
                                thunk_ord_map.get(&trva).copied().unwrap_or(-1),
                                "thunk",
                                Some(*tgt_va),
                            ));
                        } else if let Some((dll, key, ord)) =
                            resolve_iat_thunk_target(pe, pe_bytes, trva, &iat_map)
                        {
                            resolved.push(format!("thunk|{dll}|{key}"));
                            edges.push(Edge::Terminal(
                                dll,
                                key,
                                ord,
                                "thunk",
                                Some(*tgt_va),
                            ));
                        } else {
                            match callee_info.get(&trva) {
                                Some(t)
                                    if t.saw_return
                                        && !t.is_thunk
                                        && !t.is_tailcall_alias =>
                                {
                                    resolved.push("internal".into());
                                    edges.push(Edge::Internal(trva, *tgt_va));
                                }
                                Some(_) => {
                                    resolved.push("internal-nogate".into());
                                    edges.push(Edge::Other);
                                }
                                None => {
                                    resolved.push("direct-other".into());
                                    edges.push(Edge::Other);
                                }
                            }
                        }
                    }
                }
            }
            callee_info.get_mut(start).unwrap().call_edge_resolved = resolved;
            edges_by_start.insert(*start, edges);
        }
        // Return-passthrough targets, decoded lazily per start
        // that has a terminal-thunk or internal edge.
        let mut pass_cache: HashMap<i64, BTreeSet<u32>> = HashMap::new();
        let mut pass_targets = |start: i64,
                                callee_info: &HashMap<i64, CalleeInfo>,
                                pass_cache: &mut HashMap<i64, BTreeSet<u32>>|
         -> BTreeSet<u32> {
            pass_cache
                .entry(start)
                .or_insert_with(|| {
                    let info = &callee_info[&start];
                    if info.is_thumb {
                        return BTreeSet::new();
                    }
                    let size = (info.end_rva - start).min(8192);
                    if size <= 0 {
                        return BTreeSet::new();
                    }
                    let off = match pe.rva_to_offset(start as u32) {
                        Some(o) if o < pe_bytes.len() => o,
                        _ => return BTreeSet::new(),
                    };
                    let code = &pe_bytes[off..(off + size as usize).min(pe_bytes.len())];
                    let decoded =
                        disasm_arm(code, pe.image_base.wrapping_add(start as u32));
                    crate::cfg_width::ret_passthrough_targets(&decoded, false)
                })
                .clone()
        };
        for _round in 0..64 {
            let mut changed = false;
            for start in &starts {
                let start = *start;
                let edges = edges_by_start[&start].clone();
                if edges.iter().all(|e| matches!(e, Edge::Other)) {
                    continue;
                }
                let origins = callee_info[&start].call_arg_origin.clone();
                let pass = pass_targets(start, &callee_info, &mut pass_cache);
                let mut additions: Vec<((String, String, i64, i64, i64), (u8, String))> =
                    Vec::new();
                for (ci, edge) in edges.iter().enumerate() {
                    let origin = match origins.get(ci) {
                        Some((_, o)) => o,
                        None => continue,
                    };
                    match edge {
                        Edge::Other => {}
                        Edge::Terminal(dll, key, ord, via, tgt_va) => {
                            for (j, o) in origin.iter().enumerate() {
                                if let Some(p) = o {
                                    additions.push((
                                        (
                                            dll.clone(),
                                            key.clone(),
                                            *ord,
                                            j as i64,
                                            *p as i64,
                                        ),
                                        (1, via.to_string()),
                                    ));
                                }
                            }
                            if let Some(va) = tgt_va {
                                if pass.contains(&(*va as u32 & !1)) {
                                    additions.push((
                                        (dll.clone(), key.clone(), *ord, -1, -1),
                                        (1, via.to_string()),
                                    ));
                                }
                            }
                        }
                        Edge::Internal(trva, tgt_va) => {
                            if *trva == start {
                                continue;
                            }
                            let callee_facts: Vec<_> = callee_info
                                .get(trva)
                                .map(|t| {
                                    t.indirect_transfer
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let ret_pass = pass.contains(&(*tgt_va as u32 & !1));
                            for ((dll, key, ord, tpos, cpos), (hops, via)) in callee_facts {
                                if hops >= 8 {
                                    continue;
                                }
                                if cpos < 0 {
                                    if ret_pass {
                                        additions.push((
                                            (dll, key, ord, tpos, -1),
                                            (hops + 1, via),
                                        ));
                                    }
                                } else if (cpos as usize) < origin.len() {
                                    if let Some(p) = origin[cpos as usize] {
                                        additions.push((
                                            (dll, key, ord, tpos, p as i64),
                                            (hops + 1, via),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                if additions.is_empty() {
                    continue;
                }
                let slot = &mut callee_info.get_mut(&start).unwrap().indirect_transfer;
                for (fact, (hops, via)) in additions {
                    match slot.get(&fact) {
                        Some(&(h, _)) if h <= hops => {}
                        _ => {
                            if slot.len() >= 1024 && !slot.contains_key(&fact) {
                                continue;
                            }
                            slot.insert(fact, (hops, via));
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    // --- own-code evidence per export ---
    let mut owncode: Vec<(String, OwnCode)> = Vec::new();
    let mut owncode_idx: HashMap<String, usize> = HashMap::new();
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let start = (e.rva & !1) as i64;
        let (end, is_thumb) = match pdata.by_start.get(&(start as u32)) {
            Some(p) if p.has_exact_end() => (p.end_rva as i64, p.is_thumb()),
            _ => (next_start(&sorted_starts, start), e.rva & 1 == 1),
        };
        let mut oc = scan_function_owncode(pe, pe_bytes, start as u32, end as u32, is_thumb);
        if let Some(info) = callee_info.get(&start) {
            let direct = set(&oc.arg_deref);
            oc.arg_deref = info.arg_deref.clone();
            oc.arg_deref_transfer =
                sorted(&set(&info.arg_deref).difference(&direct).copied().collect());
            let direct_detail: std::collections::BTreeSet<&String> =
                oc.arg_deref_detail.iter().collect();
            oc.arg_deref_detail_transfer = info
                .arg_deref_detail
                .iter()
                .filter(|d| !direct_detail.contains(d))
                .cloned()
                .collect();
            // Extended-identity transfer detail (cycle 232):
            // ext detail minus the direct detail at delta 0.
            let direct_ext: std::collections::BTreeSet<String> = oc
                .arg_deref_detail
                .iter()
                .filter_map(|d| {
                    let p: Vec<&str> = d.split(':').collect();
                    if p.len() == 4 {
                        Some(format!("{}:0:{}:{}:{}", p[0], p[1], p[2], p[3]))
                    } else {
                        None
                    }
                })
                .collect();
            oc.arg_deref_detail_transfer_ext = info
                .arg_deref_detail_ext
                .iter()
                .filter(|d| !direct_ext.contains(*d))
                .cloned()
                .collect();
            oc.transfer_width = info
                .transfer_width
                .iter()
                .map(|(fact, hops)| format!("{fact}h{hops}"))
                .collect();
            oc.indirect_transfer = info
                .indirect_transfer
                .iter()
                .map(|((dll, key, ord, tpos, pos), (hops, via))| {
                    let pos_s = if *pos < 0 {
                        "ret".to_string()
                    } else {
                        pos.to_string()
                    };
                    format!("{dll}|{key}|{ord}|{tpos}|{pos_s}|{hops}|{via}")
                })
                .collect();
            if info.call_edge_resolved.len() == oc.call_arg_origin.len() {
                oc.call_edge_resolved = info.call_edge_resolved.clone();
            }
        }
        let key = export_key(e);
        match owncode_idx.get(&key) {
            Some(&i) => owncode[i].1 = oc,
            None => {
                owncode_idx.insert(key.clone(), owncode.len());
                owncode.push((key, oc));
            }
        }
    }
    let get_oc = |owncode: &Vec<(String, OwnCode)>, key: &str| -> Option<usize> {
        owncode.iter().position(|(k, _)| k == key)
    };

    // --- P4 tail-call alias fixpoint ---
    for _round in 0..4 {
        let mut progress = false;
        for e in exports {
            if e.forwarder.is_some() {
                continue;
            }
            let key = export_key(e);
            let idx = match get_oc(&owncode, &key) {
                Some(i) => i,
                None => continue,
            };
            if !owncode[idx].1.is_tailcall_alias || owncode[idx].1.alias_argc.is_some() {
                continue;
            }
            let tgt_va = match owncode[idx].1.alias_target_va {
                Some(v) => v,
                None => continue,
            };
            let res = resolve_alias_chain(
                pe,
                pe_bytes,
                tgt_va,
                &sorted_starts,
                &exports_by_rva,
                e.rva & 1 == 1,
            );
            let (tgt_rva, tgt_key) = match res {
                Some(r) => r,
                None => continue,
            };
            owncode[idx].1.alias_target_rva = Some(tgt_rva);
            owncode[idx].1.alias_target_key = tgt_key.clone();
            let tgt: OwnCode = match tgt_key.as_ref().and_then(|k| get_oc(&owncode, k)) {
                Some(ti) => owncode[ti].1.clone(),
                None => {
                    let (tgt_end, tgt_thumb) = match pdata.by_start.get(&(tgt_rva as u32)) {
                        Some(p) if p.has_exact_end() => (p.end_rva as i64, p.is_thumb()),
                        _ => (next_start(&sorted_starts, tgt_rva), e.rva & 1 == 1),
                    };
                    scan_function_owncode(
                        pe,
                        pe_bytes,
                        tgt_rva as u32,
                        tgt_end as u32,
                        tgt_thumb,
                    )
                }
            };
            let tgt_argc = tgt.argc;
            let entry = &mut owncode[idx].1;
            if tgt_argc.is_none() && tgt.alias_argc.is_some() {
                entry.alias_argc_reg = tgt.alias_argc_reg;
                entry.alias_argc_stack = tgt.alias_argc_stack;
                entry.alias_target_rbw = tgt.alias_target_rbw.clone();
                entry.alias_returns_value = tgt.alias_returns_value;
                entry.alias_returns_boolish = tgt.alias_returns_boolish;
                entry.alias_returns_ptr = tgt.alias_returns_ptr;
                entry.alias_returns_arg0 = tgt.alias_returns_arg0;
                entry.alias_saw_return = tgt.alias_saw_return;
                entry.alias_arg_deref = tgt.alias_arg_deref.clone();
                entry.alias_stack_ptr = tgt.alias_stack_ptr.clone();
                entry.alias_argc = tgt.alias_argc;
            } else {
                entry.alias_argc_reg = tgt.argc_reg;
                entry.alias_argc_stack = Some(tgt.argc_stack);
                if tgt_argc.is_some() {
                    let mut rbw = tgt.rbw_regs.clone();
                    rbw.sort_unstable();
                    entry.alias_target_rbw = Some(rbw);
                }
                entry.alias_returns_value = Some(tgt.returns_value);
                entry.alias_returns_boolish = Some(tgt.returns_boolish);
                entry.alias_returns_ptr = Some(tgt.returns_ptr);
                entry.alias_returns_arg0 = Some(tgt.returns_arg0);
                entry.alias_saw_return = Some(tgt.saw_return);
                entry.alias_arg_deref = Some(tgt.arg_deref.clone());
                entry.alias_stack_ptr = Some(tgt.stack_ptr.clone());
                entry.alias_argc = tgt_argc;
            }
            if owncode[idx].1.alias_argc.is_some() {
                progress = true;
            }
        }
        if !progress {
            break;
        }
    }

    // --- round-20 count-field rule ---
    {
        let skip: HashSet<String> = owncode
            .iter()
            .filter(|(_, oc)| oc.is_thunk || oc.is_tailcall_alias)
            .map(|(k, _)| k.clone())
            .collect();
        let cf = apply_count_field_rule(pe, pe_bytes, &pdata, &sorted_starts, exports, &skip);
        for (key, (rf, rcf)) in cf {
            if let Some(i) = get_oc(&owncode, &key) {
                owncode[i].1.returns_field = rf;
                owncode[i].1.returns_count_field = rcf;
            }
        }
    }

    // --- P6 callee-aware sealing ---
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        let idx = match get_oc(&owncode, &key) {
            Some(i) => i,
            None => continue,
        };
        {
            let entry = &owncode[idx].1;
            if entry.sealed_zero
                || entry.argc.is_some()
                || entry.alias_argc.is_some()
                || entry.is_thunk
                || entry.is_tailcall_alias
                || entry.saw_tailcall
                || !entry.saw_return
                || entry.argc_stack != 0
                || !entry.rbw_regs.is_empty()
                || entry.live_at_call.is_empty()
                || e.rva & 1 == 1
                || entry.call_live.is_empty()
            {
                continue;
            }
        }
        let call_live = owncode[idx].1.call_live.clone();
        let mut sealed = true;
        for (tgt_va, live_regs) in &call_live {
            let live = set(live_regs);
            if live.is_empty() {
                continue;
            }
            let tgt_va = match tgt_va {
                Some(v) => *v,
                None => {
                    sealed = false;
                    break;
                }
            };
            let trva = (tgt_va - image_base) & !1;
            if let Some(exp) = exports_by_rva.get(&trva) {
                if exp.rva & 1 == 1 {
                    sealed = false;
                    break;
                }
            }
            let info = match rbw_by_start.get(&trva) {
                Some(i) if i.saw_return && !i.is_thunk && !i.is_tailcall_alias => i,
                _ => {
                    sealed = false;
                    break;
                }
            };
            let leak: BTreeSet<u8> = set(&info.rbw).union(&set(&info.live)).copied().collect();
            if !leak.is_disjoint(&live) {
                sealed = false;
                break;
            }
        }
        if sealed {
            owncode[idx].1.sealed_zero = true;
            owncode[idx].1.sealed_via_callee = true;
        }
    }

    // --- callers per callee RVA ---
    let mut callers_by_callee: HashMap<i64, BTreeSet<i64>> = HashMap::new();
    for (start, info) in &rbw_by_start {
        for (tgt_va, _live) in &info.calls {
            if let Some(tgt_va) = tgt_va {
                let trva = (tgt_va - image_base) & !1;
                callers_by_callee.entry(trva).or_default().insert(*start);
            }
        }
    }

    // --- P8 wrapper pass-through ---
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        let idx = match get_oc(&owncode, &key) {
            Some(i) => i,
            None => continue,
        };
        let (own_argc, call_live) = {
            let entry = &owncode[idx].1;
            if entry.is_thunk
                || entry.is_tailcall_alias
                || entry.saw_tailcall
                || !entry.saw_return
                || entry.argc.is_none()
                || entry.argc_stack != 0
                || e.rva & 1 == 1
                || entry.call_live.is_empty()
            {
                continue;
            }
            (entry.argc.unwrap(), entry.call_live.clone())
        };
        let mut best: Option<(i64, i64, Vec<u8>, Vec<u8>, bool, bool)> = None;
        for (tgt_va, live_regs) in &call_live {
            let tgt_va = match tgt_va {
                Some(v) => *v,
                None => continue,
            };
            let trva = (tgt_va - image_base) & !1;
            if let Some(exp) = exports_by_rva.get(&trva) {
                if exp.rva & 1 == 1 {
                    continue;
                }
            }
            let info = match rbw_by_start.get(&trva) {
                Some(i) if i.saw_return && !i.is_thunk && !i.is_tailcall_alias => i,
                _ => continue,
            };
            let consumed = &info.consume;
            if consumed.is_empty() {
                continue;
            }
            let k = *consumed.iter().max().unwrap() as i64 + 1;
            if !is_prefix(consumed, k as u8) || k <= own_argc {
                continue;
            }
            let forwarded: BTreeSet<u8> =
                set(live_regs).intersection(consumed).copied().collect();
            if !forwarded.iter().any(|r| *r as i64 >= own_argc && (*r as i64) < k) {
                continue;
            }
            if best.as_ref().map(|b| k > b.0).unwrap_or(true) {
                best = Some((
                    k,
                    trva,
                    sorted(&forwarded),
                    sorted(consumed),
                    *consumed == set(&info.rbw),
                    callers_by_callee.get(&trva).map(|s| s.len()).unwrap_or(0) == 1,
                ));
            }
        }
        if let Some((k, trva, fwd, consumed, direct, single)) = best {
            let entry = &mut owncode[idx].1;
            entry.passthrough_argc = Some(k);
            entry.passthrough_target_rva = Some(trva);
            entry.passthrough_forwarded = Some(fwd);
            entry.passthrough_consumed = Some(consumed);
            entry.passthrough_direct = Some(direct);
            entry.passthrough_single_caller = Some(single);
        }
    }

    // --- P8b pass-through for own-argc-None wrappers ---
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        let idx = match get_oc(&owncode, &key) {
            Some(i) => i,
            None => continue,
        };
        let call_live = {
            let entry = &owncode[idx].1;
            if entry.passthrough_argc.is_some()
                || entry.is_thunk
                || entry.is_tailcall_alias
                || entry.saw_tailcall
                || !entry.saw_return
                || entry.argc.is_some()
                || entry.alias_argc.is_some()
                || entry.argc_stack != 0
                || e.rva & 1 == 1
                || entry.call_live.is_empty()
            {
                continue;
            }
            entry.call_live.clone()
        };
        let mut forwarded_union: BTreeSet<u8> = BTreeSet::new();
        let mut direct_union: BTreeSet<u8> = BTreeSet::new();
        let mut best_tgt: Option<i64> = None;
        let mut best_reg: i64 = -1;
        let mut best_direct_tgt: Option<i64> = None;
        let mut best_direct_reg: i64 = -1;
        let mut contrib_calls: Vec<(i64, Vec<u8>)> = Vec::new();
        let mut direct_calls: Vec<(i64, Vec<u8>)> = Vec::new();
        for (tgt_va, live_regs) in &call_live {
            let tgt_va = match tgt_va {
                Some(v) => *v,
                None => continue,
            };
            let trva = (tgt_va - image_base) & !1;
            if let Some(exp) = exports_by_rva.get(&trva) {
                if exp.rva & 1 == 1 {
                    continue;
                }
            }
            let info = match rbw_by_start.get(&trva) {
                Some(i) if i.saw_return && !i.is_thunk && !i.is_tailcall_alias => i,
                _ => continue,
            };
            if info.consume.is_empty() {
                continue;
            }
            let fwd: BTreeSet<u8> =
                set(live_regs).intersection(&info.consume).copied().collect();
            if !fwd.is_empty() {
                forwarded_union.extend(&fwd);
                let mut lv = live_regs.clone();
                lv.sort_unstable();
                contrib_calls.push((trva, lv));
                let top = *fwd.iter().max().unwrap() as i64;
                if top > best_reg {
                    best_reg = top;
                    best_tgt = Some(trva);
                }
            }
            let fwd_direct: BTreeSet<u8> =
                set(live_regs).intersection(&set(&info.rbw)).copied().collect();
            if !fwd_direct.is_empty() {
                direct_union.extend(&fwd_direct);
                let mut lv = live_regs.clone();
                lv.sort_unstable();
                direct_calls.push((trva, lv));
                let top = *fwd_direct.iter().max().unwrap() as i64;
                if top > best_direct_reg {
                    best_direct_reg = top;
                    best_direct_tgt = Some(trva);
                }
            }
        }
        if forwarded_union.is_empty() {
            continue;
        }
        let k = *forwarded_union.iter().max().unwrap() as i64 + 1;
        if is_prefix(&forwarded_union, k as u8) {
            let entry = &mut owncode[idx].1;
            entry.passthrough_argc = Some(k);
            entry.passthrough_target_rva = best_tgt;
            entry.passthrough_forwarded = Some(sorted(&forwarded_union));
            entry.passthrough_consumed = Some(sorted(&forwarded_union));
            entry.passthrough_calls = Some(contrib_calls);
            continue;
        }
        if direct_union.is_empty() {
            continue;
        }
        let k_direct = *direct_union.iter().max().unwrap() as i64 + 1;
        if !is_prefix(&direct_union, k_direct as u8) {
            continue;
        }
        let gapped: BTreeSet<u8> =
            forwarded_union.difference(&direct_union).copied().collect();
        if gapped.iter().any(|g| {
            (*g > 0 && forwarded_union.contains(&(g - 1)))
                || forwarded_union.contains(&(g + 1))
        }) {
            continue;
        }
        let entry = &mut owncode[idx].1;
        entry.passthrough_argc = Some(k_direct);
        entry.passthrough_target_rva = best_direct_tgt;
        entry.passthrough_forwarded = Some(sorted(&direct_union));
        entry.passthrough_consumed = Some(sorted(&forwarded_union));
        entry.passthrough_calls = Some(direct_calls);
        entry.passthrough_gapped_direct = Some(true);
    }

    // --- round-21 shared-callee unanimity ---
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        let idx = match get_oc(&owncode, &key) {
            Some(i) => i,
            None => continue,
        };
        let (tgt, consumed, own_argc, forwarded) = {
            let entry = &owncode[idx].1;
            if entry.passthrough_argc.is_none()
                || entry.passthrough_direct != Some(true)
                || entry.passthrough_single_caller == Some(true)
                || entry.argc.is_none()
            {
                continue;
            }
            let tgt = match entry.passthrough_target_rva {
                Some(t) => t,
                None => continue,
            };
            let consumed = set(entry.passthrough_consumed.as_deref().unwrap_or(&[]));
            if consumed.is_empty() {
                continue;
            }
            (
                tgt,
                consumed,
                entry.argc.unwrap(),
                set(entry.passthrough_forwarded.as_deref().unwrap_or(&[])),
            )
        };
        let callers = match callers_by_callee.get(&tgt) {
            Some(c) if c.len() >= 2 => c.clone(),
            _ => continue,
        };
        let mut shared_k: Option<i64> = None;
        let mut shared_ok = true;
        for s in &callers {
            let info = match callee_info.get(s) {
                Some(i)
                    if !i.is_thunk
                        && !i.is_tailcall_alias
                        && i.saw_return
                        && i.argc_stack == 0
                        && !i.is_thumb =>
                {
                    i
                }
                _ => {
                    shared_ok = false;
                    break;
                }
            };
            let mut live_s: BTreeSet<u8> = BTreeSet::new();
            for (tgt_va, lv) in &info.calls {
                if let Some(tgt_va) = tgt_va {
                    if (tgt_va - image_base) & !1 == tgt {
                        live_s.extend(lv.iter().copied());
                    }
                }
            }
            let union_s: BTreeSet<u8> = match info.argc {
                None => live_s.intersection(&consumed).copied().collect(),
                Some(a) => (0..a as u8)
                    .collect::<BTreeSet<u8>>()
                    .union(&live_s.intersection(&consumed).copied().collect())
                    .copied()
                    .collect(),
            };
            if union_s.is_empty() {
                shared_ok = false;
                break;
            }
            let k_s = *union_s.iter().max().unwrap() as i64 + 1;
            if !is_prefix(&union_s, k_s as u8) {
                shared_ok = false;
                break;
            }
            match shared_k {
                None => shared_k = Some(k_s),
                Some(prev) if prev != k_s => {
                    shared_ok = false;
                    break;
                }
                _ => {}
            }
        }
        if !shared_ok || shared_k.is_none() {
            continue;
        }
        let union_e: BTreeSet<u8> = (0..own_argc as u8)
            .collect::<BTreeSet<u8>>()
            .union(&forwarded)
            .copied()
            .collect();
        let k_e = if union_e.is_empty() {
            own_argc
        } else {
            *union_e.iter().max().unwrap() as i64 + 1
        };
        if !is_prefix(&union_e, k_e as u8) || Some(k_e) != shared_k {
            continue;
        }
        owncode[idx].1.passthrough_shared_unanimous = Some(true);
        owncode[idx].1.passthrough_shared_k = shared_k;
    }

    // --- round-12 internal callee / setup tail call ---
    internal_callee_pass(
        pe,
        pe_bytes,
        &pdata,
        &sorted_starts,
        &exports_by_rva,
        exports,
        &rbw_by_start,
        &mut callee_info,
        &mut owncode,
    );

    // --- jump-through call liveness ---
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        let idx = match get_oc(&owncode, &key) {
            Some(i) => i,
            None => continue,
        };
        let call_live = owncode[idx].1.call_live.clone();
        let mut jtl: BTreeSet<u8> = BTreeSet::new();
        let mut jt_targets: Vec<(i64, String, String)> = Vec::new();
        for (tgt_va, live_regs) in &call_live {
            let live = set(live_regs);
            if let Some(tgt_va) = tgt_va {
                let trva = (tgt_va - image_base) & !1;
                if let Some(hit) = thunk_map.get(&trva) {
                    jt_targets.push((*tgt_va, hit.0.clone(), hit.1.clone()));
                } else if let Some(inline) =
                    resolve_iat_thunk_target(pe, pe_bytes, trva, &iat_map)
                {
                    jt_targets.push((*tgt_va, inline.0, inline.1));
                }
            }
            if live.is_empty() {
                continue;
            }
            let tgt_va = match tgt_va {
                Some(v) => *v,
                None => {
                    jtl.extend(&live);
                    continue;
                }
            };
            let trva = (tgt_va - image_base) & !1;
            let unverifiable = match rbw_by_start.get(&trva) {
                None => true,
                Some(info) => {
                    !info.saw_return
                        || info.is_thunk
                        || info.is_tailcall_alias
                        || info.wrapper_shape == "thunk"
                        || info.wrapper_shape == "tailcall-alias"
                }
            };
            if unverifiable {
                jtl.extend(&live);
            }
        }
        owncode[idx].1.jumpthrough_call_live = sorted(&jtl);
        owncode[idx].1.jumpthrough_targets = jt_targets;
    }

    // --- call sites ---
    let callsites = scan_callsites(
        pe,
        pe_bytes,
        &module_lower,
        &exports_by_rva,
        &iat_map,
        &func_starts,
        global_va_map,
    );

    let format_occurrences =
        crate::format_string::scan_format_occurrences(pe, pe_bytes);
    let rtti_classes = crate::rtti::scan_rtti(pe, pe_bytes);

    ModuleAnalysis {
        module: module_lower,
        exports: exports
            .iter()
            .map(|e| ExportInfo {
                key: export_key(e),
                ordinal: e.ordinal,
                rva: e.rva,
                name: e.name.clone(),
                forwarder: e.forwarder.clone(),
            })
            .collect(),
        owncode,
        callsites,
        format_occurrences,
        rtti_classes,
        thunk_map,
        pdb,
        n_funcs: sorted_starts.len(),
    }
}

// ---------------------------------------------------------------------------
// Round-12 internal callee / setup tail call
// ---------------------------------------------------------------------------

struct IcWrapper {
    calls: Vec<(Option<i64>, Vec<u8>)>,
    call_const_regs: Vec<(Option<i64>, Vec<u8>)>,
    call_synth_addr_regs: Vec<(Option<i64>, Vec<u8>)>,
    call_synth_addr_bases: Vec<(Option<i64>, Vec<(u8, i64)>)>,
    call_stack_stores: Vec<(Option<i64>, Vec<(i64, String, Option<i64>)>)>,
    argc_stack: i64,
    rbw: Vec<u8>,
}

impl IcWrapper {
    fn from_owncode(oc: &OwnCode) -> Self {
        IcWrapper {
            calls: oc.call_live.clone(),
            call_const_regs: oc.call_const_regs.clone(),
            call_synth_addr_regs: oc.call_synth_addr_regs.clone(),
            call_synth_addr_bases: oc.call_synth_addr_bases.clone(),
            call_stack_stores: oc.call_stack_stores.clone(),
            argc_stack: oc.argc_stack,
            rbw: oc.rbw_regs.clone(),
        }
    }
    fn from_callee(info: &CalleeInfo) -> Self {
        IcWrapper {
            calls: info.calls.clone(),
            call_const_regs: info.call_const_regs.clone(),
            call_synth_addr_regs: info.call_synth_addr_regs.clone(),
            call_synth_addr_bases: info.call_synth_addr_bases.clone(),
            call_stack_stores: info.call_stack_stores.clone(),
            argc_stack: info.argc_stack,
            rbw: info.rbw.clone(),
        }
    }
}

struct IcHop {
    fwd: BTreeSet<u8>,
    synth: BTreeSet<u8>,
    fwd_stack: BTreeSet<i64>,
    created: BTreeSet<i64>,
    wrapper_argc: i64,
}

/// `_ic_forwarding_call`.
fn ic_forwarding_call(w: &IcWrapper) -> Option<i64> {
    let mut fwd: Vec<i64> = Vec::new();
    for (i, (tva, live)) in w.calls.iter().enumerate() {
        let crs: BTreeSet<u8> = if i < w.call_const_regs.len() {
            set(&w.call_const_regs[i].1)
        } else {
            BTreeSet::new()
        };
        let sts: &[(i64, String, Option<i64>)] = if i < w.call_stack_stores.len() {
            &w.call_stack_stores[i].1
        } else {
            &[]
        };
        let null = live.is_empty()
            && [0u8, 1, 2, 3].iter().all(|r| crs.contains(r))
            && sts.iter().all(|(_, k, _)| k == "const" || k == "other");
        if null {
            continue;
        }
        match tva {
            Some(v) => fwd.push(*v),
            None => return None,
        }
    }
    if fwd.len() == 1 {
        return Some(fwd[0]);
    }
    if !fwd.is_empty() {
        return None;
    }
    if w.calls.len() == 1 {
        return w.calls[0].0;
    }
    None
}

/// `_ic_derive_vs`.
fn ic_derive_vs(
    wrapper: &IcWrapper,
    consume: &BTreeSet<u8>,
    m: i64,
    tgt_va: i64,
    allow_empty: bool,
) -> Option<IcHop> {
    let sites: Vec<&(Option<i64>, Vec<u8>)> =
        wrapper.calls.iter().filter(|c| c.0 == Some(tgt_va)).collect();
    if sites.len() != 1 {
        return None;
    }
    if consume.is_empty() && !allow_empty {
        return None;
    }
    let live = set(&sites[0].1);
    let fwd: BTreeSet<u8> = live.intersection(consume).copied().collect();
    let pick = |lists: &[(Option<i64>, Vec<u8>)]| -> BTreeSet<u8> {
        for (tva, regs) in lists {
            if *tva == Some(tgt_va) {
                return set(regs);
            }
        }
        BTreeSet::new()
    };
    let const_regs = pick(&wrapper.call_const_regs);
    let synth_addr_regs = pick(&wrapper.call_synth_addr_regs);
    let stores: Vec<(i64, String, Option<i64>)> = wrapper
        .call_stack_stores
        .iter()
        .find(|(tva, _)| *tva == Some(tgt_va))
        .map(|(_, s)| s.clone())
        .unwrap_or_default();
    let synth: BTreeSet<u8> = const_regs
        .union(&synth_addr_regs)
        .copied()
        .collect::<BTreeSet<u8>>()
        .intersection(consume)
        .copied()
        .collect::<BTreeSet<u8>>()
        .difference(&fwd)
        .copied()
        .collect();
    if fwd.union(&synth).copied().collect::<BTreeSet<u8>>() != *consume {
        return None;
    }
    let f = fwd.len() as u8;
    if !is_prefix(&fwd, f) {
        return None;
    }
    let s = synth.len() as u8;
    if synth != (f..f + s).collect::<BTreeSet<u8>>() {
        return None;
    }
    let mut last_store: BTreeMap<i64, (String, Option<i64>)> = BTreeMap::new();
    for (slot, kind, detail) in &stores {
        last_store.insert(*slot, (kind.clone(), *detail));
    }
    let mut fwd_stack: BTreeSet<i64> = BTreeSet::new();
    let mut created: BTreeSet<i64> = BTreeSet::new();
    for slot in 0..m {
        let (kind, detail) = last_store.get(&slot)?;
        match kind.as_str() {
            "stack" => {
                fwd_stack.insert((*detail)?);
            }
            "const" | "other" => {
                created.insert(slot);
            }
            _ => return None,
        }
    }
    let bases: Vec<(u8, i64)> = wrapper
        .call_synth_addr_bases
        .iter()
        .find(|(tva, _)| *tva == Some(tgt_va))
        .map(|(_, b)| b.clone())
        .unwrap_or_default();
    let mut struct_slots: BTreeSet<i64> = BTreeSet::new();
    for (_reg, base) in &bases {
        if *base < m {
            continue;
        }
        let mut run = *base;
        while last_store.contains_key(&run) {
            struct_slots.insert(run);
            run += 1;
        }
    }
    for (slot, (kind, _detail)) in &last_store {
        if *slot < m {
            continue;
        }
        if kind != "const" && kind != "other" {
            return None;
        }
        if !struct_slots.contains(slot) {
            return None;
        }
    }
    let n = fwd_stack.len() as i64;
    if fwd_stack != (0..n).collect::<BTreeSet<i64>>() {
        return None;
    }
    if last_store
        .iter()
        .filter(|(k, v)| **k < m && v.0 == "stack")
        .count() as i64
        != n
    {
        return None;
    }
    if created != (n..m).collect::<BTreeSet<i64>>() {
        return None;
    }
    let wrapper_argc = apcs_total_argc(Some(f as i64), n);
    if wrapper.argc_stack != n {
        return None;
    }
    if !set(&wrapper.rbw).is_subset(&fwd) {
        return None;
    }
    Some(IcHop {
        fwd,
        synth,
        fwd_stack,
        created,
        wrapper_argc,
    })
}

#[allow(clippy::too_many_arguments)]
fn internal_callee_pass(
    pe: &PEFile,
    pe_bytes: &[u8],
    pdata: &PdataResult,
    sorted_starts: &[i64],
    exports_by_rva: &HashMap<i64, &Export>,
    exports: &[Export],
    rbw_by_start: &HashMap<i64, RbwInfo>,
    callee_info: &mut HashMap<i64, CalleeInfo>,
    owncode: &mut [(String, OwnCode)],
) {
    let image_base = pe.image_base as i64;
    let scan_target = |callee_info: &mut HashMap<i64, CalleeInfo>,
                       trva: i64,
                       caller_thumb: bool|
     -> CalleeInfo {
        if let Some(got) = callee_info.get(&trva) {
            return got.clone();
        }
        let (tgt_end, tgt_thumb) = match pdata.by_start.get(&(trva as u32)) {
            Some(p) if p.has_exact_end() => (p.end_rva as i64, p.is_thumb()),
            _ => (next_start(sorted_starts, trva), caller_thumb),
        };
        let oc = scan_function_owncode(pe, pe_bytes, trva as u32, tgt_end as u32, tgt_thumb);
        let got = CalleeInfo::from_owncode(&oc, tgt_thumb, tgt_end);
        callee_info.insert(trva, got.clone());
        got
    };
    let oc_idx = |owncode: &[(String, OwnCode)], key: &str| -> Option<usize> {
        owncode.iter().position(|(k, _)| k == key)
    };

    // Phase 1: collect targets.
    let mut ic_targets: BTreeSet<(i64, bool)> = BTreeSet::new();
    for e in exports {
        if e.forwarder.is_some() || e.rva & 1 == 1 {
            continue;
        }
        let idx = match oc_idx(owncode, &export_key(e)) {
            Some(i) => i,
            None => continue,
        };
        let entry = &owncode[idx].1;
        if entry.is_thunk || entry.is_tailcall_alias || entry.saw_tailcall {
            continue;
        }
        let w = IcWrapper::from_owncode(entry);
        if let Some(ftva) = ic_forwarding_call(&w) {
            if entry.saw_return {
                ic_targets.insert(((ftva - image_base) & !1, false));
            }
        } else if entry.call_live.is_empty()
            && !entry.saw_return
            && entry.argc.is_none()
            && entry.argc_stack == 0
            && entry.frame_bytes == 0
        {
            if let Some(tva) = entry.tail_b_target_va {
                ic_targets.insert(((tva - image_base) & !1, false));
            }
        }
    }
    // Stub-chain worklist (at most 2 stub hops).
    let mut pending: BTreeSet<(i64, bool)> = ic_targets.clone();
    let mut done: BTreeSet<(i64, bool)> = BTreeSet::new();
    for _round in 0..3 {
        let mut new: BTreeSet<(i64, bool)> = BTreeSet::new();
        for (trva, cthumb) in pending.difference(&done).copied().collect::<Vec<_>>() {
            done.insert((trva, cthumb));
            let info = scan_target(callee_info, trva, cthumb);
            if info.wrapper_shape == "stub" && info.saw_return {
                if info.calls.len() == 1 {
                    if let Some(nva) = info.calls[0].0 {
                        let nrva = (nva - image_base) & !1;
                        if !done.contains(&(nrva, false)) {
                            new.insert((nrva, false));
                        }
                    }
                }
            }
        }
        pending.extend(new.iter().copied());
        if new.is_empty() {
            break;
        }
    }
    // Phase 2: close consume over callee_info.
    for (start, info) in callee_info.iter_mut() {
        info.consume = match rbw_by_start.get(start) {
            Some(r) => r.consume.clone(),
            None => set(&info.rbw),
        };
    }
    for _round in 0..16 {
        let mut changed = false;
        let mut starts: Vec<i64> = callee_info.keys().copied().collect();
        starts.sort_unstable();
        for start in starts {
            let calls = callee_info[&start].calls.clone();
            let mut cur = callee_info[&start].consume.clone();
            for (tgt_va, live_regs) in &calls {
                let tgt_va = match tgt_va {
                    Some(v) => *v,
                    None => continue,
                };
                let trva = (tgt_va - image_base) & !1;
                if let Some(exp) = exports_by_rva.get(&trva) {
                    if exp.rva & 1 == 1 {
                        continue;
                    }
                }
                let tgt = match callee_info.get(&trva) {
                    Some(t) if !t.is_thunk && !t.is_tailcall_alias => t,
                    _ => continue,
                };
                let add: BTreeSet<u8> =
                    set(live_regs).intersection(&tgt.consume).copied().collect();
                if !add.is_subset(&cur) {
                    cur.extend(add);
                    changed = true;
                }
            }
            callee_info.get_mut(&start).unwrap().consume = cur;
        }
        if !changed {
            break;
        }
    }
    // Phase 3: per-export derivation.
    for e in exports {
        if e.forwarder.is_some() || e.rva & 1 == 1 {
            continue;
        }
        let idx = match oc_idx(owncode, &export_key(e)) {
            Some(i) => i,
            None => continue,
        };
        {
            let entry = &owncode[idx].1;
            if entry.is_thunk || entry.is_tailcall_alias || entry.saw_tailcall {
                continue;
            }
        }
        let wrapper = IcWrapper::from_owncode(&owncode[idx].1);
        let saw_return = owncode[idx].1.saw_return;
        if let (Some(tgt_va), true) = (ic_forwarding_call(&wrapper), saw_return) {
            let trva = (tgt_va - image_base) & !1;
            let tgt = scan_target(callee_info, trva, false);
            if tgt.wrapper_shape == "stub"
                && tgt.saw_return
                && !tgt.is_thunk
                && !tgt.is_tailcall_alias
            {
                if let Some(chained) = ic_chain(
                    pe,
                    pe_bytes,
                    pdata,
                    sorted_starts,
                    exports_by_rva,
                    callee_info,
                    &wrapper,
                    &tgt,
                    trva,
                    tgt_va,
                ) {
                    owncode[idx].1.internal_callee = Some(chained);
                }
                continue;
            }
            if !tgt.saw_return
                || tgt.is_thunk
                || tgt.is_tailcall_alias
                || tgt.wrapper_shape != "none"
            {
                continue;
            }
            let m = tgt.argc_stack;
            if tgt.consume.is_empty() {
                continue;
            }
            let hop = match ic_derive_vs(&wrapper, &tgt.consume, m, tgt_va, false) {
                Some(h) => h,
                None => continue,
            };
            let (f, s) = (hop.fwd.len() as i64, hop.synth.len() as i64);
            owncode[idx].1.internal_callee = Some(Json::Obj(vec![
                ("target_rva".into(), Json::int(trva)),
                (
                    "target_key".into(),
                    exports_by_rva
                        .get(&trva)
                        .map(|x| Json::str(&export_key(x)))
                        .unwrap_or(Json::Null),
                ),
                ("callee_argc".into(), Json::int(apcs_total_argc(Some(f + s), m))),
                ("callee_argc_reg".into(), Json::int(f + s)),
                ("callee_argc_stack".into(), Json::int(m)),
                ("wrapper_argc".into(), Json::int(hop.wrapper_argc)),
                ("forwarded_regs".into(), u8_arr(&sorted(&hop.fwd))),
                ("synth_regs".into(), u8_arr(&sorted(&hop.synth))),
                (
                    "forwarded_stack".into(),
                    i64_arr(&hop.fwd_stack.iter().copied().collect::<Vec<_>>()),
                ),
                (
                    "created_stack".into(),
                    i64_arr(&hop.created.iter().copied().collect::<Vec<_>>()),
                ),
                ("callee_shape".into(), Json::str(&tgt.wrapper_shape)),
            ]));
        } else {
            let entry = &owncode[idx].1;
            if !(entry.call_live.is_empty()
                && !entry.saw_return
                && entry.argc.is_none()
                && entry.argc_stack == 0
                && entry.frame_bytes == 0
                && entry.tail_b_target_va.is_some())
            {
                continue;
            }
            let tgt_va = entry.tail_b_target_va.unwrap();
            let setup_const = set(&entry.tail_b_setup_const);
            let setup_written = set(&entry.tail_b_setup_written);
            let trva = (tgt_va - image_base) & !1;
            let tgt = scan_target(callee_info, trva, false);
            if !tgt.saw_return
                || tgt.is_thunk
                || tgt.is_tailcall_alias
                || tgt.wrapper_shape != "none"
                || tgt.argc_stack != 0
                || tgt.consume.is_empty()
            {
                continue;
            }
            let synth: BTreeSet<u8> =
                setup_const.intersection(&tgt.consume).copied().collect();
            let wargs: BTreeSet<u8> =
                tgt.consume.difference(&synth).copied().collect();
            if !wargs.is_disjoint(&setup_written) {
                continue;
            }
            let k = if wargs.is_empty() {
                0
            } else {
                *wargs.iter().max().unwrap() as i64 + 1
            };
            if !is_prefix(&wargs, k as u8) {
                continue;
            }
            owncode[idx].1.setup_tailcall = Some(Json::Obj(vec![
                ("target_rva".into(), Json::int(trva)),
                (
                    "target_key".into(),
                    exports_by_rva
                        .get(&trva)
                        .map(|x| Json::str(&export_key(x)))
                        .unwrap_or(Json::Null),
                ),
                ("wrapper_argc".into(), Json::int(apcs_total_argc(Some(k), 0))),
                (
                    "target_argc".into(),
                    Json::int(apcs_total_argc(
                        Some(*tgt.consume.iter().max().unwrap() as i64 + 1),
                        0,
                    )),
                ),
                ("synth_regs".into(), u8_arr(&sorted(&synth))),
                ("target_returns_value".into(), Json::Bool(tgt.returns_value)),
                (
                    "target_returns_boolish".into(),
                    Json::Bool(tgt.returns_boolish),
                ),
                ("target_returns_ptr".into(), Json::Bool(tgt.returns_ptr)),
                ("target_arg_deref".into(), u8_arr(&tgt.arg_deref)),
                ("target_stack_ptr".into(), i64_arr(&tgt.stack_ptr)),
            ]));
        }
    }
}

fn u8_arr(v: &[u8]) -> Json {
    Json::Arr(v.iter().map(|x| Json::int(*x as i64)).collect())
}
fn i64_arr(v: &[i64]) -> Json {
    Json::Arr(v.iter().map(|x| Json::int(*x)).collect())
}

/// `_ic_chain`: wrapper -> stub (-> stub) -> real callee.
#[allow(clippy::too_many_arguments)]
fn ic_chain(
    pe: &PEFile,
    pe_bytes: &[u8],
    pdata: &PdataResult,
    sorted_starts: &[i64],
    exports_by_rva: &HashMap<i64, &Export>,
    callee_info: &mut HashMap<i64, CalleeInfo>,
    wrapper_entry: &IcWrapper,
    stub_info: &CalleeInfo,
    stub_rva: i64,
    stub_va: i64,
) -> Option<Json> {
    let image_base = pe.image_base as i64;
    // hops: (caller wrapper, callee info, callee rva, callee va)
    let mut hops: Vec<(IcWrapper, CalleeInfo, i64, i64)> = vec![(
        IcWrapper {
            calls: wrapper_entry.calls.clone(),
            call_const_regs: wrapper_entry.call_const_regs.clone(),
            call_synth_addr_regs: wrapper_entry.call_synth_addr_regs.clone(),
            call_synth_addr_bases: wrapper_entry.call_synth_addr_bases.clone(),
            call_stack_stores: wrapper_entry.call_stack_stores.clone(),
            argc_stack: wrapper_entry.argc_stack,
            rbw: wrapper_entry.rbw.clone(),
        },
        stub_info.clone(),
        stub_rva,
        stub_va,
    )];
    let mut n_stubs = 1i64;
    let mut cur_info = stub_info.clone();
    loop {
        if cur_info.calls.len() != 1 || cur_info.calls[0].0.is_none() {
            return None;
        }
        let nxt_va = cur_info.calls[0].0.unwrap();
        let nxt_rva = (nxt_va - image_base) & !1;
        if hops.iter().any(|h| h.2 == nxt_rva) {
            return None;
        }
        let nxt_info = match callee_info.get(&nxt_rva) {
            Some(got) => got.clone(),
            None => {
                let (tgt_end, tgt_thumb) = match pdata.by_start.get(&(nxt_rva as u32)) {
                    Some(p) if p.has_exact_end() => (p.end_rva as i64, p.is_thumb()),
                    _ => (next_start(sorted_starts, nxt_rva), false),
                };
                let oc =
                    scan_function_owncode(pe, pe_bytes, nxt_rva as u32, tgt_end as u32, tgt_thumb);
                let got = CalleeInfo::from_owncode(&oc, tgt_thumb, tgt_end);
                callee_info.insert(nxt_rva, got.clone());
                got
            }
        };
        hops.push((IcWrapper::from_callee(&cur_info), nxt_info.clone(), nxt_rva, nxt_va));
        if nxt_info.wrapper_shape == "stub"
            && nxt_info.saw_return
            && !nxt_info.is_thunk
            && !nxt_info.is_tailcall_alias
        {
            n_stubs += 1;
            if n_stubs > 2 {
                return None;
            }
            cur_info = nxt_info;
            continue;
        }
        break;
    }
    let (real_info, real_rva) = {
        let last = hops.last().unwrap();
        (last.1.clone(), last.2)
    };
    if !real_info.saw_return
        || real_info.is_thunk
        || real_info.is_tailcall_alias
        || real_info.wrapper_shape != "none"
    {
        return None;
    }
    let m = real_info.argc_stack;
    if real_info.consume.is_empty() {
        return None;
    }
    let inner = ic_derive_vs(
        &hops.last().unwrap().0,
        &real_info.consume,
        m,
        hops.last().unwrap().3,
        false,
    )?;
    let callee_argc =
        apcs_total_argc(Some((inner.fwd.len() + inner.synth.len()) as i64), m);
    let mut outer = inner;
    // Re-derive inner facts needed after outer composition.
    let inner_fwd_len = outer.fwd.len() as i64;
    let inner_synth_len = outer.synth.len() as i64;
    for hi in (0..hops.len() - 1).rev() {
        let nxt = ic_derive_vs(
            &hops[hi].0,
            &outer.fwd.clone(),
            outer.fwd_stack.len() as i64,
            hops[hi].3,
            true,
        )?;
        outer = nxt;
    }
    Some(Json::Obj(vec![
        ("target_rva".into(), Json::int(real_rva)),
        (
            "target_key".into(),
            exports_by_rva
                .get(&real_rva)
                .map(|x| Json::str(&export_key(x)))
                .unwrap_or(Json::Null),
        ),
        ("callee_argc".into(), Json::int(callee_argc)),
        (
            "callee_argc_reg".into(),
            Json::int(inner_fwd_len + inner_synth_len),
        ),
        ("callee_argc_stack".into(), Json::int(m)),
        ("wrapper_argc".into(), Json::int(outer.wrapper_argc)),
        ("forwarded_regs".into(), u8_arr(&sorted(&outer.fwd))),
        ("synth_regs".into(), u8_arr(&sorted(&outer.synth))),
        (
            "forwarded_stack".into(),
            i64_arr(&outer.fwd_stack.iter().copied().collect::<Vec<_>>()),
        ),
        (
            "created_stack".into(),
            i64_arr(&outer.created.iter().copied().collect::<Vec<_>>()),
        ),
        ("callee_shape".into(), Json::str(&real_info.wrapper_shape)),
        ("chain_depth".into(), Json::int(n_stubs)),
        (
            "chain_stub_rvas".into(),
            i64_arr(&hops[..hops.len() - 1].iter().map(|h| h.2).collect::<Vec<_>>()),
        ),
        (
            "chain_stub_keys".into(),
            Json::Arr(
                hops[..hops.len() - 1]
                    .iter()
                    .map(|h| {
                        exports_by_rva
                            .get(&h.2)
                            .map(|x| Json::str(&export_key(x)))
                            .unwrap_or(Json::Null)
                    })
                    .collect(),
            ),
        ),
    ]))
}

#[cfg(test)]
mod transfer_width_tests {
    use super::*;

    fn facts(
        cfg: &[&str],
        body: &[&str],
        origin: &[Option<u8>],
        ret_pass: bool,
    ) -> Vec<(String, u8)> {
        edge_transfer_facts(
            &cfg.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &body.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &BTreeMap::new(),
            origin,
            ret_pass,
            0x1234,
        )
    }

    #[test]
    fn arg_pair_identity_propagates() {
        let f = facts(
            &["arg0-pair-double"],
            &[],
            &[Some(2), Some(3), None, None],
            false,
        );
        assert_eq!(f, vec![("arg2-pair-double@x1234".to_string(), 1)]);
    }

    #[test]
    fn arg_pair_partial_and_nonaligned_separate() {
        let f = facts(
            &["arg0-pair-double"],
            &[],
            &[Some(0), None, None, None],
            false,
        );
        assert_eq!(
            f,
            vec![("partial-arg0-pair-double-o0@x1234".to_string(), 1)]
        );
        let f = facts(
            &["arg0-pair-int64"],
            &[],
            &[Some(1), Some(2), None, None],
            false,
        );
        assert_eq!(
            f,
            vec![("arg1-pair-int64-nonaligned@x1234".to_string(), 1)]
        );
    }

    #[test]
    fn ret_pair_needs_passthrough() {
        let f = facts(&["ret-pair"], &[], &[None; 4], false);
        assert!(f.is_empty(), "{f:?}");
        let f = facts(&["ret-pair"], &[], &[None; 4], true);
        assert_eq!(f, vec![("ret-pair@x1234".to_string(), 1)]);
    }

    #[test]
    fn body_idiom_via_class() {
        let f = facts(
            &[],
            &["fp64:exp-mask"],
            &[Some(0), Some(1), None, None],
            false,
        );
        // Structural pair forwarding is recorded as the edge
        // class; it is not slot attribution of the idiom.
        assert_eq!(
            f,
            vec![("body-fp64-exp-mask:via-argpair@x1234".to_string(), 1)]
        );
        let f = facts(&[], &["fp64:exp-mask"], &[None; 4], true);
        assert_eq!(
            f,
            vec![("body-fp64-exp-mask:via-ret@x1234".to_string(), 1)]
        );
    }
}
