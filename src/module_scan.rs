//! Remaining per-module scan helpers from `extract/infer_scan.py`:
//! `_resolve_iat_thunk_target`, the round-20 count-field getter
//! scan + corroboration (`_scan_count_field`,
//! `_apply_count_field_rule`), and alias-chain resolution
//! (`_decode_alias_step`, `_resolve_alias_chain`). Translated
//! literally over (mnemonic, op_str) text like `scan.rs`.

use crate::arm::{base_mnemonic, disasm_arm};
use crate::callsites::{export_key, IatMap};
use crate::opstr::format_operands;
use crate::owncode::{all_dest_regs, parse_imm, parse_reg_list, reg_num, TextInsn};
use crate::pdata::PdataResult;
use crate::pe::{Export, PEFile};
use crate::thumb::disasm_thumb;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn image_end_va(pe: &PEFile) -> i64 {
    let mut end = 0u32;
    for s in &pe.sections {
        end = end.max(s.virtual_address.wrapping_add(s.virtual_size));
    }
    pe.image_base as i64 + end as i64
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

fn literal_target_rva(
    pe: &PEFile,
    data: &[u8],
    insn_rva: i64,
    op_str: &str,
    is_thumb: bool,
) -> Option<i64> {
    // Post-index reads offset 0; register-offset is not a
    // literal (cycle 98).
    if op_str.contains("[pc,") && !op_str.contains("[pc, #") {
        return None;
    }
    let imm = if op_str.contains("[pc],") {
        0
    } else {
        parse_imm(op_str)
            .or_else(|| op_str.contains("[pc]").then_some(0))?
    };
    let lit_rva = insn_rva + if is_thumb { 4 } else { 8 } + imm;
    read_u32(pe, data, lit_rva).map(|v| v as i64 - pe.image_base as i64)
}

fn branch_target(pe: &PEFile, rva: i64, op_str: &str) -> Option<i64> {
    let imm = parse_imm(op_str)?;
    if pe.image_base as i64 <= imm && imm < image_end_va(pe) {
        return Some(imm);
    }
    Some(pe.image_base as i64 + rva + 8 + imm)
}

fn disasm_text(pe: &PEFile, code: &[u8], base_rva: i64, is_thumb: bool) -> Vec<TextInsn> {
    let base_va = pe.image_base.wrapping_add(base_rva as u32);
    let decoded = if is_thumb {
        disasm_thumb(code, base_va)
    } else {
        disasm_arm(code, base_va)
    };
    decoded
        .iter()
        .map(|ins| {
            (
                ins.addr.wrapping_sub(base_va),
                ins.mnemonic.clone(),
                format_operands(ins),
                ins.size,
            )
        })
        .collect()
}

/// `_resolve_iat_thunk_target`.
/// Returns (dll, key, terminal ordinal): the ordinal is the
/// IAT ordinal for ordinal imports and -1 for name imports
/// (a name import's IAT entry carries only a hint, no ordinal;
/// the terminal ordinal then comes from the terminal module's
/// export table at a stage where all modules are known).
pub fn resolve_iat_thunk_target(
    pe: &PEFile,
    data: &[u8],
    trva: i64,
    iat_map: &IatMap,
) -> Option<(String, String, i64)> {
    if trva < 0 {
        return None;
    }
    let off = pe.rva_to_offset(trva as u32)?;
    if off >= data.len() {
        return None;
    }
    let insns = disasm_text(pe, &data[off..(off + 16).min(data.len())], trva, false);
    if insns.len() < 2 {
        return None;
    }
    let (_o0, m0, s0, _z0) = &insns[0];
    let (_o1, m1, s1, _z1) = &insns[1];
    if base_mnemonic(m0) != "ldr" || !s0.contains("[pc") {
        return None;
    }
    if base_mnemonic(m1) != "ldr" || (s1 != "ip, [ip]" && s1 != "pc, [ip]") {
        return None;
    }
    let mut val_rva = literal_target_rva(pe, data, trva, s0, false);
    if val_rva.is_none() && s0.contains("[pc]") {
        if let Some(v) = read_u32(pe, data, trva + 8) {
            val_rva = Some(v as i64 - pe.image_base as i64);
        }
    }
    let (dll, nm, ordinal) = iat_map.get(&val_rva?)?;
    let key = match nm {
        Some(n) if !n.is_empty() => n.clone(),
        _ => format!("Ordinal_{}", ordinal.unwrap_or(0)),
    };
    Some((dll.clone(), key, ordinal.map(|o| o as i64).unwrap_or(-1)))
}

// --- count-field ----------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CountField {
    pub returns_field: Option<(i64, i64)>,
    pub lit_globals: Vec<i64>,
    pub calls_with_global: Vec<(i64, i64)>,
    pub bounds_arg_fields: Vec<i64>,
    pub bounds_fields: Vec<(i64, i64)>,
}

#[derive(Clone, PartialEq)]
enum Prov {
    Global(i64),
    Field(i64, i64),
}

/// `^(\w+),\s*\[pc,\s*#(0x..|\d+)\]$` -> reg name.
fn cf_lit_reg(op: &str) -> Option<&str> {
    let (reg, rest) = op.split_once(',')?;
    if reg.is_empty() || !reg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let rest = rest.trim_start();
    // [pc] with no #imm is offset 0 (cycle 98).
    if rest == "[pc]" {
        return Some(reg);
    }
    let inner = rest.strip_prefix("[pc,")?.strip_suffix(']')?.trim();
    let imm = inner.strip_prefix('#')?;
    let ok = if let Some(hex) = imm.strip_prefix("0x") {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        !imm.is_empty() && imm.bytes().all(|b| b.is_ascii_digit())
    };
    if ok {
        Some(reg)
    } else {
        None
    }
}

/// `^(\w+),\s*\[(\w+)(?:,\s*#(0x..|-?\d+))?\]$` -> (dst, base, off).
fn cf_mem(op: &str) -> Option<(&str, &str, i64)> {
    let (dst, rest) = op.split_once(',')?;
    if dst.is_empty() || !dst.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let inner = rest.trim_start().strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.splitn(2, ',');
    let base = parts.next()?.trim();
    if base.is_empty() || !base.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let off = match parts.next() {
        None => 0,
        Some(s) => {
            let imm = s.trim().strip_prefix('#')?;
            if let Some(hex) = imm.strip_prefix("0x") {
                i64::from_str_radix(hex, 16).ok()?
            } else {
                imm.parse::<i64>().ok()?
            }
        }
    };
    Some((dst, base, off))
}

/// `^(\w+),\s*(\w+)$` -> (dst, src).
fn cf_mov(op: &str) -> Option<(&str, &str)> {
    let (dst, src) = op.split_once(',')?;
    let src = src.trim();
    let word = |s: &str| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    if word(dst) && word(src) {
        Some((dst, src))
    } else {
        None
    }
}

/// `_scan_count_field`.
pub fn scan_count_field(
    pe: &PEFile,
    data: &[u8],
    start_rva: i64,
    end_rva: i64,
    is_thumb: bool,
) -> CountField {
    let mut out = CountField::default();
    let start = start_rva & !1;
    if start < 0 {
        return out;
    }
    let off = match pe.rva_to_offset(start as u32) {
        Some(o) => o,
        None => return out,
    };
    let size = (end_rva - start).min(8192);
    if size <= 0 || off >= data.len() {
        return out;
    }
    let code = &data[off..(off + size as usize).min(data.len())];
    let insns = disasm_text(pe, code, start, is_thumb);
    if insns.is_empty() {
        return out;
    }
    let image_size = image_end_va(pe) - pe.image_base as i64;
    let mut prov: HashMap<String, Prov> = HashMap::new();
    let mut argptr: HashMap<String, i64> = (0..4).map(|r| (format!("r{r}"), r)).collect();
    let mut argfield: HashMap<String, i64> = HashMap::new();
    let mut lit_globals: BTreeSet<i64> = BTreeSet::new();
    let mut bounds_arg: BTreeSet<i64> = BTreeSet::new();
    let mut bounds_field: BTreeSet<(i64, i64)> = BTreeSet::new();
    let mut return_fields: Vec<Option<(i64, i64)>> = Vec::new();
    // (is_field, field_key, arg_key, idx)
    let mut pending: Option<(bool, (i64, i64), i64, usize)> = None;
    for (idx, (rva_off, raw_mnemonic, op_str, _sz)) in insns.iter().enumerate() {
        let mnemonic = base_mnemonic(raw_mnemonic);
        let rva = start + *rva_off as i64;
        if let Some(p) = &pending {
            if idx - p.3 > 5 {
                pending = None;
            }
        }
        let mut just_set: HashSet<u8> = HashSet::new();
        if mnemonic == "ldr" && cf_lit_reg(op_str).is_some() {
            let reg = cf_lit_reg(op_str).unwrap().to_string();
            let val_rva = literal_target_rva(pe, data, rva, op_str, is_thumb);
            match val_rva {
                Some(v) if (0..image_size).contains(&v) => {
                    let g = pe.image_base as i64 + v;
                    prov.insert(reg.clone(), Prov::Global(g));
                    lit_globals.insert(g);
                }
                _ => {
                    prov.remove(&reg);
                }
            }
            argptr.remove(&reg);
            argfield.remove(&reg);
            if let Some(n) = reg_num(&reg) {
                just_set.insert(n);
            }
        } else if mnemonic == "ldr" {
            if let Some((dst, base, f)) = cf_mem(op_str) {
                let (dst, base) = (dst.to_string(), base.to_string());
                match prov.get(&base).cloned() {
                    Some(Prov::Global(g)) => {
                        prov.insert(dst.clone(), Prov::Field(g, f));
                        argfield.remove(&dst);
                    }
                    _ if argptr.contains_key(&base) => {
                        argfield.insert(dst.clone(), f);
                        prov.remove(&dst);
                    }
                    _ => {
                        prov.remove(&dst);
                        argfield.remove(&dst);
                    }
                }
                argptr.remove(&dst);
                if let Some(n) = reg_num(&dst) {
                    just_set.insert(n);
                }
            }
        } else if mnemonic == "mov" {
            if let Some((dst, src)) = cf_mov(op_str) {
                if !src.starts_with('#') {
                    let (dst, src) = (dst.to_string(), src.to_string());
                    match prov.get(&src).cloned() {
                        Some(p) => {
                            prov.insert(dst.clone(), p);
                            argfield.remove(&dst);
                        }
                        None => {
                            prov.remove(&dst);
                        }
                    }
                    match argptr.get(&src).copied() {
                        Some(v) => {
                            argptr.insert(dst.clone(), v);
                        }
                        None => {
                            argptr.remove(&dst);
                        }
                    }
                    match argfield.get(&src).copied() {
                        Some(v) => {
                            argfield.insert(dst.clone(), v);
                            prov.remove(&dst);
                        }
                        None => {
                            argfield.remove(&dst);
                        }
                    }
                    if let Some(n) = reg_num(&dst) {
                        just_set.insert(n);
                    }
                }
            }
        } else if mnemonic == "bl" || mnemonic == "blx" {
            if let Some(tgt) = parse_imm(op_str) {
                if pe.image_base as i64 <= tgt && tgt < image_end_va(pe) {
                    if let Some(Prov::Global(g)) = prov.get("r0") {
                        out.calls_with_global.push((tgt, *g));
                    }
                }
            }
            for r in ["r0", "r1", "r2", "r3"] {
                prov.remove(r);
                argptr.remove(r);
                argfield.remove(r);
            }
        } else if mnemonic == "cmp" {
            for r in op_str.split(',').map(|p| p.trim()) {
                if let Some(Prov::Field(g, f)) = prov.get(r) {
                    pending = Some((true, (*g, *f), 0, idx));
                    break;
                }
                if let Some(f) = argfield.get(r) {
                    pending = Some((false, (0, 0), *f, idx));
                    break;
                }
            }
        } else if raw_mnemonic == "bhs" || raw_mnemonic == "bcs" {
            if let Some(p) = pending.take() {
                if p.0 {
                    bounds_field.insert(p.1);
                } else {
                    bounds_arg.insert(p.2);
                }
            }
        }
        for r in all_dest_regs(mnemonic, op_str) {
            if !just_set.contains(&r) {
                let reg = match r {
                    13 => "sp".to_string(),
                    14 => "lr".to_string(),
                    15 => "pc".to_string(),
                    _ => format!("r{r}"),
                };
                prov.remove(&reg);
                argptr.remove(&reg);
                argfield.remove(&reg);
            }
        }
        let is_ret = (mnemonic == "bx" && op_str.trim() == "lr")
            || (matches!(
                mnemonic,
                "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda" | "ldmdb"
            ) && parse_reg_list(op_str).contains(&15))
            || (mnemonic == "mov" && op_str.trim() == "pc, lr");
        if is_ret {
            match prov.get("r0") {
                Some(Prov::Field(g, f)) => return_fields.push(Some((*g, *f))),
                _ => return_fields.push(None),
            }
            if raw_mnemonic == mnemonic {
                break;
            }
        }
    }
    if !return_fields.is_empty()
        && return_fields.iter().all(|f| *f == return_fields[0])
        && return_fields[0].is_some()
    {
        out.returns_field = return_fields[0];
    }
    out.lit_globals = lit_globals.into_iter().collect();
    out.bounds_arg_fields = bounds_arg.into_iter().collect();
    out.bounds_fields = bounds_field.into_iter().collect();
    out
}

fn next_start(sorted_starts: &[i64], start: i64) -> i64 {
    for s in sorted_starts {
        if *s > start {
            return *s;
        }
    }
    start + 4096
}

/// `_apply_count_field_rule`, returning per-export-key
/// (returns_field, returns_count_field) instead of mutating dicts.
/// `is_thunk_or_alias` mirrors the owncode entry checks.
pub fn apply_count_field_rule(
    pe: &PEFile,
    data: &[u8],
    pdata: &PdataResult,
    sorted_starts: &[i64],
    exports: &[Export],
    skip: &HashSet<String>,
) -> BTreeMap<String, (Option<(i64, i64)>, Option<(i64, i64)>)> {
    let mut cf_by_key: Vec<(String, CountField)> = Vec::new();
    let mut cf_by_rva: HashMap<i64, CountField> = HashMap::new();
    let mut result: BTreeMap<String, (Option<(i64, i64)>, Option<(i64, i64)>)> =
        BTreeMap::new();
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        if skip.contains(&key) {
            continue;
        }
        let start = (e.rva & !1) as i64;
        let (end, is_thumb) = match pdata.by_start.get(&(start as u32)) {
            Some(p) if p.has_exact_end() => (p.end_rva as i64, p.is_thumb()),
            _ => (next_start(sorted_starts, start), e.rva & 1 == 1),
        };
        let cf = scan_count_field(pe, data, start, end, is_thumb);
        result.insert(key.clone(), (cf.returns_field, None));
        cf_by_rva.insert(start, cf.clone());
        cf_by_key.push((key, cf));
    }
    for e in exports {
        if e.forwarder.is_some() {
            continue;
        }
        let key = export_key(e);
        let rf = match result.get(&key) {
            Some((Some(rf), _)) => *rf,
            _ => continue,
        };
        let (g, f) = rf;
        let mut corroborated = false;
        for (okey, ocf) in &cf_by_key {
            if *okey == key {
                continue;
            }
            if ocf.bounds_fields.contains(&(g, f)) {
                corroborated = true;
                break;
            }
            if !ocf.lit_globals.contains(&g) {
                continue;
            }
            for (callee_va, g2) in &ocf.calls_with_global {
                if *g2 != g {
                    continue;
                }
                let trva = (callee_va - pe.image_base as i64) & !1;
                let tcf = match cf_by_rva.get(&trva) {
                    Some(cf) => cf.clone(),
                    None => {
                        let (tend, tthumb) = match pdata.by_start.get(&(trva as u32)) {
                            Some(p) if p.has_exact_end() => {
                                (p.end_rva as i64, p.is_thumb())
                            }
                            _ => (next_start(sorted_starts, trva), false),
                        };
                        let cf = scan_count_field(pe, data, trva, tend, tthumb);
                        cf_by_rva.insert(trva, cf.clone());
                        cf
                    }
                };
                if tcf.bounds_arg_fields.contains(&f) {
                    corroborated = true;
                    break;
                }
            }
            if corroborated {
                break;
            }
        }
        if corroborated {
            result.get_mut(&key).unwrap().1 = Some((g, f));
        }
    }
    result
}

// --- alias chain ----------------------------------------------------

fn decode_alias_step(pe: &PEFile, data: &[u8], va: i64, is_thumb: bool) -> Option<i64> {
    let rva = va - pe.image_base as i64;
    if rva < 0 {
        return None;
    }
    let off = pe.rva_to_offset(rva as u32)?;
    if off >= data.len() {
        return None;
    }
    let insns = disasm_text(pe, &data[off..(off + 16).min(data.len())], rva, is_thumb);
    let (_o, raw_mne, op_str, _sz) = insns.first()?;
    if raw_mne == "b" {
        return branch_target(pe, rva, op_str);
    }
    if base_mnemonic(raw_mne) == "ldr" && op_str.contains("[pc") {
        let step_ok = op_str.starts_with("pc,")
            || (insns.len() >= 2 && base_mnemonic(&insns[1].1) == "bx");
        if step_ok {
            let val_rva = literal_target_rva(pe, data, rva, op_str, is_thumb)?;
            let val_va = pe.image_base as i64 + val_rva;
            if pe.image_base as i64 <= val_va && val_va < image_end_va(pe) {
                return Some(val_va);
            }
        }
    }
    None
}

/// `_resolve_alias_chain` (max_depth 4).
pub fn resolve_alias_chain(
    pe: &PEFile,
    data: &[u8],
    target_va: i64,
    sorted_starts: &[i64],
    exports_by_rva: &HashMap<i64, &Export>,
    is_thumb: bool,
) -> Option<(i64, Option<String>)> {
    let func_starts: HashSet<i64> = sorted_starts.iter().copied().collect();
    let mut seen: HashSet<i64> = HashSet::new();
    let mut cur = target_va;
    for _ in 0..4 {
        if !seen.insert(cur) {
            return None;
        }
        let rva = (cur - pe.image_base as i64) & !1;
        let exp = exports_by_rva.get(&rva);
        if exp.is_some() || func_starts.contains(&rva) {
            if let Some(step) = decode_alias_step(pe, data, cur, is_thumb) {
                if step != cur {
                    let end = next_start(sorted_starts, rva);
                    if !(pe.image_base as i64 + rva <= step
                        && step < pe.image_base as i64 + end)
                    {
                        cur = step;
                        continue;
                    }
                }
            }
            return Some((rva, exp.map(|e| export_key(e))));
        }
        cur = decode_alias_step(pe, data, cur, is_thumb)?;
    }
    None
}
