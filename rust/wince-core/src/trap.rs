//! Trap-dispatch derivation: Rust port of the derive half of
//! `extract/layers/trap_dispatch.py` (stage 2, first hot layer).
//!
//! Mechanism (image bytes only; no dictionary, no hardcoded module
//! names, export names, addresses or anchor values): the kernel's
//! prefetch-abort handler turns a faulting trap address into a trap
//! index, a resolver splits the index into (bucket, slot) and looks
//! the server descriptor up in a pointer table, and a loader reads
//! the slot's info entry. Every parameter is read out of the
//! disassembly of the handler / resolver / loader / dispatch helper
//! found by pattern in the image; descriptors are found by shape
//! scan and linked to buckets only through the registration
//! function that stores them into the pointer table. If any link
//! fails or is ambiguous, the derivation abstains.
//!
//! The Python original matches capstone operand text; this port
//! matches structured operands from `arm::decode_arm`, preserving
//! the pattern logic and the abstain-on-ambiguity rules. Golden:
//! derivation dict + census rows identical to Python on the input
//! image.

use crate::arm::{decode_arm, Class, Insn};
use crate::pdata::parse_pdata;
use crate::pe::{parse_pe, Export, PEFile};
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct Mod {
    pub name: String,
    pub data: Vec<u8>,
    pub pe: PEFile,
    pub base: u32,
    pub starts: Vec<u32>,
    /// Export keys in Python dict insertion order (None = the
    /// ordinal-only key, last such export wins).
    pub export_keys: Vec<Option<String>>,
    pub exports: HashMap<Option<String>, Export>,
    pub end_rva: u32,
}

impl Mod {
    pub fn new(name: String, data: Vec<u8>) -> Option<Mod> {
        let pe = parse_pe(&data).ok()?;
        let pd = parse_pdata(&pe, &data);
        let mut starts: Vec<u32> = pd.by_start.keys().copied().collect();
        starts.sort_unstable();
        let mut export_keys: Vec<Option<String>> = Vec::new();
        let mut exports: HashMap<Option<String>, Export> = HashMap::new();
        for e in &pe.exports {
            if !exports.contains_key(&e.name) {
                export_keys.push(e.name.clone());
            }
            exports.insert(e.name.clone(), e.clone());
        }
        let mut end_rva = 0u32;
        for s in &pe.sections {
            end_rva = end_rva.max(
                s.virtual_address
                    .wrapping_add(s.raw_size.max(s.virtual_size)),
            );
        }
        Some(Mod {
            base: pe.image_base,
            name,
            data,
            pe,
            starts,
            export_keys,
            exports,
            end_rva,
        })
    }

    pub fn dw(&self, va: u32) -> Option<u32> {
        let rva = va.wrapping_sub(self.base);
        let off = self.pe.rva_to_offset(rva)?;
        let b = self.data.get(off..off + 4)?;
        Some(u32::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn func_end(&self, rva: u32) -> u32 {
        match self.starts.binary_search(&rva) {
            Ok(i) => self.starts.get(i + 1).copied().unwrap_or(rva + 64),
            Err(i) => self.starts.get(i).copied().unwrap_or(rva + 64),
        }
    }
}

pub fn owner_mod<'a>(mods: &'a [Mod], va: u32) -> Option<&'a Mod> {
    let mut best: Option<&Mod> = None;
    for m in mods {
        let span = (m.data.len() as u32).max(m.end_rva);
        if m.base <= va && va < m.base.wrapping_add(span) {
            if best.is_none() || m.base > best.unwrap().base {
                best = Some(m);
            }
        }
    }
    best
}

pub fn is_code(mods: &[Mod], va: u32) -> bool {
    let m = match owner_mod(mods, va) {
        Some(m) => m,
        None => return false,
    };
    let rva = va.wrapping_sub(m.base);
    let idx = match m.starts.binary_search(&rva) {
        Ok(i) => i,
        Err(0) => return false,
        Err(i) => i - 1,
    };
    let s = m.starts[idx];
    let e = m.starts.get(idx + 1).copied().unwrap_or(s + 4096);
    s <= rva && rva < e
}

/// Disassemble [start_va, end_va) in one module, stopping at the
/// first undecodable word (capstone without skipdata, as the
/// Python layer uses).
pub fn disasm(mod_: &Mod, start_va: u32, end_va: u32) -> Vec<Insn> {
    let rva = start_va.wrapping_sub(mod_.base);
    let off = match mod_.pe.rva_to_offset(rva) {
        Some(o) => o,
        None => return Vec::new(),
    };
    let len = end_va.saturating_sub(start_va) as usize;
    let end = (off + len).min(mod_.data.len());
    if off >= end {
        return Vec::new();
    }
    let code = &mod_.data[off..end];
    let mut out = Vec::new();
    for (i, chunk) in code.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(chunk.try_into().unwrap());
        let ins = decode_arm(word, start_va.wrapping_add((i * 4) as u32));
        if ins.class == Class::Unknown {
            break;
        }
        out.push(ins);
    }
    out
}

/// First `#imm` in capstone operand text: the immediate operand, or
/// the shift amount for register-operand forms.
fn imm_of(ins: &Insn) -> Option<i64> {
    if let Some(v) = ins.imm {
        return Some(v);
    }
    ins.shift_imm.map(|v| v as i64)
}

pub fn pc_literal(mod_: &Mod, ins: &Insn) -> Option<u32> {
    if !ins.mnemonic.starts_with("ldr") || ins.rn != Some(15) {
        return None;
    }
    let off = ins.imm?;
    if off == 0 {
        return None; // capstone prints [pc] with no #imm
    }
    mod_.dw(ins.addr.wrapping_add(8).wrapping_add(off as u32))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Handler {
    pub va: u32,
    pub base: u32,
    pub range: u32,
    pub index_off: u32,
    pub shift: i64,
}

fn find_abort_handler(mods: &[Mod]) -> Option<Handler> {
    let mut found = Vec::new();
    for mod_ in mods {
        for &s in &mod_.starts {
            let va = mod_.base.wrapping_add(s);
            let insns = disasm(mod_, va, va.wrapping_add(96));
            let mut base: Option<u32> = None;
            let mut off: Option<i64> = None;
            let mut rng: Option<i64> = None;
            let mut shift: Option<i64> = None;
            let mut base_reg: Option<u8> = None;
            for ins in &insns {
                if ins.mnemonic == "sub" && ins.rn == Some(14) && ins.imm.is_some() {
                    let v = ins.imm.unwrap();
                    if base.is_none() && (0xF000_0000..0xF200_0000).contains(&(v as u32)) && v >= 0
                    {
                        base = Some(v as u32);
                        base_reg = ins.rd;
                    }
                } else if base.is_some()
                    && ins.mnemonic == "cmp"
                    && rng.is_none()
                    && ins.rn == base_reg
                    && ins.imm.is_some()
                {
                    rng = ins.imm;
                } else if base.is_some() && ins.mnemonic == "sub" && base_reg.is_some() {
                    // sub rd, base_reg, #off, rd != base_reg
                    if ins.rn == base_reg
                        && ins.rd != base_reg
                        && ins.imm.is_some()
                        && off.is_none()
                    {
                        off = ins.imm;
                    }
                } else if off.is_some()
                    && (ins.mnemonic == "asr" || ins.mnemonic == "lsr")
                    && shift.is_none()
                {
                    shift = imm_of(ins);
                }
            }
            if let (Some(base), Some(rng), Some(off), Some(shift)) = (base, rng, off, shift) {
                if 0 < rng && rng <= 0x100000 && 0 < off && off < 0x100000 && 0 < shift && shift < 8
                {
                    found.push(Handler {
                        va,
                        base,
                        range: rng as u32,
                        index_off: off as u32,
                        shift,
                    });
                }
            }
        }
    }
    if found.len() != 1 {
        return None;
    }
    found.into_iter().next()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolver {
    pub va: u32,
    pub u_mask: i64,
    pub bucket_mask: i64,
    pub bucket_shift: i64,
    pub server_id_off: i64,
    pub count_off: i64,
    pub ptrtable_va: u32,
}

/// Whether capstone operand text contains a `#imm`: an explicit
/// non-zero offset, a post-indexed #0, or a shift amount.
fn has_hash_imm(ins: &Insn) -> bool {
    match ins.imm {
        Some(v) => v != 0 || !ins.pre_index,
        None => ins.shift_imm.is_some(),
    }
}

fn is_scaled_load(ins: &Insn) -> bool {
    ins.mnemonic.starts_with("ldr")
        && ins.rm.is_some()
        && ins.shift_type == Some(0)
        && ins.shift_imm == Some(2)
        && ins.pre_index
}

fn find_resolver(mods: &[Mod]) -> Option<Resolver> {
    struct Cand {
        va: u32,
        u_mask: i64,
        bucket_mask: i64,
        bucket_shift: i64,
        server_id_off: i64,
        count_off: i64,
        insns: Vec<Insn>,
        mod_idx: usize,
    }
    let mut found: Vec<Cand> = Vec::new();
    for (mi, mod_) in mods.iter().enumerate() {
        for &s in &mod_.starts {
            let va = mod_.base.wrapping_add(s);
            let end = mod_.base.wrapping_add(mod_.func_end(s));
            let insns = disasm(mod_, va, end);
            if insns.len() < 8 {
                continue;
            }
            let mut neg: Option<u8> = None;
            let mut shifted: Option<u8> = None;
            let mut bshift: Option<i64> = None;
            let mut u_mask: Option<i64> = None;
            let mut bucket_mask: Option<i64> = None;
            let mut has_scaled_load = false;
            let mut ldrb_off: Option<i64> = None;
            let mut ldrh_off: Option<i64> = None;
            for ins in &insns {
                let mn = ins.mnemonic.as_str();
                if mn == "rsb" && ins.imm == Some(0) {
                    neg = ins.rd;
                } else if (mn == "asr" || mn == "lsr") && neg.is_some() && ins.rm == neg {
                    shifted = ins.rd;
                    bshift = imm_of(ins);
                } else if (mn == "and" || mn == "ands") && imm_of(ins).is_some() {
                    if neg.is_some() && ins.rn == neg {
                        u_mask = imm_of(ins);
                    } else if shifted.is_some() && ins.rn == shifted {
                        bucket_mask = imm_of(ins);
                    }
                } else if is_scaled_load(ins) {
                    has_scaled_load = true;
                } else if mn == "ldrb" && has_hash_imm(ins) {
                    if ldrb_off.is_none() {
                        ldrb_off = imm_of(ins);
                    }
                } else if mn == "ldrh" && has_hash_imm(ins) {
                    if ldrh_off.is_none() {
                        ldrh_off = imm_of(ins);
                    }
                }
            }
            if let (
                Some(_),
                Some(_),
                Some(bshift),
                Some(u_mask),
                Some(bucket_mask),
                Some(ldrb_off),
                Some(ldrh_off),
            ) = (
                neg,
                shifted,
                bshift,
                u_mask,
                bucket_mask,
                ldrb_off,
                ldrh_off,
            ) {
                if has_scaled_load {
                    found.push(Cand {
                        va,
                        u_mask,
                        bucket_mask,
                        bucket_shift: bshift,
                        server_id_off: ldrb_off,
                        count_off: ldrh_off,
                        insns,
                        mod_idx: mi,
                    });
                }
            }
        }
    }
    if found.len() != 1 {
        return None;
    }
    let cand = found.into_iter().next().unwrap();
    let mod_ = &mods[cand.mod_idx];
    let mut lits: HashMap<u8, Option<u32>> = HashMap::new();
    for ins in &cand.insns {
        if ins.mnemonic.starts_with("ldr") && ins.rn == Some(15) && ins.imm.is_some() {
            if let Some(rd) = ins.rd {
                lits.insert(rd, pc_literal(mod_, ins));
            }
        }
    }
    let mut ptrtable_va = None;
    for ins in &cand.insns {
        if is_scaled_load(ins) {
            if let Some(base) = ins.rn {
                if let Some(Some(v)) = lits.get(&base) {
                    ptrtable_va = Some(*v);
                    break;
                }
            }
        }
    }
    Some(Resolver {
        va: cand.va,
        u_mask: cand.u_mask,
        bucket_mask: cand.bucket_mask,
        bucket_shift: cand.bucket_shift,
        server_id_off: cand.server_id_off,
        count_off: cand.count_off,
        ptrtable_va: ptrtable_va?,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct Helper {
    pub va: u32,
    pub table_b_off: i64,
    pub table_a_off: i64,
    pub insns: Vec<Insn>,
    pub mod_idx: usize,
}

/// `ldr rd, [rn, #off]` exact form (pre-index, no writeback,
/// non-negative offset), any ldr* mnemonic.
fn field_load(ins: &Insn) -> Option<(u8, u8, i64, bool)> {
    if !ins.mnemonic.starts_with("ldr") || !ins.pre_index || ins.writeback {
        return None;
    }
    let off = ins.imm?;
    if off <= 0 {
        return None;
    }
    Some((ins.rd?, ins.rn?, off, ins.mnemonic != "ldr"))
}

fn find_helper(mods: &[Mod], resolver_va: u32) -> Option<Helper> {
    let mut found = Vec::new();
    for (mi, mod_) in mods.iter().enumerate() {
        for &s in &mod_.starts {
            let va = mod_.base.wrapping_add(s);
            let end = mod_.base.wrapping_add(mod_.func_end(s));
            let insns = disasm(mod_, va, end);
            let calls_resolver = insns
                .iter()
                .any(|i| i.mnemonic == "bl" && i.branch_target == Some(resolver_va));
            if !calls_resolver {
                continue;
            }
            let mut field_loads: Vec<(u32, u8, i64, bool)> = Vec::new();
            for ins in &insns {
                if let Some((dst, _rn, off, cond)) = field_load(ins) {
                    field_loads.push((ins.addr, dst, off, cond));
                }
            }
            let mut uncond: HashSet<i64> = HashSet::new();
            let mut cond_set: HashSet<i64> = HashSet::new();
            for ins in &insns {
                if !is_scaled_load(ins) {
                    continue;
                }
                let base = match ins.rn {
                    Some(b) => b,
                    None => continue,
                };
                let prior = field_loads
                    .iter()
                    .filter(|fl| fl.1 == base && fl.0 < ins.addr)
                    .last();
                if let Some((_, _, off, cond)) = prior {
                    if *off <= 0x20 {
                        if *cond {
                            cond_set.insert(*off);
                        } else {
                            uncond.insert(*off);
                        }
                    }
                }
            }
            if uncond.len() == 1 && !cond_set.is_empty() {
                found.push(Helper {
                    va,
                    table_b_off: *uncond.iter().next().unwrap(),
                    table_a_off: *cond_set.iter().min().unwrap(),
                    insns,
                    mod_idx: mi,
                });
            }
        }
    }
    if found.len() != 1 {
        return None;
    }
    found.into_iter().next()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Loader {
    pub va: u32,
    pub info_off: i64,
    pub entry_shift: i64,
    pub argc_mask: i64,
}

fn parse_loader(mods: &[Mod], helper: &Helper, resolver_va: u32) -> Option<Loader> {
    let mut loader_va = None;
    let mut seen_resolver = false;
    for ins in &helper.insns {
        if ins.mnemonic != "bl" {
            continue;
        }
        let tgt = ins.branch_target?;
        if tgt == resolver_va {
            seen_resolver = true;
            continue;
        }
        if seen_resolver {
            loader_va = Some(tgt);
            break;
        }
    }
    let loader_va = loader_va?;
    let mod_ = &mods[helper.mod_idx];
    let end = mod_
        .base
        .wrapping_add(mod_.func_end(loader_va.wrapping_sub(mod_.base)));
    let lins = disasm(mod_, loader_va, end);
    if lins.len() < 8 {
        return None;
    }
    // scaled loads: ldr dst, [info_reg, idx, lsl #S]
    let mut scaled: HashMap<u8, (u8, i64, u32)> = HashMap::new();
    for ins in &lins {
        if ins.mnemonic.starts_with("ldr")
            && ins.rm.is_some()
            && ins.shift_type == Some(0)
            && ins.pre_index
        {
            if let (Some(dst), Some(rn), Some(sh)) = (ins.rd, ins.rn, ins.shift_imm) {
                scaled.insert(dst, (rn, sh as i64, ins.addr));
            }
        }
    }
    let mut triples: HashMap<(i64, i64, i64), Vec<u32>> = HashMap::new();
    for ins in &lins {
        if (ins.mnemonic == "and" || ins.mnemonic == "ands") && imm_of(ins).is_some() {
            // argc mask applied to the loaded value itself (dst==src)
            if ins.rd.is_some() && ins.rd == ins.rn {
                let reg = ins.rd.unwrap();
                if let Some((info_reg, eshift, saddr)) = scaled.get(&reg) {
                    if ins.addr > *saddr {
                        let mask = imm_of(ins).unwrap();
                        for ins2 in &lins {
                            if ins2.mnemonic == "ldr" && ins2.rd == Some(*info_reg) {
                                if let Some((_, _, off, _)) = field_load(ins2) {
                                    triples
                                        .entry((off, *eshift, mask))
                                        .or_default()
                                        .push(ins2.addr);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if triples.len() != 1 {
        return None;
    }
    let (off, eshift, mask) = *triples.keys().next().unwrap();
    Some(Loader {
        va: loader_va,
        info_off: off,
        entry_shift: eshift,
        argc_mask: mask,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct Descriptor {
    pub va: u32,
    pub module: String,
    pub sig: String,
    pub server_id: u8,
    pub count: u16,
    pub table_a: u32,
    pub table_a_owner: String,
    pub table_b: u32,
    pub table_b_owner: String,
    pub info: u32,
    pub info_owner: String,
}

fn scan_descriptors(
    mods: &[Mod],
    res: &Resolver,
    loader: &Loader,
    helper: &Helper,
) -> Vec<Descriptor> {
    let sid_off = res.server_id_off as usize;
    let cnt_off = res.count_off as usize;
    let esz = 1u32 << loader.entry_shift;
    let mut descs = Vec::new();
    for mod_ in mods {
        let n = mod_.end_rva / 4;
        for i in 0..n {
            let rva = i * 4;
            let off = match mod_.pe.rva_to_offset(rva) {
                Some(o) => o,
                None => continue,
            };
            let raw = match mod_.data.get(off..off + 32) {
                Some(r) => r,
                None => continue,
            };
            if !raw[0..4].iter().all(|&b| (0x20..0x7F).contains(&b)) {
                continue;
            }
            if sid_off == 0 || sid_off >= 32 || cnt_off + 2 > 32 {
                continue;
            }
            if raw[sid_off - 1] > 3 {
                continue;
            }
            let sid = raw[sid_off];
            if sid > 0x40 {
                continue;
            }
            let cnt = u16::from_le_bytes(raw[cnt_off..cnt_off + 2].try_into().unwrap());
            if !(1..=256).contains(&cnt) {
                continue;
            }
            let rd32 = |o: i64| -> Option<u32> {
                let o = o as usize;
                raw.get(o..o + 4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            };
            let (t_a, t_b, t_i) = match (
                rd32(helper.table_a_off),
                rd32(helper.table_b_off),
                rd32(loader.info_off),
            ) {
                (Some(a), Some(b), Some(i)) => (a, b, i),
                _ => continue,
            };
            let tail = (0..3).all(|k| rd32(loader.info_off + 4 + 4 * k) == Some(0));
            if !tail {
                continue;
            }
            let (om_a, om_b, om_i) = match (
                owner_mod(mods, t_a),
                owner_mod(mods, t_b),
                owner_mod(mods, t_i),
            ) {
                (Some(a), Some(b), Some(i)) => (a, b, i),
                _ => continue,
            };
            let tab_ok = |om: &Mod, t: u32| -> bool {
                let mut good = 0u32;
                let mut tot = 0u32;
                for k in 0..cnt as u32 {
                    match om.dw(t.wrapping_add(k * 4)) {
                        None => break,
                        Some(v) => {
                            tot += 1;
                            if v == 0 || is_code(mods, v) {
                                good += 1;
                            }
                        }
                    }
                }
                if tot == 0 || (good as f64) < tot as f64 * 0.8 {
                    return false;
                }
                match om.dw(t) {
                    Some(first) => first != 0 && is_code(mods, first),
                    None => false,
                }
            };
            if !(tab_ok(om_a, t_a) && tab_ok(om_b, t_b)) {
                continue;
            }
            let mut good = 0u32;
            let mut tot = 0u32;
            for k in 0..(cnt as u32).min(32) {
                let e0 = om_i.dw(t_i.wrapping_add(k * esz));
                let e1 = om_i.dw(t_i.wrapping_add(k * esz + 4));
                match (e0, e1) {
                    (Some(e0), Some(e1)) => {
                        tot += 1;
                        if e1 == 0 && e0 < 0x10000 {
                            good += 1;
                        }
                    }
                    _ => break,
                }
            }
            if tot != 0 && (good as f64) < tot as f64 * 0.7 {
                continue;
            }
            descs.push(Descriptor {
                va: mod_.base.wrapping_add(rva),
                module: mod_.name.clone(),
                sig: crate::pe::ascii_replace(&raw[0..4]),
                server_id: sid,
                count: cnt,
                table_a: t_a,
                table_a_owner: om_a.name.clone(),
                table_b: t_b,
                table_b_owner: om_b.name.clone(),
                info: t_i,
                info_owner: om_i.name.clone(),
            });
        }
    }
    descs
}

#[derive(Debug, Clone, PartialEq)]
pub struct Conflict {
    pub slot: i64,
    pub va: u32,
    pub other_va: Option<u32>,
    pub other_slots: Option<Vec<i64>>,
    pub reason: &'static str,
}

fn find_registrations(
    mods: &[Mod],
    descs: &[Descriptor],
    ptrtable_va: u32,
) -> (BTreeMap<i64, Descriptor>, Vec<Conflict>) {
    let by_va: HashMap<u32, &Descriptor> = descs.iter().map(|d| (d.va, d)).collect();
    let mut slot_of: HashMap<i64, u32> = HashMap::new();
    let mut slots_of: HashMap<u32, HashSet<i64>> = HashMap::new();
    let mut conflicts = Vec::new();
    for mod_ in mods {
        for &s in &mod_.starts {
            let va = mod_.base.wrapping_add(s);
            let end = mod_.base.wrapping_add(mod_.func_end(s));
            let insns = disasm(mod_, va, end);
            let mut vals: HashMap<u8, Option<u32>> = HashMap::new();
            for ins in &insns {
                if ins.mnemonic.starts_with("ldr") && ins.rn == Some(15) && ins.imm.is_some() {
                    if let Some(dst) = ins.rd {
                        vals.insert(dst, pc_literal(mod_, ins));
                    }
                } else if ins.mnemonic == "mov"
                    && ins.imm.is_none()
                    && ins.shift_imm == Some(0)
                    && ins.shift_type == Some(0)
                {
                    if let (Some(dst), Some(src)) = (ins.rd, ins.rm) {
                        if let Some(v) = vals.get(&src).copied() {
                            vals.insert(dst, v);
                        }
                    }
                } else if ins.mnemonic == "str" && ins.pre_index && !ins.writeback {
                    // str src, [base] / [base, #off], off >= 0
                    let off = ins.imm.unwrap_or(0);
                    if ins.imm.is_some() && off < 0 {
                        continue;
                    }
                    if ins.rm.is_some() {
                        continue; // register offset form
                    }
                    let (src, base) = match (ins.rd, ins.rn) {
                        (Some(a), Some(b)) => (a, b),
                        _ => continue,
                    };
                    if vals.get(&base).copied().flatten() != Some(ptrtable_va) {
                        continue;
                    }
                    let v = vals.get(&src).copied().flatten();
                    if let Some(v) = v {
                        if by_va.contains_key(&v) && off % 4 == 0 {
                            let slot = off / 4;
                            if let Some(&other) = slot_of.get(&slot) {
                                if other != v {
                                    conflicts.push(Conflict {
                                        slot,
                                        va: v,
                                        other_va: Some(other),
                                        other_slots: None,
                                        reason: "two descriptors at one slot",
                                    });
                                    continue;
                                }
                            }
                            if let Some(slots) = slots_of.get(&v) {
                                if !slots.contains(&slot) {
                                    let mut os: Vec<i64> = slots.iter().copied().collect();
                                    os.sort_unstable();
                                    conflicts.push(Conflict {
                                        slot,
                                        va: v,
                                        other_va: None,
                                        other_slots: Some(os),
                                        reason: "descriptor at two slots",
                                    });
                                    continue;
                                }
                            }
                            slot_of.insert(slot, v);
                            slots_of.entry(v).or_default().insert(slot);
                        }
                    }
                }
            }
        }
    }
    let mut registered = BTreeMap::new();
    for (slot, va) in slot_of {
        if slots_of.get(&va).map(|s| s.len()) == Some(1) {
            registered.insert(slot, by_va[&va].clone());
        }
    }
    (registered, conflicts)
}

/// Symbolic trace of an export stub: pc-literal / struct-slot deref
/// through image bytes. Returns (trap_va, slot).
fn trace_body(mod_: &Mod, name: &Option<String>) -> (Option<u32>, Option<i64>) {
    let e = match mod_.exports.get(name) {
        Some(e) => e,
        None => return (None, None),
    };
    let rva = e.rva & !1;
    let end = mod_.func_end(rva);
    let insns = disasm(
        mod_,
        mod_.base.wrapping_add(rva),
        mod_.base.wrapping_add(end),
    );
    let mut vals: HashMap<u8, Option<u32>> = HashMap::new();
    let mut bx_target: Option<u8> = None;
    let mut slot: Option<i64> = None;
    for ins in &insns {
        if ins.mnemonic == "ldr" && ins.rn == Some(15) && ins.imm.is_some() {
            if let Some(dst) = ins.rd {
                vals.insert(dst, pc_literal(mod_, ins));
            }
        } else if ins.mnemonic == "ldr" && ins.pre_index && !ins.writeback && ins.rm.is_none() {
            // ldr dst, [breg] / [breg, #soff]
            let (dst, breg) = match (ins.rd, ins.rn) {
                (Some(a), Some(b)) => (a, b),
                _ => continue,
            };
            let soff = ins.imm.unwrap_or(0);
            match vals.get(&breg).copied().flatten() {
                Some(bv) => {
                    vals.insert(dst, mod_.dw(bv.wrapping_add(soff as u32)));
                    if soff != 0 {
                        slot = Some(soff);
                    }
                }
                None => {
                    vals.insert(dst, None);
                }
            }
        } else if ins.mnemonic == "mov"
            && ins.imm.is_none()
            && ins.shift_imm == Some(0)
            && ins.shift_type == Some(0)
        {
            if let (Some(dst), Some(src)) = (ins.rd, ins.rm) {
                if let Some(v) = vals.get(&src).copied() {
                    vals.insert(dst, v);
                }
            }
        } else if ins.mnemonic == "bx" {
            bx_target = ins.rm;
            break;
        }
    }
    match bx_target {
        Some(reg) => (vals.get(&reg).copied().flatten(), slot),
        None => (None, slot),
    }
}

fn twin_of(name: &str) -> String {
    match name.strip_prefix("k.") {
        Some(rest) => rest.to_string(),
        None => format!("k.{name}"),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CensusRow {
    pub module: String,
    pub name: Option<String>,
    pub trap: u32,
    pub t: i64,
    pub bucket: i64,
    pub u: i64,
    pub via: &'static str,
    pub slot: Option<i64>,
}

fn census(mods: &[Mod], handler: &Handler) -> Vec<CensusRow> {
    let top = handler.base.wrapping_add(handler.index_off) as i64;
    let mut rows = Vec::new();
    for mod_ in mods {
        for name in &mod_.export_keys {
            let (mut v, slot) = trace_body(mod_, name);
            let mut via = "self";
            if v.is_none() && slot.is_some() {
                let tw = twin_of(&mod_.name);
                if let Some(tmod) = mods.iter().find(|m| m.name == tw) {
                    let (tv, _) = trace_body(tmod, name);
                    if tv.is_some() {
                        v = tv;
                        via = "twin";
                    }
                }
            }
            let v = match v {
                Some(v) => v,
                None => continue,
            };
            if !(handler.base <= v && v < handler.base.wrapping_add(handler.range)) {
                continue;
            }
            let t = (v as i64 - top) >> handler.shift;
            if t > 0 {
                continue;
            }
            rows.push(CensusRow {
                module: mod_.name.clone(),
                name: name.clone(),
                trap: v,
                t,
                bucket: 0,
                u: 0,
                via,
                slot,
            });
        }
    }
    rows
}

#[derive(Debug, Clone, PartialEq)]
pub struct Derivation {
    pub applied: bool,
    pub reason: Option<String>,
    pub handler: Option<Handler>,
    pub resolver: Option<Resolver>,
    pub loader: Option<Loader>,
    pub helper_va: Option<u32>,
    pub table_a_off: Option<i64>,
    pub table_b_off: Option<i64>,
    pub descriptors: usize,
    pub registered: BTreeMap<i64, Descriptor>,
    pub conflicts: Vec<Conflict>,
    pub unregistered: Vec<(u32, u8, String)>,
    pub rows: Vec<CensusRow>,
    pub census_valid: usize,
    pub census_invalid: usize,
    pub census_out_of_scope: usize,
    pub invalid_rows: Vec<(String, Option<String>, i64, i64)>,
}

impl Default for Derivation {
    fn default() -> Self {
        Derivation {
            applied: false,
            reason: None,
            handler: None,
            resolver: None,
            loader: None,
            helper_va: None,
            table_a_off: None,
            table_b_off: None,
            descriptors: 0,
            registered: BTreeMap::new(),
            conflicts: Vec::new(),
            unregistered: Vec::new(),
            rows: Vec::new(),
            census_valid: 0,
            census_invalid: 0,
            census_out_of_scope: 0,
            invalid_rows: Vec::new(),
        }
    }
}

/// Derive the whole dispatcher chain from module bytes.
/// `modules` is (name, PE bytes) in ROM TOC order.
pub fn derive_trap_dispatch(modules: &[(String, Vec<u8>)]) -> Derivation {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(name, data)| Mod::new(name.clone(), data.clone()))
        .collect();
    derive_from_mods(&mods)
}

pub fn derive_from_mods(mods: &[Mod]) -> Derivation {
    let mut drv = Derivation::default();
    if mods.is_empty() {
        drv.reason = Some("no modules parsed".into());
        return drv;
    }
    let handler = match find_abort_handler(mods) {
        Some(h) => h,
        None => {
            drv.reason = Some("abort handler not uniquely found".into());
            return drv;
        }
    };
    drv.handler = Some(handler.clone());
    let res = match find_resolver(mods) {
        Some(r) => r,
        None => {
            drv.reason = Some("resolver not uniquely found".into());
            return drv;
        }
    };
    drv.resolver = Some(res.clone());
    let helper = match find_helper(mods, res.va) {
        Some(h) => h,
        None => {
            drv.reason = Some("dispatch helper not uniquely found".into());
            return drv;
        }
    };
    let loader = match parse_loader(mods, &helper, res.va) {
        Some(l) => l,
        None => {
            drv.reason = Some("info loader not uniquely found".into());
            return drv;
        }
    };
    drv.loader = Some(loader.clone());
    drv.helper_va = Some(helper.va);
    drv.table_a_off = Some(helper.table_a_off);
    drv.table_b_off = Some(helper.table_b_off);
    let descs = scan_descriptors(mods, &res, &loader, &helper);
    if descs.is_empty() {
        drv.reason = Some("no descriptors found".into());
        return drv;
    }
    drv.descriptors = descs.len();
    let (registered, conflicts) = find_registrations(mods, &descs, res.ptrtable_va);
    drv.conflicts = conflicts;
    let registered_vas: HashSet<u32> = registered.values().map(|d| d.va).collect();
    drv.unregistered = descs
        .iter()
        .filter(|d| !registered_vas.contains(&d.va))
        .map(|d| (d.va, d.server_id, d.sig.clone()))
        .collect();
    drv.registered = registered;
    if drv.registered.is_empty() {
        drv.reason = Some("no descriptors registered".into());
        return drv;
    }
    let mut rows = census(mods, &handler);
    for r in &mut rows {
        let neg = -r.t;
        r.u = neg & res.u_mask;
        r.bucket = (neg >> res.bucket_shift) & res.bucket_mask;
    }
    let esz = 1u32 << loader.entry_shift;
    let (mut valid, mut invalid, mut out_of_scope) = (0usize, 0usize, 0usize);
    let mut invalid_rows = Vec::new();
    for r in &rows {
        let d = match drv.registered.get(&r.bucket) {
            Some(d) => d,
            None => {
                out_of_scope += 1;
                continue;
            }
        };
        let om_b = mods.iter().find(|m| m.name == d.table_b_owner);
        let om_i = mods.iter().find(|m| m.name == d.info_owner);
        let mut ok = true;
        if r.u >= d.count as i64 {
            ok = false;
        } else {
            let impl_va = om_b.and_then(|m| m.dw(d.table_b.wrapping_add((r.u as u32) * 4)));
            match impl_va {
                Some(v) if is_code(mods, v) => {
                    if let Some(om_i) = om_i {
                        let e1 = om_i.dw(d.info.wrapping_add((r.u as u32) * esz + 4));
                        if e1.is_some() && e1 != Some(0) {
                            ok = false;
                        }
                    }
                }
                _ => ok = false,
            }
        }
        if ok {
            valid += 1;
        } else {
            invalid += 1;
            invalid_rows.push((r.module.clone(), r.name.clone(), r.bucket, r.u));
        }
    }
    drv.census_valid = valid;
    drv.census_invalid = invalid;
    drv.census_out_of_scope = out_of_scope;
    drv.invalid_rows = invalid_rows.into_iter().take(20).collect();
    drv.rows = rows;
    if invalid != 0 {
        drv.reason = Some(format!("{invalid} census rows fail descriptor validation"));
        return drv;
    }
    drv.applied = true;
    drv
}
