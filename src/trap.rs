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
    // imm0 prints as [pc] with no #imm but is still a literal
    // at addr+8 (cycle 98); a post-index form also reads the
    // literal at addr+8, the immediate only moves pc after.
    let off = if ins.pre_index { ins.imm? } else { 0 };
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

pub(crate) fn twin_of(name: &str) -> String {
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

// ---------------------------------------------------------------------------
// apply half (apply_trap_dispatch)
// ---------------------------------------------------------------------------

use crate::infer::{fs, obj};
use crate::model::{parse_prototype, Json};
use crate::scan::scan_function_owncode;

fn reg_name(r: u8) -> String {
    match r {
        12 => "ip".to_string(),
        13 => "sp".to_string(),
        14 => "lr".to_string(),
        15 => "pc".to_string(),
        n => format!("r{n}"),
    }
}

pub(crate) fn stub_purity(mod_: &Mod, name: &str) -> (bool, String) {
    let e = match mod_.exports.get(&Some(name.to_string())) {
        Some(e) => e,
        None => return (false, "no-export".into()),
    };
    let rva = e.rva & !1;
    let end = mod_.func_end(rva);
    if mod_.pe.rva_to_offset(rva).is_none() {
        return (false, "no-off".into());
    }
    let mut branch_reg: Option<String> = None;
    let mut written: HashSet<String> = HashSet::new();
    let mut calls = 0;
    for ins in disasm(mod_, mod_.base.wrapping_add(rva), mod_.base.wrapping_add(end)) {
        let mn = ins.mnemonic.as_str();
        if mn == "bx" {
            branch_reg = ins.rm.map(reg_name);
            break;
        }
        if mn == "bl" || mn == "blx" {
            calls += 1;
        }
        if matches!(
            mn,
            "mov" | "ldr" | "add" | "sub" | "and" | "orr" | "eor" | "mvn" | "rsb"
                | "lsl" | "lsr" | "asr" | "ror"
        ) {
            if let Some(rd) = ins.rd {
                written.insert(reg_name(rd));
            }
        }
    }
    if calls != 0 {
        return (false, format!("calls={calls}"));
    }
    let branch_reg = match branch_reg {
        Some(b) => b,
        None => return (false, "no-bx".into()),
    };
    let mut bad: Vec<&String> = written
        .iter()
        .filter(|w| matches!(w.as_str(), "r0" | "r1" | "r2" | "r3") && *w != &branch_reg)
        .collect();
    if !bad.is_empty() {
        bad.sort();
        let inner: Vec<String> = bad.iter().map(|w| format!("'{w}'")).collect();
        return (false, format!("writes [{}]", inner.join(", ")));
    }
    (true, format!("branch={branch_reg}"))
}

/// Classify stack-slot writes a stub makes before branching
/// to the trap: (position, kind, origin). A write forwarding
/// the incoming stack argument of the same position keeps
/// declaration argc == PSL method argc; a synthesized write
/// (local-buffer address, constant, computed value) is an
/// extra method argument the declaration does not have, so
/// info_argc must not be adopted as declaration argc
/// (cycle 13: MessageBoxW-style buffer synthesis).
pub(crate) fn stub_stack_slots(
    mod_: &Mod,
    name: &str,
) -> Vec<(i64, &'static str, String)> {
    let e = match mod_.exports.get(&Some(name.to_string())) {
        Some(e) => e,
        None => return Vec::new(),
    };
    let rva = e.rva & !1;
    let end = mod_.func_end(rva);
    let mut delta: i64 = 0;
    let mut origin: HashMap<u8, String> = HashMap::new();
    let mut slots = Vec::new();
    for ins in disasm(mod_, mod_.base.wrapping_add(rva), mod_.base.wrapping_add(end)) {
        let mn = crate::arm::base_mnemonic(&ins.mnemonic);
        if mn == "bx" {
            break;
        }
        match mn {
            "push" | "stmdb" | "stmfd" if ins.rn == Some(13) || mn == "push" => {
                delta += 4 * ins.reglist.count_ones() as i64;
            }
            "sub" if ins.rd == Some(13) && ins.rn == Some(13) => {
                if let Some(imm) = ins.imm {
                    delta += imm;
                }
            }
            "add" if ins.rd == Some(13) && ins.rn == Some(13) => {
                if let Some(imm) = ins.imm {
                    delta -= imm;
                }
            }
            "str" | "strb" | "strh" | "strd" if ins.rn == Some(13) && ins.writeback => {
                if let Some(imm) = ins.imm {
                    delta -= imm;
                }
            }
            "ldr" if ins.rn == Some(13) && !ins.writeback => {
                if let (Some(dst), Some(imm)) = (ins.rd, ins.imm) {
                    let incoming = imm - delta;
                    if incoming >= 0 && incoming % 4 == 0 {
                        origin.insert(dst, format!("stack-arg-{}", 4 + incoming / 4));
                    } else {
                        origin.insert(dst, "other".into());
                    }
                }
            }
            "add" if ins.rn == Some(13) && ins.rd != Some(13) => {
                if let Some(dst) = ins.rd {
                    origin.insert(dst, "local-addr".into());
                }
            }
            "mov" if ins.imm.is_none() => {
                if let (Some(dst), Some(src)) = (ins.rd, ins.rm) {
                    let o = origin
                        .get(&src)
                        .cloned()
                        .unwrap_or_else(|| "other".into());
                    origin.insert(dst, o);
                }
            }
            "str" | "strb" | "strh" | "strd" if ins.rn == Some(13) && !ins.writeback => {
                if let Some(imm) = ins.imm {
                    if imm >= 0 && imm % 4 == 0 {
                        let pos = 4 + imm / 4;
                        let o = ins
                            .rd
                            .and_then(|r| origin.get(&r).cloned())
                            .unwrap_or_else(|| "other".into());
                        let kind = if o == format!("stack-arg-{pos}") {
                            "forwarded"
                        } else {
                            "synthesized"
                        };
                        slots.push((pos, kind, o));
                    }
                }
            }
            _ => {
                if let Some(dst) = ins.rd {
                    if matches!(
                        mn,
                        "mov" | "ldr" | "add" | "sub" | "and" | "orr" | "eor" | "mvn"
                            | "rsb" | "lsl" | "lsr" | "asr" | "ror" | "mul"
                    ) {
                        origin.insert(dst, "other".into());
                    }
                }
            }
        }
    }
    slots
}

pub(crate) fn stub_synthesizes_stack_args(mod_: &Mod, name: &str) -> bool {
    stub_stack_slots(mod_, name)
        .iter()
        .any(|(_, kind, _)| *kind == "synthesized")
}

/// Competing API names per trap: only pure short stubs count.
/// A large implementation that internally branches to the
/// same trap (helper use) is not a competing API name for
/// that descriptor entry (cycle 13/14).
pub(crate) fn competing_pure_short_names(
    mods: &[Mod],
    rows: &[CensusRow],
) -> HashMap<(i64, i64), HashSet<String>> {
    let mod_by_name: HashMap<&str, &Mod> =
        mods.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut out: HashMap<(i64, i64), HashSet<String>> = HashMap::new();
    for r in rows {
        let Some(name) = &r.name else { continue };
        let Some(m) = mod_by_name.get(r.module.as_str()) else {
            continue;
        };
        let Some(e) = m.exports.get(&Some(name.clone())) else {
            continue;
        };
        let rva = e.rva & !1;
        let n_insns = (m.func_end(rva) - rva) / 4;
        if n_insns <= 16 && stub_purity(m, name).0 {
            out.entry((r.bucket, r.u))
                .or_default()
                .insert(name.clone());
        }
    }
    out
}

/// Record an exact PSL descriptor-info argc reading in the
/// declaration's evidence (cycle 13). The proof axis uses it
/// to distinguish known caller-residual setup tags from real
/// stage disagreement; it is device-table evidence, not a
/// built-in contract.
/// Record a contract-table site (cycle 36, anchors stage 3)
/// in a parallel entry field.  `site` is
/// `(owner_module, entry_rva, kind)` where kind 7 is a static
/// descriptor info-table entry and kind 8 a dynamic-
/// registration info-table entry (see anchors.rs).  Record
/// only: no rule reads this; anchors::attach moves it into
/// `sig_anchors.contract` and removes the parallel field.
pub(crate) fn record_contract_site(
    results: &mut Json,
    rkey: &str,
    name: &str,
    site: &(String, i64, i64),
) {
    if let Some(e) = results.get_mut(rkey).and_then(|m| m.get_mut(name)) {
        let rec = Json::Arr(vec![
            Json::str(&site.0),
            Json::int(site.1),
            Json::int(site.2),
        ]);
        let mut sites: Vec<Json> = e
            .get("sig_contract_sites")
            .and_then(|t| t.as_arr())
            .map(|a| a.to_vec())
            .unwrap_or_default();
        if !sites.contains(&rec) {
            sites.push(rec);
            e.set("sig_contract_sites", Json::Arr(sites));
        }
    }
}

pub(crate) fn tag_psl_info(
    results: &mut Json,
    rkey: &str,
    name: &str,
    info: i64,
    site: Option<&(String, i64, i64)>,
) {
    if let Some(site) = site {
        record_contract_site(results, rkey, name, site);
    }
    if let Some(e) = results.get_mut(rkey).and_then(|m| m.get_mut(name)) {
        let tag = format!("psl-info-argc:{info}");
        let mut ev: Vec<String> = e
            .get("sig_evidence")
            .and_then(|t| t.as_arr())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if !ev.contains(&tag) {
            ev.push(tag);
            e.set(
                "sig_evidence",
                Json::Arr(ev.into_iter().map(Json::Str).collect()),
            );
        }
    }
}

/// Whether a registration info entry (e0, e1) is a well-formed
/// contract entry (cycle 195, AB8).  argc = e0 & 15; the marshal
/// nibble stream is `(e0 >> 4) | (e1 << 28)`, one nibble per
/// argument position.  Sane iff every nibble below argc is a
/// valid marshal class and every nibble at or above argc is
/// zero.  For argc <= 7 this is the old `e1 == 0` reading plus
/// zero tail nibbles in e0; for argc >= 8 the marshal classes
/// of positions 7.. live in e1, so a nonzero e1 is the encoding
/// itself, not corruption.  Measured on all 1,154 dynamic-
/// registration trap rows: e1 != 0 on 28 rows, all 28 sane
/// under this definition, all with impl floor <= info argc and
/// stack == info - 4; backward compatibility at argc <= 7 is
/// exact (0 mismatches).  Bucket calibration pass set
/// {80, 81, 84, 86} is unchanged under this definition.
pub(crate) fn info_entry_sane(e0: u32, e1: u32) -> bool {
    let argc = (e0 & 15) as usize;
    let stream: u64 = ((e0 >> 4) as u64) | ((e1 as u64) << 28);
    (0..15).all(|i| {
        let c = ((stream >> (4 * i)) & 0xf) as u32;
        if i < argc {
            matches!(c, 0 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 12 | 13 | 14)
        } else {
            c == 0
        }
    })
}

/// PSL marshal-class type refinement (cycle 31, S2).
///
/// The descriptor info entry encodes, above the argc nibble,
/// one marshal class nibble per argument position: the kernel
/// loader builds the 60-bit stream `(e0 >> 4) | (e1 << 28)`
/// and the marshal routine switches on the low nibble per
/// position (consumer code read from the device image,
/// cycle 25). Classes: 0 scalar-or-unmarshalled, 4 in-buffer,
/// 5 in-LPCWSTR, 6 in-LPCSTR, 7 in-ptr4, 8 out-buffer,
/// 9 out-ptr4, 10 out-ptr8, 12 inout-buffer, 13 inout-ptr4,
/// 14 inout-ptr8; 1/2/3/11/15 are invalid.
///
/// Guarded direct consumption, decided by measurement
/// (cycle 31 preregistration): only generic declared types
/// are refined, specific declared types are never
/// overwritten, and class 0 is never used (unmarshalled is
/// not a non-pointer proof: scalar positions carry LPVOID /
/// HANDLE / string declarations in the frozen labels).
/// Returns the refined types and one evidence tag per
/// non-scalar slot. This is design-consumed device-table
/// evidence, not independent proof.
pub(crate) fn psl_marshal_refine(
    types: &[String],
    e0: u32,
    e1: u32,
) -> (Vec<String>, Vec<String>) {
    let stream: u64 = ((e0 >> 4) as u64) | ((e1 as u64) << 28);
    let mut out = Vec::with_capacity(types.len());
    let mut tags = Vec::new();
    for (i, t) in types.iter().enumerate() {
        let code = ((stream >> (4 * i)) & 0xf) as u32;
        let class = match code {
            4 => "in-buffer",
            5 => "in-lpcwstr",
            6 => "in-lpcstr",
            7 => "in-ptr4",
            8 => "out-buffer",
            9 => "out-ptr4",
            10 => "out-ptr8",
            12 => "inout-buffer",
            13 => "inout-ptr4",
            14 => "inout-ptr8",
            _ => {
                out.push(t.clone());
                continue;
            }
        };
        tags.push(format!("arg{i}:psl-marshal-{class}"));
        let refined = match (code, t.as_str()) {
            (5, "DWORD" | "LPVOID" | "void *" | "void*") => "LPCWSTR",
            (6, "DWORD" | "LPVOID" | "void *" | "void*") => "LPCSTR",
            (4 | 7, "DWORD") => "LPCVOID",
            (8 | 9 | 10 | 12 | 13 | 14, "DWORD") => "LPVOID",
            _ => t.as_str(),
        };
        out.push(refined.to_string());
    }
    (out, tags)
}

/// Record PSL marshal-class evidence tags (cycle 31).
pub(crate) fn tag_psl_marshal(
    results: &mut Json,
    rkey: &str,
    name: &str,
    tags: &[String],
    site: Option<&(String, i64, i64)>,
) {
    if tags.is_empty() {
        return;
    }
    if let Some(site) = site {
        record_contract_site(results, rkey, name, site);
    }
    if let Some(e) = results.get_mut(rkey).and_then(|m| m.get_mut(name)) {
        let mut ev: Vec<String> = e
            .get("sig_evidence")
            .and_then(|t| t.as_arr())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut changed = false;
        for tag in tags {
            if !ev.contains(tag) {
                ev.push(tag.clone());
                changed = true;
            }
        }
        if changed {
            e.set(
                "sig_evidence",
                Json::Arr(ev.into_iter().map(Json::Str).collect()),
            );
        }
    }
}

pub(crate) fn is_const_stub(
    mod_: &Mod,
    va: u32,
    is_stub: bool,
    n_insns: usize,
    live_at_call_empty: bool,
) -> bool {
    if !is_stub || n_insns > 3 {
        return false;
    }
    if !live_at_call_empty {
        return false;
    }
    let rva = va.wrapping_sub(mod_.base);
    let end = mod_.func_end(rva);
    if mod_.pe.rva_to_offset(rva).is_none() {
        return false;
    }
    let mut saw_const = false;
    for ins in disasm(mod_, mod_.base.wrapping_add(rva), mod_.base.wrapping_add(end)) {
        let mn = ins.mnemonic.as_str();
        if mn == "bx" {
            break;
        }
        if mn == "ldr" || mn == "bl" || mn == "blx" {
            return false;
        }
        if mn == "mov" && ins.rd == Some(0) && ins.imm.is_some() {
            saw_const = true;
        }
    }
    saw_const
}

pub(crate) fn solid_argc(
    is_thunk: bool,
    floor: Option<i64>,
    live_at_call: &[u8],
    stack: i64,
    returns_value: bool,
) -> Option<i64> {
    if is_thunk {
        return None;
    }
    if stack != 0 {
        return None;
    }
    if let Some(floor) = floor {
        if live_at_call.iter().all(|l| (*l as i64) < floor) {
            return Some(floor);
        }
        return None;
    }
    if live_at_call.is_empty() && returns_value {
        return Some(0);
    }
    None
}

fn hex(v: u32) -> String {
    format!("{v:#x}")
}

/// The Python `drv` summary dict as Json (private `_rows` etc.
/// already removed, as apply returns it).
pub fn derivation_summary_json(drv: &Derivation) -> Json {
    let mut fields: Vec<(&str, Json)> = vec![("applied", Json::Bool(drv.applied))];
    if let Some(h) = &drv.handler {
        fields.push(("handler_va", Json::str(&hex(h.va))));
        fields.push(("trap_base", Json::str(&hex(h.base))));
        fields.push(("trap_range", Json::str(&hex(h.range))));
        fields.push(("index_off", Json::str(&hex(h.index_off))));
        fields.push(("index_shift", Json::int(h.shift)));
    }
    if let Some(r) = &drv.resolver {
        fields.push(("resolver_va", Json::str(&hex(r.va))));
        fields.push(("u_mask", Json::str(&format!("{:#x}", r.u_mask))));
        fields.push(("bucket_mask", Json::str(&format!("{:#x}", r.bucket_mask))));
        fields.push(("bucket_shift", Json::str(&format!("{:#x}", r.bucket_shift))));
        fields.push(("server_id_off", Json::str(&format!("{:#x}", r.server_id_off))));
        fields.push(("count_off", Json::str(&format!("{:#x}", r.count_off))));
        fields.push(("ptrtable_va", Json::str(&hex(r.ptrtable_va))));
    }
    if let Some(l) = &drv.loader {
        fields.push(("loader_va", Json::str(&hex(l.va))));
        fields.push(("info_off", Json::str(&format!("{:#x}", l.info_off))));
        fields.push(("entry_shift", Json::str(&format!("{:#x}", l.entry_shift))));
        fields.push(("argc_mask", Json::str(&format!("{:#x}", l.argc_mask))));
    }
    if let Some(v) = drv.helper_va {
        fields.push(("helper_va", Json::str(&hex(v))));
    }
    if let Some(v) = drv.table_a_off {
        fields.push(("tableA_off", Json::str(&format!("{v:#x}"))));
    }
    if let Some(v) = drv.table_b_off {
        fields.push(("tableB_off", Json::str(&format!("{v:#x}"))));
    }
    if drv.descriptors != 0 || drv.applied {
        fields.push(("descriptors", Json::int(drv.descriptors as i64)));
        fields.push((
            "registered_buckets",
            Json::Arr(drv.registered.keys().map(|b| Json::int(*b)).collect()),
        ));
        fields.push((
            "registration_conflicts",
            Json::Arr(
                drv.conflicts
                    .iter()
                    .map(|c| {
                        let mut f: Vec<(&str, Json)> = vec![
                            ("slot", Json::int(c.slot)),
                            ("va", Json::str(&hex(c.va))),
                        ];
                        if let Some(other) = c.other_va {
                            f.push(("other_va", Json::str(&hex(other))));
                        }
                        if let Some(slots) = &c.other_slots {
                            f.push((
                                "other_slots",
                                Json::Arr(slots.iter().map(|s| Json::int(*s)).collect()),
                            ));
                        }
                        f.push(("reason", Json::str(c.reason)));
                        obj(f)
                    })
                    .collect(),
            ),
        ));
        fields.push((
            "unregistered_descriptors",
            Json::Arr(
                drv.unregistered
                    .iter()
                    .map(|(va, sid, sig)| {
                        obj(vec![
                            ("va", Json::str(&hex(*va))),
                            ("server_id", Json::int(*sid as i64)),
                            ("sig", Json::str(sig)),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    if !drv.rows.is_empty() || drv.applied {
        fields.push(("census_rows", Json::int(drv.rows.len() as i64)));
        fields.push(("census_valid", Json::int(drv.census_valid as i64)));
        fields.push(("census_invalid", Json::int(drv.census_invalid as i64)));
        fields.push((
            "census_out_of_scope",
            Json::int(drv.census_out_of_scope as i64),
        ));
        fields.push((
            "invalid_rows",
            Json::Arr(
                drv.invalid_rows
                    .iter()
                    .map(|(m, n, b, u)| {
                        obj(vec![
                            ("module", Json::str(m)),
                            (
                                "name",
                                n.as_ref().map(|s| Json::str(s)).unwrap_or(Json::Null),
                            ),
                            ("bucket", Json::int(*b)),
                            ("u", Json::int(*u)),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    if let Some(reason) = &drv.reason {
        fields.push(("reason", Json::str(reason)));
    }
    obj(fields)
}

pub fn apply_trap_dispatch(
    results: &mut Json,
    modules: &[(String, Vec<u8>)],
) -> (Vec<Json>, Vec<Json>, Json) {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(name, data)| Mod::new(name.clone(), data.clone()))
        .collect();
    apply_trap_dispatch_with_mods(results, &mods)
}

pub fn apply_trap_dispatch_with_mods(
    results: &mut Json,
    mods: &[Mod],
) -> (Vec<Json>, Vec<Json>, Json) {
    let drv = derive_from_mods(mods);
    apply_trap_dispatch_derived(results, mods, &drv)
}

pub fn apply_trap_dispatch_derived(
    results: &mut Json,
    mods: &[Mod],
    drv: &Derivation,
) -> (Vec<Json>, Vec<Json>, Json) {
    let mut changes = Vec::new();
    let mut held = Vec::new();
    if !drv.applied {
        let reason = drv
            .reason
            .clone()
            .unwrap_or_else(|| "derivation failed".into());
        return (
            changes,
            vec![obj(vec![("reason", Json::str(&reason))])],
            derivation_summary_json(drv),
        );
    }
    let loader = drv.loader.as_ref().unwrap();
    let esz = 1u32 << loader.entry_shift;
    let argc_mask = loader.argc_mask;
    let mod_by_name: HashMap<&str, &Mod> =
        mods.iter().map(|m| (m.name.as_str(), m)).collect();
    let names_per_trap = competing_pure_short_names(mods, &drv.rows);
    let mut mult: HashMap<(i64, u32), Vec<i64>> = HashMap::new();
    for (b, d) in &drv.registered {
        let om_b = match mod_by_name.get(d.table_b_owner.as_str()) {
            Some(m) => *m,
            None => continue,
        };
        for u in 0..d.count as i64 {
            if let Some(impl_va) = om_b.dw(d.table_b.wrapping_add((u as u32) * 4)) {
                if impl_va != 0 {
                    mult.entry((*b, impl_va)).or_default().push(u);
                }
            }
        }
    }
    let res_by_lower: HashMap<String, String> = results
        .fields()
        .iter()
        .map(|(k, _)| (k.to_lowercase(), k.clone()))
        .collect();
    for r in &drv.rows {
        let d = match drv.registered.get(&r.bucket) {
            Some(d) => d,
            None => continue,
        };
        let mod_ = &r.module;
        let name = match &r.name {
            Some(n) => n,
            None => continue,
        };
        let rkey = match res_by_lower.get(&mod_.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        let ent = match results.get(&rkey).and_then(|m| m.get(name)).cloned() {
            Some(e) => e,
            None => continue,
        };
        if fs(&ent, "export_kind") == Some("data")
            || ent.get("is_forwarder").map(|v| v.truthy()).unwrap_or(false)
        {
            continue;
        }
        let name_lower = name.to_lowercase();
        if ["printf", "scanf", "snprintf", "wsprintf"]
            .iter()
            .any(|p| name_lower.contains(p))
        {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("variadic family")),
            ]));
            continue;
        }
        // Tier no longer gates the info reading itself
        // (cycle 13): an exact descriptor-info argc that
        // disagrees with the filed argc corrects it at any
        // tier; agreement only records the evidence tag.
        let tier = fs(&ent, "sig_confidence").unwrap_or("").to_string();
        let m = match mod_by_name.get(mod_.as_str()) {
            Some(m) => *m,
            None => continue,
        };
        let (pure, why) = stub_purity(m, name);
        if !pure {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str(&format!("impure stub: {why}"))),
            ]));
            continue;
        }
        if stub_synthesizes_stack_args(m, name) {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                (
                    "reason",
                    Json::str("stub synthesizes stack method args; info argc is not declaration argc"),
                ),
            ]));
            continue;
        }
        let tw = twin_of(mod_);
        if let Some(tmod) = mod_by_name.get(tw.as_str()) {
            let (tpure, twhy) = stub_purity(tmod, name);
            if !tpure {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    ("reason", Json::str(&format!("impure twin stub: {twhy}"))),
                ]));
                continue;
            }
            if stub_synthesizes_stack_args(tmod, name) {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    (
                        "reason",
                        Json::str("twin stub synthesizes stack method args"),
                    ),
                ]));
                continue;
            }
        }
        let u = r.u;
        if u >= d.count as i64 {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("u >= descriptor count")),
            ]));
            continue;
        }
        let om_b = mod_by_name.get(d.table_b_owner.as_str()).copied();
        let om_i = mod_by_name.get(d.info_owner.as_str()).copied();
        let impl_va = om_b.and_then(|m| m.dw(d.table_b.wrapping_add((u as u32) * 4)));
        let impl_va = match impl_va {
            Some(v) if v != 0 => v,
            _ => {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    ("reason", Json::str("no impl in table")),
                ]));
                continue;
            }
        };
        if mult.get(&(r.bucket, impl_va)).map(|v| v.len()).unwrap_or(0) != 1 {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("impl shared in table")),
            ]));
            continue;
        }
        if !names_per_trap
            .get(&(r.bucket, u))
            .map(|s| s.len() == 1 && s.contains(name))
            .unwrap_or(false)
        {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("trap shared by several API names")),
            ]));
            continue;
        }
        let oc = om_b.map(|m| {
            let rva = impl_va.wrapping_sub(m.base);
            let end = m.func_end(rva);
            scan_function_owncode(&m.pe, &m.data, rva, end, false)
        });
        let (is_thunk, is_stub, n_insns, live_at_call, floor, stack, returns_value) =
            match &oc {
                Some(oc) => (
                    oc.is_thunk,
                    oc.is_stub,
                    oc.n_insns,
                    oc.live_at_call.clone(),
                    oc.argc,
                    oc.argc_stack,
                    oc.returns_value,
                ),
                None => (false, false, 99, Vec::new(), None, 0, false),
            };
        if is_thunk {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("impl is thunk")),
            ]));
            continue;
        }
        if let Some(m) = om_b {
            if is_const_stub(m, impl_va, is_stub, n_insns, live_at_call.is_empty()) {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    ("reason", Json::str("impl is constant stub")),
                ]));
                continue;
            }
        }
        let e0 = om_i.and_then(|m| m.dw(d.info.wrapping_add((u as u32) * esz)));
        let e1 = om_i.and_then(|m| m.dw(d.info.wrapping_add((u as u32) * esz + 4)));
        let info = e0.map(|v| (v as i64) & argc_mask);
        let info_sane = e1 == Some(0) && info.is_some();
        let solid = solid_argc(is_thunk, floor, &live_at_call, stack, returns_value);
        let (adopted, source): (i64, &'static str) = if let Some(solid) = solid {
            if info_sane && info != Some(solid) {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    (
                        "reason",
                        Json::str(&format!("solid {} != info {}", solid, info.unwrap())),
                    ),
                ]));
                continue;
            }
            if !info_sane && e1.is_some() && e1 != Some(0) {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    ("reason", Json::str("info entry corrupt, solid held")),
                ]));
                continue;
            }
            (solid, "solid-impl")
        } else if info_sane {
            let info = info.unwrap();
            if let Some(f) = floor {
                if f > info {
                    held.push(obj(vec![
                        ("module", Json::str(mod_)),
                        ("export", Json::str(name)),
                        (
                            "reason",
                            Json::str(&format!("impl floor {f} > info {info}")),
                        ),
                    ]));
                    continue;
                }
            }
            if (info <= 4 && stack != 0) || (info > 4 && stack != info - 4) {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    (
                        "reason",
                        Json::str(&format!("stack mismatch for info {info}")),
                    ),
                ]));
                continue;
            }
            (info, "info")
        } else {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("no solid impl argc and no sane info")),
            ]));
            continue;
        };
        let (ret, types, kargc) = parse_prototype(
            fs(&ent, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        if types.iter().any(|t| t == "...") {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("variadic filed prototype")),
            ]));
            continue;
        }
        // Contract-table site (cycle 36): the descriptor
        // info entry actually read, in its owner module.
        // Never the body site.
        let contract_site: Option<(String, i64, i64)> = om_i.map(|m| {
            (
                d.info_owner.clone(),
                d.info
                    .wrapping_add((u as u32) * esz)
                    .wrapping_sub(m.base) as i64,
                crate::anchors::SITE_DESCRIPTOR_INFO,
            )
        });
        if info_sane {
            tag_psl_info(
                results,
                &rkey,
                name,
                info.unwrap(),
                contract_site.as_ref(),
            );
        }
        // Marshal-class type refinement (cycle 31): only on
        // an exact info reading whose argc is the adopted
        // argc, so nibble positions correspond to declared
        // positions. Generic types only; see psl_marshal_refine.
        let adopted_usize = adopted.max(0) as usize;
        let (refined_types, marshal_tags) =
            if info_sane && info == Some(adopted) {
                let base: Vec<String> = if adopted_usize < types.len() {
                    types[..adopted_usize].to_vec()
                } else {
                    let mut v = types.clone();
                    v.extend(
                        std::iter::repeat("DWORD".to_string())
                            .take(adopted_usize - types.len()),
                    );
                    v
                };
                psl_marshal_refine(&base, e0.unwrap_or(0), e1.unwrap_or(0))
            } else {
                (Vec::new(), Vec::new())
            };
        if !marshal_tags.is_empty() {
            tag_psl_marshal(
                results,
                &rkey,
                name,
                &marshal_tags,
                contract_site.as_ref(),
            );
        }
        let types_refined = !refined_types.is_empty()
            && refined_types
                != types[..adopted_usize.min(types.len())].to_vec();
        if kargc.map(|k| k as i64) == Some(adopted)
            && (tier == "medium" || tier == "high")
            && !types_refined
        {
            continue;
        }
        if tier != "none" && tier != "low" && !info_sane {
            // Beyond low/none, only an exact info reading
            // corrects the filed argc; solid-impl alone does
            // not override a higher-tier filing.
            continue;
        }
        let new_types: Vec<String> = if !refined_types.is_empty() {
            refined_types
        } else if adopted_usize < types.len() {
            types[..adopted_usize].to_vec()
        } else {
            let mut v = types.clone();
            v.extend(std::iter::repeat("DWORD".to_string()).take(adopted_usize - types.len()));
            v
        };
        let ret_str = ret.as_deref().unwrap_or("None");
        let new_proto = if adopted == 0 {
            format!("{ret_str} {name}(void);")
        } else {
            let args: Vec<String> = new_types
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{t} a{i}"))
                .collect();
            format!("{ret_str} {name}({});", args.join(", "))
        };
        let old_proto = ent.get("prototype").cloned().unwrap_or(Json::Null);
        let new_tier = if tier == "none" || tier == "low" {
            "medium"
        } else {
            tier.as_str()
        };
        if let Some(e) = results.get_mut(&rkey).and_then(|m| m.get_mut(name)) {
            e.set("prototype", Json::str(&new_proto));
            e.set("sig_confidence", Json::str(new_tier));
            let tags: Vec<String> = e
                .get("sig_tags")
                .and_then(|t| t.as_arr())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if !tags.iter().any(|t| t == "round27:trap-dispatch") {
                let mut tags = tags;
                tags.push("round27:trap-dispatch".to_string());
                e.set(
                    "sig_tags",
                    Json::Arr(tags.into_iter().map(Json::Str).collect()),
                );
            }
        }
        changes.push(obj(vec![
            ("module", Json::str(mod_)),
            ("export", Json::str(name)),
            ("old_prototype", old_proto),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", Json::str(&tier)),
            ("new_tier", Json::str(new_tier)),
            ("trap", Json::str(&hex(r.trap))),
            ("bucket", Json::int(r.bucket)),
            ("u", Json::int(u)),
            ("impl", Json::str(&hex(impl_va))),
            ("adopted_argc", Json::int(adopted)),
            ("source", Json::str(source)),
            ("info_argc", info.map(Json::int).unwrap_or(Json::Null)),
            ("impl_floor", floor.map(Json::int).unwrap_or(Json::Null)),
        ]));
    }
    (changes, held, derivation_summary_json(drv))
}
