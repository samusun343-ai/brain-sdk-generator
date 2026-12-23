//! Dynamic-registration derivation: Rust port of the internal
//! derivation in `extract/layers/dynamic_registration.py`
//! (stage 2, second hot layer).
//!
//! External-server buckets have no static descriptor: their API
//! sets are registered at boot by server code in the image itself.
//! A registration site is a call whose arguments are a short
//! signature string, a slot count, an implementation table and an
//! info array (resolved by abstract interpretation of the
//! registering function: pc literals, immediate arithmetic, struct
//! field loads), followed in the same function by calls on the
//! returned handle that assign an explicit bucket number (or a
//! bit-31 auto-assign bucket) and optionally a separate kernel-mode
//! table. No module name, export name, bucket number or address is
//! hardcoded; the shape is validated against the trap census and
//! the table/info contents. BSS tables are reconstructed only from
//! proven writes (copy calls + constant stores).
//!
//! The Python original matches capstone operand text with regexes;
//! this port matches structured operands, preserving the abstract
//! interpretation, CFG join and abstain rules. Golden: derived doc
//! identical to Python on the input image.

use crate::arm::Insn;
use crate::trap::{disasm, info_entry_sane, owner_mod, pc_literal, Derivation, Mod};
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_FUNC_BYTES: u32 = 0x4000;
const COND_SUFFIXES: [&str; 15] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Val {
    Const(u32),
    Handle(String, u32, u32), // (module, func_va, call addr)
}

type State = (HashMap<u8, Val>, HashMap<u32, Val>);

#[derive(Debug, Clone, PartialEq)]
pub struct Create {
    pub site: (String, u32, u32),
    pub module: String,
    pub func: u32,
    pub sig: String,
    pub count: u32,
    pub table: u32,
    pub info: u32,
    pub bucket: Option<u32>,
    pub bit31: bool,
    pub kernel_table: Option<u32>,
}

pub struct Scanner<'a> {
    mods: &'a [Mod],
    pub creates: Vec<Create>,
    pub copies: Vec<(String, u32, u32, u32)>,
    /// (module, func) -> addr -> set of stored consts (None = unknown store)
    pub stores: HashMap<(String, u32), HashMap<u32, HashSet<Option<u32>>>>,
}

fn raw_dw(mod_: Option<&Mod>, va: u32) -> Option<u32> {
    let mod_ = mod_?;
    let rva = va.wrapping_sub(mod_.base);
    for s in &mod_.pe.sections {
        if s.virtual_address <= rva && rva < s.virtual_address.wrapping_add(s.raw_size) {
            let off = (s.raw_offset + (rva - s.virtual_address)) as usize;
            if off + 4 <= mod_.data.len() {
                return Some(u32::from_le_bytes(
                    mod_.data[off..off + 4].try_into().unwrap(),
                ));
            }
        }
    }
    None
}

fn owner<'a>(mods: &'a [Mod], va: u32, prefer: Option<&'a Mod>) -> Option<&'a Mod> {
    if let Some(p) = prefer {
        let span = (p.data.len() as u32).max(p.end_rva);
        if p.base <= va && va < p.base.wrapping_add(span) {
            return Some(p);
        }
    }
    owner_mod(mods, va)
}

fn sig_at(mods: &[Mod], mod_: &Mod, va: u32) -> Option<String> {
    let om = owner(mods, va, Some(mod_));
    let mut raw = Vec::new();
    for i in (0..8).step_by(4) {
        let v = raw_dw(om, va.wrapping_add(i))?;
        raw.extend_from_slice(&v.to_le_bytes());
    }
    let alnum = |b: u8| b.is_ascii_alphanumeric();
    if raw[..3].iter().all(|&b| alnum(b)) && (raw[3] == 0 || alnum(raw[3])) {
        Some(crate::pe::ascii_replace(&raw[..4]))
    } else {
        None
    }
}

/// Python `_Scanner._base_mn`: base name from the fixed list with
/// optional condition suffix (cs/cc spelling) and optional `s`.
fn base_mn(mn: &str) -> &str {
    const BASES: &[&str] = &[
        "mov", "mvn", "ldr", "ldrb", "ldrh", "str", "strb", "strh", "add", "sub", "pop", "push",
        "cmp", "cmn", "tst", "teq", "orr", "and", "eor", "ldmfd", "ldmia", "ldm", "stmfd", "stmdb",
        "stmia",
    ];
    for base in BASES {
        if let Some(rest) = mn.strip_prefix(base) {
            let rest = COND_SUFFIXES
                .iter()
                .find_map(|c| rest.strip_prefix(c))
                .unwrap_or(rest);
            if rest.is_empty() || rest == "s" {
                return base;
            }
        }
    }
    mn
}

/// Python `_Scanner._conditional`.
fn conditional(mn: &str) -> bool {
    if matches!(
        mn,
        "movs" | "adds" | "subs" | "ands" | "orrs" | "eors" | "ldrsb" | "ldrsh"
    ) {
        return false;
    }
    COND_SUFFIXES.iter().any(|c| {
        mn.ends_with(c)
            || mn
                .strip_suffix('s')
                .map(|m| m.ends_with(c))
                .unwrap_or(false)
    })
}

fn is_call(mn: &str) -> bool {
    if mn == "blx" {
        return true;
    }
    match mn.strip_prefix("bl") {
        Some("") => true,
        Some(rest) => COND_SUFFIXES.contains(&rest),
        None => false,
    }
}

fn is_branch(mn: &str) -> bool {
    match mn.strip_prefix('b') {
        Some("") => true,
        Some(rest) => COND_SUFFIXES.contains(&rest),
        None => false,
    }
}

fn is_return(ins: &Insn) -> bool {
    (ins.mnemonic.starts_with("pop") && ins.reglist & (1 << 15) != 0)
        || (ins.mnemonic == "mov" && ins.rd == Some(15) && ins.rm == Some(14) && ins.imm.is_none())
}

/// First operand register when capstone prints one and it matches
/// the Python `_REG_RE` (r0-r12 aliases, lr, sp; not pc).
fn dst_reg(ins: &Insn) -> Option<u8> {
    let base = base_mn(&ins.mnemonic);
    let reg = match base {
        "cmp" | "cmn" | "tst" | "teq" => ins.rn,
        "push" | "pop" => None,
        "ldm" | "ldmia" | "ldmfd" | "stmdb" | "stmia" | "stmfd" => ins.rn,
        _ => ins.rd,
    }?;
    if reg == 15 {
        None
    } else {
        Some(reg)
    }
}

impl<'a> Scanner<'a> {
    pub fn new(mods: &'a [Mod]) -> Self {
        Scanner {
            mods,
            creates: Vec::new(),
            copies: Vec::new(),
            stores: HashMap::new(),
        }
    }

    fn is_code(&self, va: u32, prefer: &Mod) -> bool {
        let om = match owner(self.mods, va, Some(prefer)) {
            Some(m) => m,
            None => return false,
        };
        let rva = va.wrapping_sub(om.base);
        let idx = match om.starts.binary_search(&rva) {
            Ok(i) => i,
            Err(0) => return false,
            Err(i) => i - 1,
        };
        let e = om
            .starts
            .get(idx + 1)
            .copied()
            .unwrap_or(om.starts[idx] + 4096);
        om.starts[idx] <= rva && rva < e
    }

    pub fn scan(&mut self, mod_idx: usize, start_va: u32, end_va: u32) {
        let mod_ = &self.mods[mod_idx];
        let insns = disasm(mod_, start_va, end_va);
        if insns.is_empty() {
            return;
        }
        let addr_idx: HashMap<u32, usize> = insns
            .iter()
            .enumerate()
            .map(|(i, ins)| (ins.addr, i))
            .collect();
        let mut leaders: HashSet<usize> = HashSet::from([0]);
        for (i, ins) in insns.iter().enumerate() {
            if is_branch(&ins.mnemonic) || ins.mnemonic.starts_with("bx") {
                if let Some(tgt) = ins.branch_target {
                    if let Some(&ti) = addr_idx.get(&tgt) {
                        leaders.insert(ti);
                    }
                }
                if i + 1 < insns.len() {
                    leaders.insert(i + 1);
                }
            }
        }
        let mut starts: Vec<usize> = leaders.into_iter().collect();
        starts.sort_unstable();
        let blocks: Vec<(usize, usize)> = starts
            .iter()
            .enumerate()
            .map(|(j, &s)| {
                (
                    s,
                    if j + 1 < starts.len() {
                        starts[j + 1]
                    } else {
                        insns.len()
                    },
                )
            })
            .collect();
        let mut block_of = vec![0usize; insns.len()];
        for (bi, &(s, e)) in blocks.iter().enumerate() {
            for i in s..e {
                block_of[i] = bi;
            }
        }
        let mut succ: Vec<HashSet<usize>> = vec![HashSet::new(); blocks.len()];
        for (bi, &(_, e)) in blocks.iter().enumerate() {
            let last = &insns[e - 1];
            let fall = if bi + 1 < blocks.len() {
                Some(bi + 1)
            } else {
                None
            };
            if is_branch(&last.mnemonic) {
                if let Some(tgt) = last.branch_target {
                    if let Some(&ti) = addr_idx.get(&tgt) {
                        succ[bi].insert(block_of[ti]);
                    }
                }
                if last.mnemonic != "b" {
                    if let Some(f) = fall {
                        succ[bi].insert(f);
                    }
                }
            } else if last.mnemonic.starts_with("bx") || is_return(last) {
                if last.mnemonic != "bx" {
                    if let Some(f) = fall {
                        succ[bi].insert(f);
                    }
                }
            } else if let Some(f) = fall {
                succ[bi].insert(f);
            }
        }
        let mut in_state: Vec<Option<State>> = vec![None; blocks.len()];
        in_state[0] = Some((HashMap::new(), HashMap::new()));
        let mut out_state: HashMap<usize, State> = HashMap::new();
        let mut worklist: Vec<usize> = vec![0];
        let mut queued: HashSet<usize> = HashSet::from([0]);
        let mut steps = 0;
        while let Some(bi) = worklist.pop() {
            queued.remove(&bi);
            steps += 1;
            if steps >= 4096 {
                break;
            }
            let state = match &in_state[bi] {
                Some(s) => s.clone(),
                None => continue,
            };
            let out = self.transfer(mod_idx, start_va, &insns, blocks[bi], &state, false);
            if out_state.get(&bi) == Some(&out) {
                continue;
            }
            out_state.insert(bi, out.clone());
            for &s2 in &succ[bi] {
                if s2 == 0 {
                    continue;
                }
                let joined = match &in_state[s2] {
                    None => out.clone(),
                    Some(cur) => join(cur, &out),
                };
                if in_state[s2].as_ref() != Some(&joined) {
                    in_state[s2] = Some(joined);
                    if !queued.contains(&s2) {
                        worklist.push(s2);
                        queued.insert(s2);
                    }
                }
            }
        }
        for (bi, &block) in blocks.iter().enumerate() {
            if let Some(state) = in_state[bi].clone() {
                self.transfer(mod_idx, start_va, &insns, block, &state, true);
            }
        }
    }

    fn transfer(
        &mut self,
        mod_idx: usize,
        func_va: u32,
        insns: &[Insn],
        block: (usize, usize),
        state: &State,
        record: bool,
    ) -> State {
        let mod_ = &self.mods[mod_idx];
        let mut regs = state.0.clone();
        let mut mem = state.1.clone();
        for ins in &insns[block.0..block.1] {
            let mn = ins.mnemonic.as_str();
            if is_call(mn) {
                self.call(mod_idx, func_va, ins, &mut regs, record);
                continue;
            }
            if is_branch(mn) || mn.starts_with("bx") {
                continue;
            }
            let cond = conditional(mn);
            let base = base_mn(mn);
            let dst = dst_reg(ins);
            match base {
                "mov" | "movs" if dst.is_some() => {
                    let dst = dst.unwrap();
                    let val = if let Some(imm) = ins.imm {
                        Some(Val::Const(imm as u32))
                    } else if ins.rm.is_some()
                        && ins.shift_imm == Some(0)
                        && ins.shift_type == Some(0)
                    {
                        regs.get(&ins.rm.unwrap()).cloned()
                    } else {
                        None
                    };
                    if cond || val.is_none() {
                        regs.remove(&dst);
                    } else {
                        regs.insert(dst, val.unwrap());
                    }
                }
                "mvn" if dst.is_some() => {
                    let dst = dst.unwrap();
                    if let Some(imm) = ins.imm {
                        if !cond {
                            regs.insert(dst, Val::Const(!(imm as u32)));
                        } else {
                            regs.remove(&dst);
                        }
                    } else {
                        regs.remove(&dst);
                    }
                }
                "ldr" if dst.is_some() => {
                    let dst = dst.unwrap();
                    let mut val = None;
                    if ins.rn == Some(15) && ins.imm.is_some() {
                        val = pc_literal(mod_, ins).map(Val::Const);
                    } else if ins.pre_index
                        && ins.rm.is_none()
                        && matches!(ins.rn, Some(r) if r != 13 && r != 15)
                    {
                        let breg = ins.rn.unwrap();
                        let off = ins.imm.unwrap_or(0);
                        if let Some(Val::Const(bv)) = regs.get(&breg) {
                            let a = bv.wrapping_add(off as u32);
                            if let Some(v) = mem.get(&a) {
                                val = Some(v.clone());
                            } else {
                                val = raw_dw(owner(self.mods, a, Some(mod_)), a).map(Val::Const);
                            }
                        }
                        if ins.writeback {
                            regs.remove(&breg);
                        }
                    }
                    if cond || val.is_none() {
                        regs.remove(&dst);
                    } else {
                        regs.insert(dst, val.unwrap());
                    }
                }
                "add" | "sub" | "orr" | "and" | "eor" if dst.is_some() => {
                    let dst = dst.unwrap();
                    let mut val = None;
                    if let Some(rn) = ins.rn {
                        let bv = regs.get(&rn).cloned();
                        if let Some(imm) = ins.imm {
                            if let Some(Val::Const(b)) = bv {
                                val = Some(Val::Const(fold(base, b, imm as u32)));
                            }
                        } else if ins.rm.is_some()
                            && ins.shift_imm == Some(0)
                            && ins.shift_type == Some(0)
                        {
                            let ov = regs.get(&ins.rm.unwrap()).cloned();
                            if let (Some(Val::Const(b)), Some(Val::Const(o))) = (bv, ov) {
                                val = Some(Val::Const(fold(base, b, o)));
                            }
                        }
                    }
                    if cond || val.is_none() {
                        regs.remove(&dst);
                    } else {
                        regs.insert(dst, val.unwrap());
                    }
                }
                "str" => {
                    // str src, [base, #off]!? with src/base not sp/pc
                    if ins.pre_index
                        && ins.rm.is_none()
                        && matches!(ins.rd, Some(r) if r != 13 && r != 15)
                        && matches!(ins.rn, Some(r) if r != 13 && r != 15)
                    {
                        let src = ins.rd.unwrap();
                        let breg = ins.rn.unwrap();
                        let off = ins.imm.unwrap_or(0);
                        if let Some(Val::Const(bv)) = regs.get(&breg).cloned() {
                            let a = bv.wrapping_add(off as u32);
                            let val = regs.get(&src).cloned();
                            if cond {
                                mem.remove(&a);
                            } else if let Some(v) = &val {
                                mem.insert(a, v.clone());
                                if record {
                                    if let Val::Const(c) = v {
                                        self.stores
                                            .entry((mod_.name.clone(), func_va))
                                            .or_default()
                                            .entry(a)
                                            .or_default()
                                            .insert(Some(*c));
                                    }
                                }
                            } else {
                                mem.remove(&a);
                                if record {
                                    self.stores
                                        .entry((mod_.name.clone(), func_va))
                                        .or_default()
                                        .entry(a)
                                        .or_default()
                                        .insert(None);
                                }
                            }
                        }
                        if ins.writeback {
                            regs.remove(&breg);
                        }
                    }
                }
                "strb" | "strh" => {
                    if ins.rm.is_none() && matches!(ins.rn, Some(r) if r != 13 && r != 15) {
                        let breg = ins.rn.unwrap();
                        let off = if ins.pre_index {
                            ins.imm.unwrap_or(0)
                        } else {
                            0
                        };
                        if let Some(Val::Const(bv)) = regs.get(&breg) {
                            mem.remove(&bv.wrapping_add(off as u32));
                        }
                    }
                }
                "pop" => {
                    for r in 0..16u8 {
                        if r != 13 && r != 15 && ins.reglist & (1 << r) != 0 {
                            regs.remove(&r);
                        }
                    }
                }
                "cmp" | "cmn" | "tst" | "teq" | "push" | "nop" | "stmfd" | "stmdb" | "stmia" => {}
                _ => {
                    if let Some(dst) = dst {
                        regs.remove(&dst);
                    }
                }
            }
            if matches!(base, "ldmfd" | "ldmia" | "ldm") {
                for r in 0..16u8 {
                    if r != 13 && r != 15 && ins.reglist & (1 << r) != 0 {
                        regs.remove(&r);
                    }
                }
                // Python also pops the base register name found in
                // the operand text (rn appears before the list).
                if let Some(rn) = ins.rn {
                    if rn != 13 && rn != 15 {
                        regs.remove(&rn);
                    }
                }
            }
        }
        (regs, mem)
    }

    fn call(
        &mut self,
        mod_idx: usize,
        func_va: u32,
        ins: &Insn,
        regs: &mut HashMap<u8, Val>,
        record: bool,
    ) {
        let mod_ = &self.mods[mod_idx];
        let r: Vec<Option<Val>> = (0..4).map(|i| regs.get(&i).cloned()).collect();
        let cond = ins.mnemonic != "bl" && ins.mnemonic != "blx";
        let as_const = |v: &Option<Val>| match v {
            Some(Val::Const(c)) => Some(*c),
            _ => None,
        };
        if record {
            if let (Some(dst), Some(src), Some(n)) =
                (as_const(&r[0]), as_const(&r[1]), as_const(&r[2]))
            {
                if (8..=0x10000).contains(&n) && n % 4 == 0 {
                    self.copies.push((mod_.name.clone(), dst, src, n));
                }
            }
        }
        let mut site = None;
        if let (Some(sig_va), Some(count), Some(table), Some(info)) = (
            as_const(&r[0]),
            as_const(&r[1]),
            as_const(&r[2]),
            as_const(&r[3]),
        ) {
            let sig = if (1..=256).contains(&count) {
                sig_at(self.mods, mod_, sig_va)
            } else {
                None
            };
            if let Some(sig) = sig {
                if owner(self.mods, table, Some(mod_)).is_some()
                    && owner(self.mods, info, Some(mod_)).is_some()
                {
                    let s = (mod_.name.clone(), func_va, ins.addr);
                    site = Some(s.clone());
                    if record && !self.creates.iter().any(|c| c.site == s) {
                        self.creates.push(Create {
                            site: s,
                            module: mod_.name.clone(),
                            func: func_va,
                            sig,
                            count,
                            table,
                            info,
                            bucket: None,
                            bit31: false,
                            kernel_table: None,
                        });
                    }
                }
            }
        }
        if record {
            if let (Some(Val::Handle(m, f, a)), Some(v)) = (&r[0], as_const(&r[1])) {
                let site_key = (m.clone(), *f, *a);
                let v_is_table =
                    owner(self.mods, v, Some(mod_)).is_some() && !self.is_code(v, mod_);
                for c in &mut self.creates {
                    if c.site != site_key {
                        continue;
                    }
                    if v & 0x8000_0000 != 0 && (v & 0x7FFF_FFFF) <= 0x7F {
                        c.bucket = Some(v & 0x7FFF_FFFF);
                        c.bit31 = true;
                    } else if (1..=0x7F).contains(&v) && c.bucket.is_none() {
                        c.bucket = Some(v);
                    } else if v_is_table {
                        if c.kernel_table.is_none() {
                            c.kernel_table = Some(v);
                        }
                    }
                }
            }
        }
        for name in [0u8, 1, 2, 3, 14, 12] {
            regs.remove(&name);
        }
        if let Some(s) = site {
            if !cond {
                regs.insert(0, Val::Handle(s.0, s.1, s.2));
            }
        }
    }
}

fn join(a: &State, b: &State) -> State {
    let regs =
        a.0.iter()
            .filter(|(k, v)| b.0.get(k) == Some(v))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
    let mem =
        a.1.iter()
            .filter(|(k, v)| b.1.get(k) == Some(v))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
    (regs, mem)
}

fn fold(base: &str, a: u32, b: u32) -> u32 {
    match base {
        "add" => a.wrapping_add(b),
        "sub" => a.wrapping_sub(b),
        "orr" => a | b,
        "and" => a & b,
        _ => a ^ b,
    }
}

pub(crate) fn table_entries(scanner: &Scanner, cand: &Create, va: u32, user_va: u32) -> Vec<u32> {
    let mod_ = scanner.mods.iter().find(|m| m.name == cand.module).unwrap();
    let om = owner(scanner.mods, va, Some(mod_));
    let mut copy_src = None;
    for (mname, dst, src, n) in &scanner.copies {
        if mname == &cand.module && *dst == va && *src == user_va && *n >= cand.count * 4 {
            copy_src = Some(*src);
        }
    }
    let empty = HashMap::new();
    let stores = scanner
        .stores
        .get(&(cand.module.clone(), cand.func))
        .unwrap_or(&empty);
    let mut out = Vec::new();
    for i in 0..cand.count {
        let a = va.wrapping_add(i * 4);
        let mut v = raw_dw(om, a);
        if v.is_none() {
            if let Some(src) = copy_src {
                let sa = src.wrapping_add(i * 4);
                v = raw_dw(owner(scanner.mods, sa, Some(mod_)), sa);
            }
        }
        if let Some(vals) = stores.get(&a) {
            let consts: HashSet<u32> = vals.iter().filter_map(|x| *x).collect();
            v = if consts.len() == 1 && !vals.contains(&None) {
                consts.into_iter().next()
            } else {
                Some(0)
            };
        }
        out.push(v.unwrap_or(0));
    }
    out
}

pub(crate) fn info_entries(scanner: &Scanner, cand: &Create) -> Vec<(u32, u32)> {
    let mod_ = scanner.mods.iter().find(|m| m.name == cand.module).unwrap();
    let om = owner(scanner.mods, cand.info, Some(mod_));
    let empty = HashMap::new();
    let stores = scanner
        .stores
        .get(&(cand.module.clone(), cand.func))
        .unwrap_or(&empty);
    let mut out = Vec::new();
    for i in 0..cand.count {
        let mut pair = [0u32; 2];
        for (j, slot) in pair.iter_mut().enumerate() {
            let a = cand.info.wrapping_add(i * 8 + j as u32 * 4);
            let mut v = raw_dw(om, a);
            if let Some(vals) = stores.get(&a) {
                let consts: HashSet<u32> = vals.iter().filter_map(|x| *x).collect();
                v = if consts.len() == 1 && !vals.contains(&None) {
                    consts.into_iter().next()
                } else {
                    Some(0)
                };
            }
            *slot = v.unwrap_or(0);
        }
        out.push((pair[0], pair[1]));
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct SlotEntry {
    pub u: u32,
    pub impl_user: u32,
    pub impl_kernel: u32,
    pub info_e0: u32,
    pub info_e1: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Slot {
    pub sig: String,
    pub count: u32,
    pub module: String,
    pub table_user_va: u32,
    pub table_kernel_va: u32,
    pub info_va: u32,
    /// Owner module of the info table and the info table's
    /// RVA in it (cycle 36 contract-site plumbing).  `None`
    /// when no module owns the info VA; then no anchor is
    /// recorded rather than a guessed one.  The table may
    /// be BSS-reconstructed from proven stores; the site is
    /// still the table entry VA in the owner module.
    pub info_site: Option<(String, u32)>,
    pub entries: Vec<SlotEntry>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct DynDoc {
    pub slots: BTreeMap<u32, Slot>,
    pub null_copy_slots: BTreeMap<u32, Vec<(String, u32, String)>>,
    pub candidates: usize,
    pub conflicts: Vec<(u32, usize)>,
    pub rejected: Vec<(u32, String)>,
}

/// Derive dynamic-bucket slots from image bytes only. `drv` is the
/// trap-dispatch derivation (registered buckets + census rows).
pub fn derive_dynamic_registration(mods: &[Mod], drv: &Derivation) -> DynDoc {
    let mut scanner = Scanner::new(mods);
    for (mi, mod_) in mods.iter().enumerate() {
        for &s in &mod_.starts {
            let va = mod_.base.wrapping_add(s);
            let end = mod_.base.wrapping_add(mod_.func_end(s));
            if end.wrapping_sub(va) <= MAX_FUNC_BYTES {
                scanner.scan(mi, va, end);
            }
        }
    }
    let bucket_mask = drv.resolver.as_ref().map(|r| r.bucket_mask).unwrap_or(0x7F);
    let mut census_max: HashMap<i64, i64> = HashMap::new();
    for r in &drv.rows {
        let e = census_max.entry(r.bucket).or_insert(-1);
        *e = (*e).max(r.u);
    }
    let mut doc = DynDoc {
        candidates: scanner.creates.len(),
        ..Default::default()
    };
    let mut by_bucket: BTreeMap<u32, Vec<Create>> = BTreeMap::new();
    for cand in &scanner.creates {
        let bucket = match cand.bucket {
            Some(b) if (b as i64) <= bucket_mask => b,
            _ => continue,
        };
        if cand.bit31 {
            doc.null_copy_slots.entry(bucket).or_default().push((
                cand.sig.clone(),
                cand.count,
                cand.module.clone(),
            ));
            continue;
        }
        if drv.registered.contains_key(&(bucket as i64)) {
            continue;
        }
        by_bucket.entry(bucket).or_default().push(cand.clone());
    }
    for (bucket, cands) in by_bucket {
        let keys: HashSet<(&str, u32, u32, u32, Option<u32>)> = cands
            .iter()
            .map(|c| (c.sig.as_str(), c.count, c.table, c.info, c.kernel_table))
            .collect();
        if keys.len() != 1 {
            doc.conflicts.push((bucket, cands.len()));
            continue;
        }
        let cand = &cands[0];
        if census_max.get(&(bucket as i64)).copied().unwrap_or(-1) >= cand.count as i64 {
            doc.rejected
                .push((bucket, "census slot outside count".into()));
            continue;
        }
        let user = table_entries(&scanner, cand, cand.table, cand.table);
        let kern = match cand.kernel_table {
            Some(kt) => table_entries(&scanner, cand, kt, cand.table),
            None => user.clone(),
        };
        let info = info_entries(&scanner, cand);
        let mod_ = mods.iter().find(|m| m.name == cand.module).unwrap();
        let code_frac = |entries: &[u32]| -> f64 {
            entries
                .iter()
                .filter(|&&v| v == 0 || scanner.is_code(v, mod_))
                .count() as f64
                / entries.len().max(1) as f64
        };
        let sane = info.iter().filter(|e| info_entry_sane(e.0, e.1)).count() as f64
            / info.len().max(1) as f64;
        if code_frac(&user) < 0.8 || code_frac(&kern) < 0.8 || sane < 0.8 {
            doc.rejected.push((
                bucket,
                format!(
                    "table/info shape: user {:.2} kernel {:.2} info {:.2}",
                    code_frac(&user),
                    code_frac(&kern),
                    sane
                ),
            ));
            continue;
        }
        let info_site = owner(mods, cand.info, Some(mod_))
            .map(|om| (om.name.clone(), cand.info.wrapping_sub(om.base)));
        doc.slots.insert(
            bucket,
            Slot {
                sig: cand.sig.clone(),
                count: cand.count,
                module: cand.module.clone(),
                table_user_va: cand.table,
                table_kernel_va: cand.kernel_table.unwrap_or(cand.table),
                info_va: cand.info,
                info_site,
                entries: (0..cand.count)
                    .map(|i| SlotEntry {
                        u: i,
                        impl_user: user[i as usize],
                        impl_kernel: kern[i as usize],
                        info_e0: info[i as usize].0,
                        info_e1: info[i as usize].1,
                    })
                    .collect(),
            },
        );
    }
    doc
}

// ---------------------------------------------------------------------------
// apply half (apply_dynamic_registration + evidence-file loading)
// ---------------------------------------------------------------------------

use crate::infer::{fs, obj};
use crate::model::{parse_prototype, Json};
use crate::scan::scan_function_owncode;
use crate::trap::{
    is_const_stub, psl_marshal_refine, solid_argc, stub_purity, stub_synthesizes_stack_args,
    tag_psl_info, tag_psl_marshal, twin_of,
};

pub const EVIDENCE_FORMAT: &str = "dynamic-registration-evidence/1";
pub const DERIVATION_FORMAT: &str = "dynamic-registration-internal/1";

#[derive(Debug, Clone, Default)]
pub struct DynSlot {
    pub count: i64,
    /// (impl_user, impl_kernel, info_e0, info_e1)
    pub entries: Vec<(Option<i64>, Option<i64>, Option<i64>, Option<i64>)>,
    /// (info-table owner module, info-table RVA) when known
    /// from internal derivation (cycle 36).  Evidence-file
    /// loading leaves this `None`: that format carries no
    /// site, and none is invented.
    pub info_site: Option<(String, i64)>,
    /// Shift-uniqueness calibration inputs (cycle 131):
    /// table owner module, user impl-table VA and info-table
    /// VA from internal derivation.  Evidence-file loading
    /// leaves these `None` and calibration then fails closed
    /// (main-path adoption is unaffected).
    pub shift_owner: Option<String>,
    pub table_user_va: Option<i64>,
    pub info_va: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct DynApplyDoc {
    pub format: Option<String>,
    pub slots: BTreeMap<i64, DynSlot>,
    pub derivation: Option<Json>,
    pub null_copy_buckets: Vec<i64>,
}

fn hx(value: Option<&Json>) -> Option<i64> {
    match value {
        None | Some(Json::Null) => None,
        Some(v @ Json::Num(_)) => v.as_i64(),
        Some(Json::Str(s)) => i64::from_str_radix(
            s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim()),
            16,
        )
        .ok(),
        _ => None,
    }
}

/// `load_dynamic_registration_evidence`: validate and convert.
/// Err message mirrors the Python ValueError text.
pub fn load_dynamic_registration_evidence(doc: &Json) -> Result<DynApplyDoc, String> {
    if fs(doc, "format") != Some(EVIDENCE_FORMAT) {
        return Err("unsupported format".into());
    }
    let slots = match doc.get("slots") {
        Some(s @ Json::Obj(_)) => s,
        _ => return Err("no slots".into()),
    };
    let mut out = DynApplyDoc {
        format: Some(EVIDENCE_FORMAT.to_string()),
        derivation: doc.get("derivation").cloned(),
        null_copy_buckets: doc
            .get("null_copy_slots")
            .map(|n| {
                n.fields()
                    .iter()
                    .filter_map(|(k, _)| k.parse::<i64>().ok())
                    .collect()
            })
            .unwrap_or_default(),
        ..Default::default()
    };
    for (key, slot) in slots.fields() {
        let count = match slot.get("count").and_then(|v| v.as_i64()) {
            Some(c) if c > 0 => c,
            _ => return Err(format!("slot {key:?} has a bad count")),
        };
        let entries = match slot.get("entries").and_then(|v| v.as_arr()) {
            Some(e) if e.len() as i64 == count => e,
            _ => return Err(format!("slot {key:?} entries/count mismatch")),
        };
        let mut conv = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            if entry.get("u").and_then(|v| v.as_i64()) != Some(i as i64) {
                return Err(format!("slot {key:?} entry {i} is malformed"));
            }
            conv.push((
                hx(entry.get("impl_user")),
                hx(entry.get("impl_kernel")),
                hx(entry.get("info_e0")),
                hx(entry.get("info_e1")),
            ));
        }
        if let Ok(bucket) = key.parse::<i64>() {
            out.slots.insert(
                bucket,
                DynSlot {
                    count,
                    entries: conv,
                    info_site: None,
                    shift_owner: None,
                    table_user_va: None,
                    info_va: None,
                },
            );
        }
    }
    Ok(out)
}

pub fn dyn_doc_to_apply_doc(doc: &DynDoc) -> DynApplyDoc {
    let mut slots = BTreeMap::new();
    for (bucket, slot) in &doc.slots {
        slots.insert(
            *bucket as i64,
            DynSlot {
                count: slot.count as i64,
                info_site: slot
                    .info_site
                    .as_ref()
                    .map(|(m, rva)| (m.clone(), *rva as i64)),
                shift_owner: Some(slot.module.clone()),
                table_user_va: Some(slot.table_user_va as i64),
                info_va: Some(slot.info_va as i64),
                entries: slot
                    .entries
                    .iter()
                    .map(|e| {
                        (
                            Some(e.impl_user as i64),
                            Some(e.impl_kernel as i64),
                            Some(e.info_e0 as i64),
                            Some(e.info_e1 as i64),
                        )
                    })
                    .collect(),
            },
        );
    }
    let derivation = obj(vec![
        ("candidates", Json::int(doc.candidates as i64)),
        (
            "derived_buckets",
            Json::Arr(doc.slots.keys().map(|b| Json::int(*b as i64)).collect()),
        ),
        (
            "null_copy_buckets",
            Json::Arr(
                doc.null_copy_slots
                    .keys()
                    .map(|b| Json::int(*b as i64))
                    .collect(),
            ),
        ),
        (
            "conflicts",
            Json::Arr(
                doc.conflicts
                    .iter()
                    .map(|(b, n)| {
                        obj(vec![
                            ("bucket", Json::int(*b as i64)),
                            ("candidates", Json::int(*n as i64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "rejected",
            Json::Arr(
                doc.rejected
                    .iter()
                    .map(|(b, r)| {
                        obj(vec![
                            ("bucket", Json::int(*b as i64)),
                            ("reason", Json::str(r)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    DynApplyDoc {
        format: Some(DERIVATION_FORMAT.to_string()),
        slots,
        derivation: Some(derivation),
        null_copy_buckets: doc.null_copy_slots.keys().map(|b| *b as i64).collect(),
    }
}

pub fn apply_dynamic_registration(
    results: &mut Json,
    mods: &[Mod],
    drv: &Derivation,
    doc: &DynApplyDoc,
    doc_source: &str,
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
            crate::trap::derivation_summary_json(drv),
        );
    }
    let mod_by_name: HashMap<&str, &Mod> =
        mods.iter().map(|m| (m.name.as_str(), m)).collect();
    let names_per_trap = crate::trap::competing_pure_short_names(mods, &drv.rows);
    let mut mult: HashMap<(i64, &'static str, i64), Vec<i64>> = HashMap::new();
    for (bucket, slot) in &doc.slots {
        for (kind_idx, kind) in ["impl_user", "impl_kernel"].iter().enumerate() {
            for (u, entry) in slot.entries.iter().enumerate() {
                let impl_va = if kind_idx == 0 { entry.0 } else { entry.1 };
                if let Some(v) = impl_va {
                    if v != 0 {
                        mult.entry((*bucket, kind, v)).or_default().push(u as i64);
                    }
                }
            }
        }
    }
    let res_by_lower: HashMap<String, String> = results
        .fields()
        .iter()
        .map(|(k, _)| (k.to_lowercase(), k.clone()))
        .collect();
    // Cycle 90 (Y5) + cycle 131 (AA6): per-bucket info-table
    // calibration.  A constant-stub/thunk impl carries no argc
    // evidence of its own, but the registration info entry
    // still encodes the contract argc.  Adopt it only for
    // buckets where the info table's alignment and encoding
    // are calibrated on the same table.  Cycle 131 corrected
    // the definition: solid body argc is a lower bound (the
    // highest touched argument + 1; untouched tail arguments
    // are invisible), so equality with info argc conflates
    // encoding correctness with how many arguments impls
    // happen to touch.  A bucket now passes iff all of:
    // (1) dedup sample >= 10 unique non-stub impls (user+kernel
    // pooled against the one info table, same impl VA counted
    // once) with solid <= info in >= 95% (lower-bound
    // consistency; thresholds unchanged from cycle 90);
    // (2) shift uniqueness: shifting the impl-table base or
    // the info-table base by k in [-16,16]\{0} slots never
    // reaches the base composite (sane rate x marshal-nibble
    // validity x floor<=info rate); base >= 0.90 and
    // >= 1.25x the best shifted composite for both kinds.
    // Without shift inputs (evidence-file loading) calibration
    // fails closed.  Null impls stay held: their info entries
    // are predominantly zero-filled.
    let mut calib_pass: HashMap<i64, bool> = HashMap::new();
    {
        let mut solid_cache: HashMap<i64, Option<i64>> = HashMap::new();
        let mut stub_cache: HashMap<i64, bool> = HashMap::new();
        let mut floor_cache: HashMap<i64, Option<i64>> = HashMap::new();
        for (bucket, slot) in &doc.slots {
            let (mut dle, mut dtotal) = (0i64, 0i64);
            let mut seen_va: std::collections::HashSet<i64> =
                std::collections::HashSet::new();
            for (kind_idx, kind) in ["impl_user", "impl_kernel"].iter().enumerate() {
                for entry in &slot.entries {
                    let impl_va = if kind_idx == 0 { entry.0 } else { entry.1 };
                    let impl_va = match impl_va {
                        Some(v) if v != 0 => v,
                        _ => continue,
                    };
                    if entry.2.is_none()
                        || !info_entry_sane(
                            entry.2.unwrap_or(0) as u32,
                            entry.3.unwrap_or(0) as u32,
                        )
                    {
                        continue;
                    }
                    if mult.get(&(*bucket, kind, impl_va)).map(|v| v.len()).unwrap_or(0) != 1 {
                        continue;
                    }
                    let is_stub = *stub_cache.entry(impl_va).or_insert_with(|| {
                        match owner_mod(mods, impl_va as u32) {
                            Some(om) => {
                                let rva = (impl_va as u32).wrapping_sub(om.base);
                                let end = om.func_end(rva);
                                let oc = scan_function_owncode(&om.pe, &om.data, rva, end, false);
                                is_const_stub(
                                    om,
                                    impl_va as u32,
                                    oc.is_stub,
                                    oc.n_insns,
                                    oc.live_at_call.is_empty(),
                                )
                            }
                            None => false,
                        }
                    });
                    if is_stub {
                        continue;
                    }
                    let solid = *solid_cache.entry(impl_va).or_insert_with(|| {
                        let om = owner_mod(mods, impl_va as u32)?;
                        let rva = (impl_va as u32).wrapping_sub(om.base);
                        let end = om.func_end(rva);
                        let oc = scan_function_owncode(&om.pe, &om.data, rva, end, false);
                        solid_argc(
                            oc.is_thunk,
                            oc.argc,
                            &oc.live_at_call,
                            oc.argc_stack,
                            oc.returns_value,
                        )
                    });
                    if let Some(solid) = solid {
                        if seen_va.insert(impl_va) {
                            dtotal += 1;
                            if solid <= (entry.2.unwrap() & 15) {
                                dle += 1;
                            }
                        }
                    }
                }
            }
            // Shift-uniqueness composite (cycle 131).  Reads
            // shifted table/info entries from the owner module
            // exactly as the cycle-99 audit harness did.
            let shift_ok = (|| -> Option<bool> {
                let owner = mod_by_name.get(slot.shift_owner.as_deref()?)?;
                let table_va = slot.table_user_va? as u32;
                let info_va = slot.info_va? as u32;
                let composite = |kind: &str,
                                 k: i64,
                                 floor_cache: &mut HashMap<i64, Option<i64>>|
                 -> f64 {
                    let (mut n, mut sane, mut marshal_ok, mut marshal_n, mut floor_le, mut floor_n) =
                        (0i64, 0i64, 0i64, 0i64, 0i64, 0i64);
                    for (u, entry) in slot.entries.iter().enumerate() {
                        let (impl_va, e0, e1) = if kind == "table" {
                            let va = table_va
                                .wrapping_add(((u as i64 + k) * 4) as u32);
                            (
                                owner.dw(va).unwrap_or(0) as i64,
                                entry.2.unwrap_or(0),
                                entry.3.unwrap_or(0),
                            )
                        } else {
                            let va = info_va
                                .wrapping_add(((u as i64 + k) * 8) as u32);
                            (
                                entry.0.unwrap_or(0),
                                owner.dw(va).unwrap_or(0) as i64,
                                owner.dw(va.wrapping_add(4)).unwrap_or(0) as i64,
                            )
                        };
                        n += 1;
                        if info_entry_sane(e0 as u32, e1 as u32) {
                            sane += 1;
                        }
                        let argc = (e0 & 15) as usize;
                        if info_entry_sane(e0 as u32, e1 as u32) && argc <= 15 {
                            let stream: u64 =
                                ((e0 >> 4) as u64) | ((e1 as u64) << 28);
                            for i in 0..argc {
                                marshal_n += 1;
                                let c = ((stream >> (4 * i)) & 0xf) as u32;
                                if matches!(c, 0 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 12 | 13 | 14) {
                                    marshal_ok += 1;
                                }
                            }
                        }
                        if impl_va != 0 {
                            let floor = *floor_cache.entry(impl_va).or_insert_with(|| {
                                let om = owner_mod(mods, impl_va as u32)?;
                                let rva = (impl_va as u32).wrapping_sub(om.base);
                                let end = om.func_end(rva);
                                scan_function_owncode(&om.pe, &om.data, rva, end, false).argc
                            });
                            if let Some(f) = floor {
                                floor_n += 1;
                                if f <= (e0 & 15) {
                                    floor_le += 1;
                                }
                            }
                        }
                    }
                    if n == 0 || marshal_n == 0 || floor_n == 0 {
                        return 0.0;
                    }
                    (sane as f64 / n as f64)
                        * (marshal_ok as f64 / marshal_n as f64)
                        * (floor_le as f64 / floor_n as f64)
                };
                for kind in ["table", "info"] {
                    let base = composite(kind, 0, &mut floor_cache);
                    let best_shifted = (-16i64..=16)
                        .filter(|k| *k != 0)
                        .map(|k| composite(kind, k, &mut floor_cache))
                        .fold(0.0f64, f64::max);
                    if base < 0.90 || base < 1.25 * best_shifted {
                        return Some(false);
                    }
                }
                Some(true)
            })()
            .unwrap_or(false);
            calib_pass.insert(
                *bucket,
                dtotal >= 10 && dle * 20 >= dtotal * 19 && shift_ok,
            );
        }
    }
    let mut proto_changes = 0i64;
    let mut tier_only = 0i64;
    for r in &drv.rows {
        let bucket = r.bucket;
        let slot = match doc.slots.get(&bucket) {
            Some(s) => s,
            None => continue,
        };
        if drv.registered.contains_key(&bucket) {
            continue;
        }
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
        // Tier no longer gates the info reading (cycle 13):
        // exact info disagreement corrects at any tier.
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
        if u >= slot.count {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("u >= descriptor count")),
            ]));
            continue;
        }
        let kind: &'static str = if mod_.to_lowercase().starts_with("k.") {
            "impl_kernel"
        } else {
            "impl_user"
        };
        let entry = &slot.entries[u as usize];
        let impl_va = if kind == "impl_kernel" { entry.1 } else { entry.0 };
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
        if mult.get(&(bucket, kind, impl_va)).map(|v| v.len()).unwrap_or(0) != 1 {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("impl shared in table")),
            ]));
            continue;
        }
        // Cycle 99 (Z4): an empty competing-name set is not
        // evidence of sharing.  The census only counts pure
        // stubs of <=16 insns, so a pure but longer stub (own
        // purity already proven above) leaves the set empty.
        // Measured on held361: empty-set rows agree info ==
        // filed argc 42/42.  Relax only under the same
        // per-bucket info-table calibration gate as const-stub
        // consumption.
        // Cycle 131 (AA6): a competing name that is an alias of
        // this export (same RVA in the same module) is the same
        // stub under another name, so dispatch attribution is
        // still unique.  Relax only under the calibration gate
        // and only when every competing name is either this
        // name or such an alias; any other competing name
        // still holds.  Measured on held321: alias rows agree
        // info == filed argc 12/12.
        let calib_bucket = calib_pass.get(&bucket).copied().unwrap_or(false);
        let names_ok = match names_per_trap.get(&(bucket, u)) {
            Some(s) => {
                (s.len() == 1 && s.contains(name))
                    || (calib_bucket && {
                        let own_rva = m
                            .exports
                            .get(&Some(name.clone()))
                            .map(|e| e.rva & !1);
                        own_rva.is_some()
                            && s.iter().all(|n| {
                                n == name
                                    || m.exports
                                        .get(&Some(n.clone()))
                                        .map(|e| e.rva & !1)
                                        == own_rva
                            })
                    })
            }
            None => calib_bucket,
        };
        if !names_ok {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("trap shared by several API names")),
            ]));
            continue;
        }
        let om = match owner_mod(mods, impl_va as u32) {
            Some(m) => m,
            None => {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    ("reason", Json::str("impl owner unknown")),
                ]));
                continue;
            }
        };
        let rva = (impl_va as u32).wrapping_sub(om.base);
        let end = om.func_end(rva);
        let oc = scan_function_owncode(&om.pe, &om.data, rva, end, false);
        // Cycle 99 (Z4): a thunk impl (e.g. an IAT forward)
        // carries no argc evidence of its own, exactly like a
        // constant stub: the calibrated registration info
        // entry is the only contract evidence.  Measured on
        // held361: all 38 thunk-impl rows sit in a
        // calibration-passing bucket and agree info == filed
        // argc 38/38.  Adopt info only under the same
        // calibration gate; otherwise hold as before.
        let calib_ok = calib_pass.get(&bucket).copied().unwrap_or(false)
            && entry.2.is_some()
            && info_entry_sane(
                entry.2.unwrap_or(0) as u32,
                entry.3.unwrap_or(0) as u32,
            );
        let thunk_info_only = oc.is_thunk && calib_ok;
        if oc.is_thunk && !thunk_info_only {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("impl is thunk")),
            ]));
            continue;
        }
        let stub_info_only = is_const_stub(
            om,
            impl_va as u32,
            oc.is_stub,
            oc.n_insns,
            oc.live_at_call.is_empty(),
        );
        if stub_info_only && !calib_ok {
            held.push(obj(vec![
                ("module", Json::str(mod_)),
                ("export", Json::str(name)),
                ("reason", Json::str("impl is constant stub")),
            ]));
            continue;
        }
        let info_only = stub_info_only || thunk_info_only;
        let e0 = entry.2;
        let e1 = entry.3;
        let info = e0.map(|v| v & 15);
        let info_sane = info.is_some()
            && info_entry_sane(e0.unwrap_or(0) as u32, e1.unwrap_or(0) as u32);
        let floor = oc.argc;
        let stack = oc.argc_stack;
        let solid = solid_argc(oc.is_thunk, floor, &oc.live_at_call, stack, oc.returns_value);
        let (adopted, source): (i64, &'static str) = if info_only {
            // Calibrated info entry is the only argc evidence;
            // the stub/thunk body itself proves nothing.
            (
                info.unwrap(),
                if thunk_info_only {
                    "info-thunk-impl"
                } else {
                    "info-const-stub"
                },
            )
        } else if let Some(solid) = solid {
            if info_sane && info != Some(solid) {
                // Cycle 131 (AA6): solid is a lower bound, not
                // an exact argc.  solid < info in a calibrated
                // bucket is floor-consistent (untouched tail
                // argument), not a contradiction; adopt the
                // calibrated info argc.  solid > info remains
                // a true contradiction and stays held.
                // Measured on held321: 5 such rows, info ==
                // filed argc 5/5; the 2 solid > info rows
                // disagree with filed argc and stay held.
                if calib_ok && solid < info.unwrap() {
                    (info.unwrap(), "info-calibrated-floor")
                } else {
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
            } else if !info_sane && e1.is_some() && e1 != Some(0) {
                held.push(obj(vec![
                    ("module", Json::str(mod_)),
                    ("export", Json::str(name)),
                    ("reason", Json::str("info entry not sane, solid held")),
                ]));
                continue;
            } else {
                (solid, "solid-impl")
            }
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
            // Cycle 131 (AA6): touched stack slots are also a
            // lower bound.  stack < info - 4 in a calibrated
            // bucket is floor-consistent; stack above the info
            // argc (or any stack use with info <= 4) remains a
            // contradiction.  Measured on held321: 6 such
            // rows, info == filed argc 6/6.
            let stack_floor = info > 4 && stack < info - 4;
            if (info <= 4 && stack != 0)
                || (info > 4 && stack != info - 4 && !(calib_ok && stack_floor))
            {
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
            if stack_floor {
                (info, "info-calibrated-floor")
            } else {
                (info, "info")
            }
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
        // Contract-table site (cycle 36): the dynamic-
        // registration info entry actually read (8-byte
        // entries), in its owner module.  Never the body.
        let contract_site: Option<(String, i64, i64)> =
            slot.info_site.as_ref().map(|(m, rva)| {
                (
                    m.clone(),
                    rva + u * 8,
                    crate::anchors::SITE_DYNREG_INFO,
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
                psl_marshal_refine(
                    &base,
                    e0.unwrap_or(0) as u32,
                    e1.unwrap_or(0) as u32,
                )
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
            continue;
        }
        let new_types: Vec<String> = if !refined_types.is_empty() {
            refined_types
        } else if adopted_usize < types.len() {
            types[..adopted_usize].to_vec()
        } else {
            let mut v = types.clone();
            v.extend(
                std::iter::repeat("DWORD".to_string()).take(adopted_usize - types.len()),
            );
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
            // Adoption is device-derived inference; without
            // this, entries adopted from an unknown source
            // stay classified unknown downstream (cycle 90).
            if matches!(fs(e, "sig_source"), None | Some("unknown")) {
                e.set("sig_source", Json::str("inferred"));
            }
            let tags: Vec<String> = e
                .get("sig_tags")
                .and_then(|t| t.as_arr())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if !tags.iter().any(|t| t == "round28:dynamic-registration") {
                let mut tags = tags;
                tags.push("round28:dynamic-registration".to_string());
                e.set(
                    "sig_tags",
                    Json::Arr(tags.into_iter().map(Json::Str).collect()),
                );
            }
        }
        if old_proto.as_str() == Some(new_proto.as_str()) {
            tier_only += 1;
        } else {
            proto_changes += 1;
        }
        changes.push(obj(vec![
            ("module", Json::str(mod_)),
            ("export", Json::str(name)),
            ("old_prototype", old_proto),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", Json::str(&tier)),
            ("new_tier", Json::str(new_tier)),
            ("trap", Json::str(&format!("{:#x}", r.trap))),
            ("bucket", Json::int(bucket)),
            ("u", Json::int(u)),
            ("impl", Json::str(&format!("{impl_va:#x}"))),
            ("adopted_argc", Json::int(adopted)),
            ("source", Json::str(source)),
            ("info_argc", info.map(Json::int).unwrap_or(Json::Null)),
            ("impl_floor", floor.map(Json::int).unwrap_or(Json::Null)),
            ("table", Json::str(kind)),
        ]));
    }
    let mut buckets: Vec<i64> = changes
        .iter()
        .filter_map(|c| c.get("bucket").and_then(|v| v.as_i64()))
        .collect();
    buckets.sort_unstable();
    buckets.dedup();
    let mut null_copy = doc.null_copy_buckets.clone();
    null_copy.sort_unstable();
    let summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("adoptions", Json::int(changes.len() as i64)),
        ("proto_changes", Json::int(proto_changes)),
        ("tier_only", Json::int(tier_only)),
        ("held", Json::int(held.len() as i64)),
        (
            "buckets",
            Json::Arr(buckets.iter().map(|b| Json::int(*b)).collect()),
        ),
        ("source", Json::str(doc_source)),
        (
            "evidence_format",
            doc.format.as_ref().map(|f| Json::str(f)).unwrap_or(Json::Null),
        ),
        (
            "derivation",
            doc.derivation.clone().unwrap_or(Json::Null),
        ),
        (
            "null_copy_slots",
            Json::Arr(null_copy.iter().map(|b| Json::int(*b)).collect()),
        ),
    ]);
    (changes, held, summary)
}
