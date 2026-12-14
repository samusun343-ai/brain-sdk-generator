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
use crate::trap::{disasm, owner_mod, pc_literal, Derivation, Mod};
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

fn table_entries(scanner: &Scanner, cand: &Create, va: u32, user_va: u32) -> Vec<u32> {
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

fn info_entries(scanner: &Scanner, cand: &Create) -> Vec<(u32, u32)> {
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
        let sane = info.iter().filter(|e| e.1 == 0).count() as f64 / info.len().max(1) as f64;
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
        doc.slots.insert(
            bucket,
            Slot {
                sig: cand.sig.clone(),
                count: cand.count,
                module: cand.module.clone(),
                table_user_va: cand.table,
                table_kernel_va: cand.kernel_table.unwrap_or(cand.table),
                info_va: cand.info,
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
