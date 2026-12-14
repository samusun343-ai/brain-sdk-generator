//! Transfer-read taint classifier: Rust port of
//! `extract/transfer_read_r7a.py` (_Classifier + ImageSet).
//!
//! Capstone detail operands are reconstructed from the decoder's
//! mnemonic/op_str text; disassembly stops at the first undecodable
//! word exactly like capstone without skipdata. Verdicts per entry
//! origin: read / unknown / dead, with reasons.

use crate::arm::disasm_arm;
use crate::opstr::format_operands;
use crate::pdata::{parse_pdata, PdataResult};
use crate::pe::{parse_pe, PEFile};
use crate::thumb::disasm_thumb;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_DEPTH: i64 = 6;
const MAX_FUNCTION_BYTES: i64 = 8192;
const MAX_WORKLIST_STEPS: usize = 4000;
const MAX_STACK_ARG_SLOTS: i64 = 4;
const ARG_REGS: [&str; 4] = ["r0", "r1", "r2", "r3"];

pub struct ModuleImage {
    pub name: String,
    pub data: Vec<u8>,
    pub pe: PEFile,
    pub pdata: Option<PdataResult>,
}

impl ModuleImage {
    pub fn new(name: String, data: Vec<u8>) -> Option<Self> {
        let pe = parse_pe(&data).ok()?;
        let pdata = Some(parse_pdata(&pe, &data));
        Some(ModuleImage {
            name,
            data,
            pe,
            pdata,
        })
    }
    pub fn image_base(&self) -> u32 {
        self.pe.image_base
    }
    pub fn read_bytes(&self, rva: i64, n: usize) -> Option<&[u8]> {
        for s in &self.pe.sections {
            let va = s.virtual_address as i64;
            if va <= rva && rva < va + s.virtual_size as i64 {
                let off = s.raw_offset as i64 + (rva - va);
                if off >= 0 && (off as usize) < self.data.len() {
                    let off = off as usize;
                    return Some(&self.data[off..(off + n).min(self.data.len())]);
                }
                return None;
            }
        }
        None
    }
    pub fn read_u32(&self, rva: i64) -> Option<u32> {
        let b = self.read_bytes(rva, 4)?;
        if b.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes(b[..4].try_into().unwrap()))
    }
    pub fn read_u32_va(&self, va: u32) -> Option<u32> {
        self.read_u32((va.wrapping_sub(self.image_base())) as i64)
    }
    pub fn function_end(&self, start_rva: i64) -> i64 {
        if let Some(pd) = &self.pdata {
            if let Some(enc) = pd.enclosing(start_rva as u32) {
                if enc.end_rva as i64 > start_rva {
                    return (enc.end_rva as i64).min(start_rva + MAX_FUNCTION_BYTES);
                }
            }
            if let Some((s, _)) = pd
                .by_start
                .range((start_rva as u32).saturating_add(1)..)
                .next()
            {
                return (*s as i64).min(start_rva + MAX_FUNCTION_BYTES);
            }
        }
        start_rva + 512.min(MAX_FUNCTION_BYTES)
    }
    pub fn is_thumb(&self, rva: i64) -> bool {
        if let Some(pd) = &self.pdata {
            if let Some(enc) = pd.enclosing(rva as u32) {
                return enc.is_thumb();
            }
        }
        false
    }
}

pub struct ImageSet {
    pub modules: HashMap<String, ModuleImage>,
    /// VA -> (module_lower, export_rva, export_name)
    pub va_map: HashMap<u32, (String, u32, String)>,
}

impl ImageSet {
    /// `build_image_set`: ROM modules overwrite va_map entries
    /// (later module wins); extras are skipped when the name is
    /// already present and only setdefault into va_map.
    pub fn build(
        rom_modules: Vec<(String, Vec<u8>)>,
        extras: Vec<(String, Vec<u8>)>,
    ) -> Self {
        let mut mods: HashMap<String, ModuleImage> = HashMap::new();
        let mut va_map: HashMap<u32, (String, u32, String)> = HashMap::new();
        for (name, data) in rom_modules {
            let key = name.to_lowercase();
            if let Some(img) = ModuleImage::new(key.clone(), data) {
                for e in &img.pe.exports {
                    if e.forwarder.is_none() {
                        let va = img.pe.image_base.wrapping_add(e.rva & !1);
                        va_map.insert(
                            va,
                            (
                                key.clone(),
                                e.rva & !1,
                                e.name.clone().unwrap_or_else(|| {
                                    format!("Ordinal_{}", e.ordinal)
                                }),
                            ),
                        );
                    }
                }
                mods.insert(key, img);
            }
        }
        for (name, data) in extras {
            let key = name.to_lowercase();
            if mods.contains_key(&key) {
                continue;
            }
            if let Some(img) = ModuleImage::new(key.clone(), data) {
                for e in &img.pe.exports {
                    if e.forwarder.is_none() {
                        let va = img.pe.image_base.wrapping_add(e.rva & !1);
                        va_map.entry(va).or_insert_with(|| {
                            (
                                key.clone(),
                                e.rva & !1,
                                e.name.clone().unwrap_or_else(|| {
                                    format!("Ordinal_{}", e.ordinal)
                                }),
                            )
                        });
                    }
                }
                mods.insert(key, img);
            }
        }
        ImageSet {
            modules: mods,
            va_map,
        }
    }

    pub fn from_modules(modules: Vec<(String, Vec<u8>)>) -> Self {
        let mut mods: HashMap<String, ModuleImage> = HashMap::new();
        let mut va_map: HashMap<u32, (String, u32, String)> = HashMap::new();
        for (name, data) in modules {
            let key = name.to_lowercase();
            if mods.contains_key(&key) {
                continue;
            }
            if let Some(img) = ModuleImage::new(key.clone(), data) {
                for e in &img.pe.exports {
                    if e.forwarder.is_none() {
                        let va = img
                            .pe
                            .image_base
                            .wrapping_add(e.rva & !1);
                        va_map.entry(va).or_insert_with(|| {
                            (
                                key.clone(),
                                e.rva & !1,
                                e.name
                                    .clone()
                                    .unwrap_or_else(|| format!("Ordinal_{}", e.ordinal)),
                            )
                        });
                    }
                }
                mods.insert(key, img);
            }
        }
        ImageSet {
            modules: mods,
            va_map,
        }
    }

    pub fn module_for_va(&self, va: u32) -> Option<&(String, u32, String)> {
        self.va_map.get(&va)
    }

    pub fn resolve_thunk(&self, module_lower: &str, thunk_rva: i64) -> Option<(String, u32, String)> {
        let module = self.modules.get(module_lower)?;
        let data = module.read_bytes(thunk_rva, 16)?;
        if data.len() < 4 {
            return None;
        }
        let thumb = module.is_thumb(thunk_rva);
        let insns = disasm_detail(data, module.image_base().wrapping_add(thunk_rva as u32), thumb);
        if insns.is_empty() {
            return None;
        }
        let first = &insns[0];
        let base = parse_mnemonic(&first.mnemonic).0;
        if base == "ldr" && first.operands.len() >= 2 {
            if let (Operand::Reg(dst, _), Operand::Mem { base: mb, disp, .. }) =
                (&first.operands[0], &first.operands[1])
            {
                if dst == "pc" && mb == "pc" {
                    let lit_va = first
                        .addr
                        .wrapping_add(if thumb { 4 } else { 8 })
                        .wrapping_add(*disp as u32);
                    let target = module.read_u32_va(lit_va)?;
                    return self.module_for_va(target).cloned();
                }
            }
        }
        if base != "ldr" || first.operands.len() < 2 {
            return None;
        }
        let disp = match &first.operands[1] {
            Operand::Mem { base: mb, disp, .. } if mb == "pc" => *disp,
            _ => return None,
        };
        let lit_va = first
            .addr
            .wrapping_add(if thumb { 4 } else { 8 })
            .wrapping_add(disp as u32);
        let ptr = module.read_u32_va(lit_va)?;
        if insns.len() >= 2 {
            let second = &insns[1];
            let sbase = parse_mnemonic(&second.mnemonic).0;
            if sbase == "ldr" && second.operands.len() >= 2 {
                let target = module.read_u32_va(ptr)?;
                return self.module_for_va(target).cloned();
            }
            if sbase == "bx" {
                return self.module_for_va(ptr).cloned();
            }
        }
        None
    }
}

// ---------------------------------------------------------------------
// Capstone-detail operand reconstruction from mnemonic/op_str text.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Reg(String, bool), // name, shifted
    Imm(i64),
    Mem { base: String, index: String, disp: i64 },
}

#[derive(Debug, Clone)]
pub struct DetailInsn {
    pub addr: u32,
    pub size: u8,
    pub mnemonic: String,
    pub op_str: String,
    pub operands: Vec<Operand>,
    pub writeback: bool,
    pub conditional: bool,
    pub update_flags: bool,
}

const COND_SUFFIXES: [&str; 17] = [
    "eq", "ne", "hs", "cs", "lo", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
    "le", "al",
];
const BASE_MNEMONICS: &[&str] = &[
    "mov", "mvn", "add", "sub", "rsb", "adc", "sbc", "rsc", "and", "orr", "eor", "bic", "tst",
    "teq", "cmp", "cmn", "mul", "mla", "umull", "smull", "umlal", "smlal", "ldr", "str", "ldrb",
    "strb", "ldrh", "strh", "ldrsb", "strsb", "ldrsh", "strsh", "ldrd", "strd", "ldm", "stm",
    "push", "pop", "b", "bl", "bx", "blx", "svc", "swi", "lsl", "lsr", "asr", "ror", "rrx",
    "adr", "nop", "clz",
];

/// (base, cond, updates_flags) -- port of _parse_mnemonic. Iteration
/// order over the base set is set-order in Python; the forms are
/// unambiguous except documented branch/S cases, handled by the
/// same preference rules.
pub fn parse_mnemonic(mnemonic: &str) -> (String, String, bool) {
    const NO_S: [&str; 6] = ["b", "bl", "bx", "blx", "svc", "swi"];
    // Longest base first so e.g. "ldrb" wins over "ldr".
    let mut bases: Vec<&str> = BASE_MNEMONICS.to_vec();
    bases.sort_by_key(|b| std::cmp::Reverse(b.len()));
    for base in &bases {
        let rest = match mnemonic.strip_prefix(base) {
            Some(r) => r,
            None => continue,
        };
        if rest.is_empty() {
            return (base.to_string(), "al".into(), false);
        }
        for cond in COND_SUFFIXES {
            if cond == "al" {
                continue;
            }
            if rest == cond {
                return (base.to_string(), cond.into(), false);
            }
            if !NO_S.contains(base) {
                if rest.len() == cond.len() + 1
                    && (rest.starts_with('s') && &rest[1..] == cond
                        || rest.ends_with('s') && &rest[..rest.len() - 1] == cond)
                {
                    return (base.to_string(), cond.into(), true);
                }
            }
        }
        if rest == "s" && !NO_S.contains(base) {
            return (base.to_string(), "al".into(), true);
        }
    }
    (mnemonic.to_string(), "al".into(), false)
}

fn split_top_level(op_str: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in op_str.chars() {
        match c {
            '[' | '{' => {
                depth += 1;
                cur.push(c);
            }
            ']' | '}' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                parts.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn parse_imm_token(s: &str) -> Option<i64> {
    let s = s.trim().strip_prefix('#')?;
    if let Some(rest) = s.strip_prefix("-0x") {
        i64::from_str_radix(rest, 16).ok().map(|v| -v)
    } else if let Some(rest) = s.strip_prefix("0x") {
        i64::from_str_radix(rest, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn is_reg_name(s: &str) -> bool {
    // capstone reg_name shapes in operand position: r0-r15 aliases,
    // sp/lr/pc/ip/fp/sl/sb, coproc pN/cN, apsr variants, s/d regs.
    if s.is_empty() || s.contains(|c: char| c.is_whitespace()) {
        return false;
    }
    s.bytes().next().map(|b| b.is_ascii_lowercase()).unwrap_or(false)
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn parse_operands(op_str: &str) -> Vec<Operand> {
    let parts = split_top_level(op_str);
    let mut out: Vec<Operand> = Vec::new();
    let mut i = 0;
    while i < parts.len() {
        let part = parts[i].trim();
        i += 1;
        if let Some(list) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
            for r in list.split(',') {
                let r = r.trim();
                if let Some((a, b)) = r.split_once('-') {
                    if let (Some(na), Some(nb)) = (
                        crate::owncode::reg_num(a.trim()),
                        crate::owncode::reg_num(b.trim()),
                    ) {
                        for n in na..=nb {
                            out.push(Operand::Reg(crate::opstr::reg_name(n).into(), false));
                        }
                        continue;
                    }
                }
                if !r.is_empty() {
                    out.push(Operand::Reg(r.into(), false));
                }
            }
            continue;
        }
        if part.starts_with('[') {
            // [base{, #disp | , index{, shift}}]{!}
            let inner = part
                .trim_start_matches('[')
                .trim_end_matches('!')
                .trim_end_matches(']');
            let inner_parts: Vec<&str> = inner.split(',').map(|p| p.trim()).collect();
            let base = inner_parts.first().copied().unwrap_or("").to_string();
            let mut index = String::new();
            let mut disp: i64 = 0;
            for p in &inner_parts[1..] {
                if let Some(v) = parse_imm_token(p) {
                    disp = v;
                } else if is_reg_name(p) && index.is_empty() {
                    index = p.to_string();
                }
                // shift phrases inside brackets: capstone folds
                // them into the mem operand; no separate operand.
            }
            // Post-indexed tail ([base], #disp / [base], index):
            // capstone keeps mem.disp at 0 and emits the tail as a
            // separate operand, so do not merge it here.
            out.push(Operand::Mem { base, index, disp });
            continue;
        }
        // Shift phrase attaches to the previous register operand.
        let shift_words = ["lsl", "lsr", "asr", "ror", "rrx"];
        if shift_words.iter().any(|w| part == *w || part.starts_with(&format!("{w} "))) {
            if let Some(Operand::Reg(_, shifted)) = out.last_mut() {
                *shifted = true;
            }
            continue;
        }
        if let Some(v) = parse_imm_token(part) {
            out.push(Operand::Imm(v));
            continue;
        }
        if is_reg_name(part) {
            out.push(Operand::Reg(part.into(), false));
            continue;
        }
        // Writeback base register of ldm/stm: "r0!" before the list.
        if let Some(name) = part.strip_suffix('!') {
            if is_reg_name(name) {
                out.push(Operand::Reg(name.into(), false));
                continue;
            }
        }
        // Coprocessor option {imm} and other shapes: capstone gives
        // an immediate operand; approximate with the parsed number.
        let cleaned = part.trim_matches(|c| c == '{' || c == '}');
        if let Some(v) = parse_imm_token(cleaned) {
            out.push(Operand::Imm(v));
        }
    }
    out
}

/// Disassemble with capstone-detail semantics: stop at the first
/// undecodable word (no skipdata).
pub fn disasm_detail(code: &[u8], base_va: u32, thumb: bool) -> Vec<DetailInsn> {
    let decoded = if thumb {
        disasm_thumb(code, base_va)
    } else {
        disasm_arm(code, base_va)
    };
    let mut out = Vec::new();
    for ins in decoded {
        if ins.mnemonic == ".byte" {
            break;
        }
        let op_str = format_operands(&ins);
        let operands = parse_operands(&op_str);
        let writeback = op_str.contains("]!")
            || (op_str.contains("], ") && operands.iter().any(|o| matches!(o, Operand::Mem { .. })))
            || op_str.contains("!, {");
        out.push(DetailInsn {
            addr: ins.addr,
            size: ins.size,
            mnemonic: ins.mnemonic.clone(),
            op_str,
            operands,
            writeback,
            conditional: ins.cond != 14 && ins.cond != 15,
            update_flags: ins.sets_flags,
        });
    }
    out
}

// ---------------------------------------------------------------------
// Taint dataflow
// ---------------------------------------------------------------------

type Origins = BTreeSet<String>;

#[derive(Debug, Clone, Default)]
pub struct State {
    pub regs: HashMap<String, Origins>,
    pub slots: HashMap<i64, Origins>,
    pub sp_delta: Option<i64>,
    pub flags: Origins,
    pub reg_addr: HashMap<String, Option<i64>>,
    pub lr_is_ret: bool,
}

impl State {
    fn key(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut regs: Vec<_> = self.regs.iter().filter(|(_, v)| !v.is_empty()).collect();
        regs.sort();
        for (r, v) in regs {
            parts.push(format!("{r}={}", v.iter().cloned().collect::<Vec<_>>().join("+")));
        }
        let mut slots: Vec<_> = self.slots.iter().filter(|(_, v)| !v.is_empty()).collect();
        slots.sort();
        for (k, v) in slots {
            parts.push(format!("@{k}={}", v.iter().cloned().collect::<Vec<_>>().join("+")));
        }
        parts.push(format!("sp={:?}", self.sp_delta));
        parts.push(format!("fl={}", self.flags.iter().cloned().collect::<Vec<_>>().join("+")));
        let mut ra: Vec<_> = self
            .reg_addr
            .iter()
            .filter(|(_, v)| v.is_some())
            .collect();
        ra.sort();
        for (r, v) in ra {
            parts.push(format!("&{r}={:?}", v));
        }
        parts.push(format!("lr={}", self.lr_is_ret));
        parts.join(";")
    }

    fn join(a: &State, b: &State) -> State {
        let mut regs: HashMap<String, Origins> = HashMap::new();
        for r in a.regs.keys().chain(b.regs.keys()) {
            let mut v = a.regs.get(r).cloned().unwrap_or_default();
            v.extend(b.regs.get(r).cloned().unwrap_or_default());
            regs.insert(r.clone(), v);
        }
        let mut slots: HashMap<i64, Origins> = HashMap::new();
        for k in a.slots.keys().chain(b.slots.keys()) {
            let mut v = a.slots.get(k).cloned().unwrap_or_default();
            v.extend(b.slots.get(k).cloned().unwrap_or_default());
            slots.insert(*k, v);
        }
        let sp_delta = if a.sp_delta == b.sp_delta {
            a.sp_delta
        } else {
            None
        };
        let mut reg_addr: HashMap<String, Option<i64>> = HashMap::new();
        for r in a.reg_addr.keys().chain(b.reg_addr.keys()) {
            if a.reg_addr.get(r).copied().flatten() == b.reg_addr.get(r).copied().flatten()
                && a.reg_addr.contains_key(r) == b.reg_addr.contains_key(r)
            {
                reg_addr.insert(r.clone(), a.reg_addr.get(r).copied().flatten());
            } else if a.reg_addr.get(r) == b.reg_addr.get(r) {
                reg_addr.insert(r.clone(), a.reg_addr.get(r).copied().flatten());
            }
        }
        State {
            regs,
            slots,
            sp_delta,
            flags: a.flags.union(&b.flags).cloned().collect(),
            reg_addr,
            lr_is_ret: a.lr_is_ret || b.lr_is_ret,
        }
    }
}

pub type Verdicts = HashMap<String, String>;
pub type Reasons = HashMap<String, Vec<(String, String, String)>>;

struct Note {
    verdicts: Verdicts,
    reasons: Reasons,
}

impl Note {
    fn note(&mut self, origin: &str, va: u32, kind: &str, text: String) {
        if origin.is_empty() {
            return;
        }
        self.reasons
            .entry(origin.to_string())
            .or_default()
            .push((format!("{va}"), kind.to_string(), text));
        if kind == "read" {
            self.verdicts.insert(origin.to_string(), "read".into());
        } else if kind == "unknown" && self.verdicts.get(origin).map(|s| s.as_str()) != Some("read")
        {
            self.verdicts.insert(origin.to_string(), "unknown".into());
        }
    }
}

pub struct Classifier<'a> {
    pub images: &'a ImageSet,
    memo: HashMap<(String, i64, String, bool), Verdicts>,
    insn_cache: HashMap<(String, i64), std::rc::Rc<Vec<DetailInsn>>>,
    in_progress: HashSet<(String, i64, String, bool)>,
}

impl<'a> Classifier<'a> {
    pub fn new(images: &'a ImageSet) -> Self {
        Classifier {
            images,
            memo: HashMap::new(),
            insn_cache: HashMap::new(),
            in_progress: HashSet::new(),
        }
    }

    pub fn classify(
        &mut self,
        module_lower: &str,
        start_rva: i64,
        entry_state: State,
        depth: i64,
        top_entry: bool,
    ) -> (Verdicts, Reasons) {
        let start_rva = start_rva & !1;
        let entry_state = if !top_entry && self.is_real_entry(module_lower, start_rva) {
            Self::sanitise_entry(entry_state)
        } else {
            entry_state
        };
        let sig = (
            module_lower.to_string(),
            start_rva,
            entry_state.key(),
            top_entry,
        );
        if let Some(v) = self.memo.get(&sig) {
            // Reasons are diagnostic only (decide_transfer_read
            // consumes verdicts); the memo retains verdicts only.
            return (v.clone(), HashMap::new());
        }
        if self.in_progress.contains(&sig) || depth > MAX_DEPTH {
            let mut origins: Origins = BTreeSet::new();
            for v in entry_state.regs.values() {
                origins.extend(v.iter().cloned());
            }
            for v in entry_state.slots.values() {
                origins.extend(v.iter().cloned());
            }
            let verdicts: Verdicts =
                origins.iter().map(|o| (o.clone(), "unknown".into())).collect();
            let reasons: Reasons = origins
                .iter()
                .map(|o| {
                    (
                        o.clone(),
                        vec![(
                            "cycle-or-depth".into(),
                            "unknown".into(),
                            "recursion cycle or depth limit".into(),
                        )],
                    )
                })
                .collect();
            return (verdicts, reasons);
        }
        self.in_progress.insert(sig.clone());
        let result = self.run(module_lower, start_rva, &entry_state, depth, top_entry);
        self.in_progress.remove(&sig);
        self.memo.insert(sig, result.0.clone());
        result
    }

    fn is_real_entry(&self, module_lower: &str, start_rva: i64) -> bool {
        let module = match self.images.modules.get(module_lower) {
            Some(m) => m,
            None => return false,
        };
        if let Some(pd) = &module.pdata {
            if pd.by_start.contains_key(&(start_rva as u32)) {
                return true;
            }
        }
        let va = module.image_base().wrapping_add(start_rva as u32);
        match self.images.module_for_va(va) {
            Some(hit) => hit.0 == module_lower && hit.1 as i64 == start_rva,
            None => false,
        }
    }

    fn sanitise_entry(entry_state: State) -> State {
        let regs: HashMap<String, Origins> = entry_state
            .regs
            .into_iter()
            .filter(|(r, _)| ARG_REGS.contains(&r.as_str()))
            .collect();
        let reg_addr: HashMap<String, Option<i64>> = entry_state
            .reg_addr
            .into_iter()
            .filter(|(r, _)| ARG_REGS.contains(&r.as_str()))
            .collect();
        let sp_delta = entry_state.sp_delta;
        let slots: HashMap<i64, Origins> = entry_state
            .slots
            .into_iter()
            .filter(|(k, _)| sp_delta.map(|d| *k >= d).unwrap_or(true))
            .collect();
        State {
            regs,
            slots,
            sp_delta,
            flags: BTreeSet::new(),
            reg_addr,
            lr_is_ret: false,
        }
    }

    fn run(
        &mut self,
        module_lower: &str,
        start_rva: i64,
        entry_state: &State,
        depth: i64,
        top_entry: bool,
    ) -> (Verdicts, Reasons) {
        let module = match self.images.modules.get(module_lower) {
            Some(m) => m,
            None => return (HashMap::new(), HashMap::new()),
        };
        let end_rva = module.function_end(start_rva);
        let data = match module.read_bytes(start_rva, (end_rva - start_rva).max(0) as usize) {
            Some(d) if !d.is_empty() => d.to_vec(),
            _ => return (HashMap::new(), HashMap::new()),
        };
        let thumb = module.is_thumb(start_rva) || start_rva & 1 != 0;
        let base_va = module.image_base().wrapping_add((start_rva & !1) as u32);
        let cache_key = (module_lower.to_string(), start_rva);
        let insns = match self.insn_cache.get(&cache_key) {
            Some(v) => v.clone(),
            None => {
                let v = std::rc::Rc::new(disasm_detail(&data, base_va, thumb));
                self.insn_cache.insert(cache_key, v.clone());
                v
            }
        };
        let insns: &[DetailInsn] = &insns;
        if insns.is_empty() {
            return (HashMap::new(), HashMap::new());
        }
        let by_addr: HashMap<u32, usize> =
            insns.iter().enumerate().map(|(i, x)| (x.addr, i)).collect();
        let entry_va = insns[0].addr;
        let mut note = Note {
            verdicts: HashMap::new(),
            reasons: HashMap::new(),
        };
        let mut states: HashMap<u32, State> = HashMap::new();
        states.insert(entry_va, entry_state.clone());
        let mut worklist: Vec<u32> = vec![entry_va];
        let mut steps = 0usize;
        while let Some(va) = worklist.pop() {
            if steps >= MAX_WORKLIST_STEPS {
                break;
            }
            steps += 1;
            let state = match states.get(&va) {
                Some(s) => s.clone(),
                None => continue,
            };
            let insn = match by_addr.get(&va) {
                Some(i) => insns[*i].clone(),
                None => continue,
            };
            let (next_state, successors, _exited) =
                self.transfer(&insn, state, module_lower, depth, top_entry, &mut note);
            for succ in successors {
                if !by_addr.contains_key(&succ) {
                    continue;
                }
                match states.get(&succ) {
                    None => {
                        states.insert(succ, next_state.clone());
                        worklist.push(succ);
                    }
                    Some(old) => {
                        let joined = State::join(old, &next_state);
                        if joined.key() != old.key() {
                            states.insert(succ, joined);
                            worklist.push(succ);
                        }
                    }
                }
            }
        }
        let mut origins: Origins = BTreeSet::new();
        for v in entry_state.regs.values() {
            origins.extend(v.iter().cloned());
        }
        for v in entry_state.slots.values() {
            origins.extend(v.iter().cloned());
        }
        for o in origins {
            note.verdicts.entry(o.clone()).or_insert_with(|| "dead".into());
            note.reasons.entry(o).or_default();
        }
        (note.verdicts, note.reasons)
    }
}

pub fn classify_wrapper(
    images: &ImageSet,
    classifier: &mut Classifier,
    module_lower: &str,
    start_rva: i64,
) -> (Verdicts, Reasons) {
    let _ = images;
    let mut regs: HashMap<String, Origins> = HashMap::new();
    for r in ARG_REGS {
        regs.insert(r.to_string(), BTreeSet::from([r.to_string()]));
    }
    let entry = State {
        regs,
        slots: HashMap::new(),
        sp_delta: Some(0),
        flags: BTreeSet::new(),
        reg_addr: HashMap::new(),
        lr_is_ret: false,
    };
    classifier.classify(module_lower, start_rva & !1, entry, 0, true)
}

impl<'a> Classifier<'a> {
    #[allow(clippy::too_many_arguments)]
    fn transfer(
        &mut self,
        insn: &DetailInsn,
        state: State,
        module_lower: &str,
        depth: i64,
        top_entry: bool,
        note: &mut Note,
    ) -> (State, Vec<u32>, bool) {
        let mnemonic = insn.mnemonic.as_str();
        let (base, cond, mut updates) = parse_mnemonic(mnemonic);
        let base = base.as_str();
        // Capstone cc/update_flags preferred in Python; our decoder
        // carries the same facts.
        let conditional = insn.conditional;
        let _ = cond;
        if insn.update_flags {
            updates = true;
        }
        let fall = insn.addr.wrapping_add(insn.size as u32);
        let mut st = state;

        fn reg_taint(st: &State, reg: &str) -> Origins {
            st.regs.get(reg).cloned().unwrap_or_default()
        }
        fn set_reg(st: &mut State, reg: &str, origins: Origins, weak: bool) {
            if weak {
                let e = st.regs.entry(reg.to_string()).or_default();
                e.extend(origins);
            } else if !origins.is_empty() {
                st.regs.insert(reg.to_string(), origins);
            } else {
                st.regs.remove(reg);
            }
            if reg != "lr" {
                st.reg_addr.remove(reg);
            }
        }
        // (base_reg, index_reg, disp, slot_key)
        let mem_operands = |st: &State| -> (String, String, i64, Option<i64>) {
            for op in &insn.operands {
                if let Operand::Mem { base: b, index: idx, disp } = op {
                    if b == "sp" {
                        if let Some(d) = st.sp_delta {
                            return (b.clone(), idx.clone(), *disp, Some(d + disp));
                        }
                    }
                    if !b.is_empty() {
                        if let Some(Some(addr)) = st.reg_addr.get(b) {
                            return (b.clone(), idx.clone(), *disp, Some(addr + disp));
                        }
                    }
                    return (b.clone(), idx.clone(), *disp, None);
                }
            }
            (String::new(), String::new(), 0, None)
        };
        let list_operands = |insn: &DetailInsn, base: &str| -> (Option<String>, Vec<String>) {
            let regs: Vec<String> = insn
                .operands
                .iter()
                .filter_map(|op| match op {
                    Operand::Reg(r, _) => Some(r.clone()),
                    _ => None,
                })
                .collect();
            if base == "push" || base == "pop" {
                return (Some("sp".into()), regs);
            }
            if !regs.is_empty() {
                return (Some(regs[0].clone()), regs[1..].to_vec());
            }
            (None, Vec::new())
        };
        let src_reg_origins = |st: &State, exclude_dest: Option<&str>| -> Origins {
            let mut out = Origins::new();
            for op in &insn.operands {
                match op {
                    Operand::Reg(r, _) => {
                        if Some(r.as_str()) != exclude_dest && r != "pc" {
                            out.extend(reg_taint(st, r));
                        }
                    }
                    Operand::Mem { base: b, index: idx, .. } => {
                        for r in [b, idx] {
                            if !r.is_empty() && Some(r.as_str()) != exclude_dest && r != "pc" {
                                out.extend(reg_taint(st, r));
                            }
                        }
                    }
                    Operand::Imm(_) => {}
                }
            }
            out
        };

        if conditional {
            let flags: Vec<String> = st.flags.iter().cloned().collect();
            for o in flags {
                note.note(
                    &o,
                    insn.addr,
                    "read",
                    format!("flags from {mnemonic} consumed by conditional {mnemonic}"),
                );
            }
        }

        let first_is_pc = matches!(insn.operands.first(), Some(Operand::Reg(r, _)) if r == "pc");
        if matches!(base, "bl" | "blx" | "b" | "bx")
            || (matches!(base, "ldr" | "mov") && first_is_pc)
        {
            return self.transfer_branch(
                insn, st, base, conditional, fall, module_lower, depth, note,
            );
        }

        if matches!(base, "pop" | "ldm") {
            let regs: Vec<String> = insn
                .operands
                .iter()
                .filter_map(|op| match op {
                    Operand::Reg(r, _) => Some(r.clone()),
                    _ => None,
                })
                .collect();
            if regs.iter().any(|r| r == "pc") {
                for o in reg_taint(&st, "r0") {
                    note.note(&o, insn.addr, "read", "returned in r0".into());
                }
                return (st, Vec::new(), true);
            }
        }

        // sp adjustment
        if matches!(base, "add" | "sub")
            && matches!(insn.operands.first(), Some(Operand::Reg(r, _)) if r == "sp")
        {
            let src1_sp = matches!(insn.operands.get(1), Some(Operand::Reg(r, _)) if r == "sp");
            if src1_sp {
                let mut imm = 0i64;
                for op in &insn.operands[2.min(insn.operands.len())..] {
                    if let Operand::Imm(v) = op {
                        imm = *v;
                    }
                }
                if let Some(d) = st.sp_delta {
                    st.sp_delta = Some(d + if base == "add" { imm } else { -imm });
                }
            } else {
                st.sp_delta = None;
            }
            return (st, vec![fall], false);
        }

        // address-taking add/adr rX, sp, #imm
        if matches!(base, "add" | "adr") && insn.operands.len() >= 2 {
            let src_sp = matches!(&insn.operands[1], Operand::Reg(r, _) if r == "sp");
            if src_sp && st.sp_delta.is_some() {
                let mut imm = 0i64;
                for op in &insn.operands[2..] {
                    if let Operand::Imm(v) = op {
                        imm = *v;
                    }
                }
                if let Operand::Reg(dst, _) = &insn.operands[0] {
                    let dst = dst.clone();
                    set_reg(&mut st, &dst, Origins::new(), false);
                    st.reg_addr.insert(dst, Some(st.sp_delta.unwrap() + imm));
                }
                if updates {
                    if conditional {
                        // flags |= empty
                    } else {
                        st.flags = Origins::new();
                    }
                }
                return (st, vec![fall], false);
            }
        }
        if base == "mov" && insn.operands.len() >= 2 {
            let src_sp = matches!(&insn.operands[1], Operand::Reg(r, _) if r == "sp");
            if src_sp {
                if let Operand::Reg(dst, _) = &insn.operands[0] {
                    let dst = dst.clone();
                    set_reg(&mut st, &dst, Origins::new(), false);
                    if let Some(d) = st.sp_delta {
                        st.reg_addr.insert(dst, Some(d));
                    }
                }
                return (st, vec![fall], false);
            }
        }

        // push / stm
        if matches!(base, "push" | "stm") {
            let (base_reg, lst) = list_operands(insn, base);
            if base_reg.as_deref() == Some("sp") {
                let n = lst.len() as i64;
                if let Some(d) = st.sp_delta {
                    let new_sp = d - 4 * n;
                    for (i, r) in lst.iter().enumerate() {
                        let t = reg_taint(&st, r);
                        st.slots.insert(new_sp + 4 * i as i64, t);
                    }
                    st.sp_delta = Some(new_sp);
                }
                for r in &lst {
                    st.reg_addr.remove(r);
                }
                return (st, vec![fall], false);
            }
            if let Some(br) = &base_reg {
                if let Some(Some(skey)) = st.reg_addr.get(br).copied() {
                    for (i, r) in lst.iter().enumerate() {
                        let t = reg_taint(&st, r);
                        st.slots.insert(skey + 4 * i as i64, t);
                    }
                    return (st, vec![fall], false);
                }
            }
            for o in src_reg_origins(&st, None) {
                note.note(
                    &o,
                    insn.addr,
                    "read",
                    format!("value stored via {mnemonic} to memory"),
                );
            }
            return (st, vec![fall], false);
        }

        // pop / ldm
        if matches!(base, "pop" | "ldm") {
            let (base_reg, lst) = list_operands(insn, base);
            if base_reg.as_deref() == Some("sp") {
                let n = lst.len() as i64;
                if let Some(d) = st.sp_delta {
                    for (i, r) in lst.iter().enumerate() {
                        if r == "sp" {
                            continue;
                        }
                        let v = st.slots.get(&(d + 4 * i as i64)).cloned().unwrap_or_default();
                        set_reg(&mut st, r, v, conditional);
                    }
                    st.sp_delta = if lst.iter().any(|r| r == "sp") {
                        None
                    } else {
                        Some(d + 4 * n)
                    };
                }
                return (st, vec![fall], false);
            }
            if let Some(br) = &base_reg {
                if let Some(Some(skey)) = st.reg_addr.get(br).copied() {
                    for (i, r) in lst.iter().enumerate() {
                        if r == "sp" {
                            continue;
                        }
                        let v = st.slots.get(&(skey + 4 * i as i64)).cloned().unwrap_or_default();
                        set_reg(&mut st, r, v, conditional);
                    }
                    return (st, vec![fall], false);
                }
            }
            for o in src_reg_origins(&st, None) {
                note.note(
                    &o,
                    insn.addr,
                    "read",
                    format!("base of {mnemonic} load from memory"),
                );
            }
            for r in &lst {
                set_reg(&mut st, r, Origins::new(), conditional);
            }
            return (st, vec![fall], false);
        }

        // stores
        if matches!(base, "str" | "strb" | "strh" | "strd") {
            let (breg, idx, disp, slot) = mem_operands(&st);
            let mut val_regs: Vec<String> = Vec::new();
            for op in &insn.operands {
                match op {
                    Operand::Mem { .. } => break,
                    Operand::Reg(r, _) => val_regs.push(r.clone()),
                    Operand::Imm(_) => {}
                }
            }
            let mut val_origins = Origins::new();
            for vr in &val_regs {
                val_origins.extend(reg_taint(&st, vr));
            }
            for vr in &val_regs {
                if let Some(Some(addr)) = st.reg_addr.get(vr).copied() {
                    let slot_origins = st.slots.get(&addr).cloned().unwrap_or_default();
                    for o in slot_origins {
                        note.note(
                            &o,
                            insn.addr,
                            "read",
                            "stack block address stored to memory".into(),
                        );
                    }
                }
            }
            if let Some(slot) = slot {
                for (i, vr) in val_regs.iter().enumerate() {
                    let key = slot + 4 * i as i64;
                    let new = reg_taint(&st, vr);
                    if conditional {
                        let old = st.slots.get(&key).cloned().unwrap_or_default();
                        st.slots.insert(key, old.union(&new).cloned().collect());
                    } else {
                        st.slots.insert(key, new);
                    }
                }
            } else {
                for r in [&breg, &idx] {
                    if !r.is_empty() {
                        for o in reg_taint(&st, r) {
                            note.note(
                                &o,
                                insn.addr,
                                "read",
                                format!("address base of {mnemonic}"),
                            );
                        }
                    }
                }
                for o in val_origins {
                    note.note(
                        &o,
                        insn.addr,
                        "read",
                        format!("value stored to memory via {mnemonic}"),
                    );
                }
            }
            if insn.writeback && breg == "sp" {
                if let Some(d) = st.sp_delta {
                    st.sp_delta = Some(d + disp);
                }
            }
            if updates {
                let o = src_reg_origins(&st, None);
                if conditional {
                    st.flags.extend(o);
                } else {
                    st.flags = o;
                }
            }
            return (st, vec![fall], false);
        }

        // loads
        if matches!(base, "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldrd") {
            let (breg, idx, disp, slot) = mem_operands(&st);
            let mut dst_regs: Vec<String> = Vec::new();
            for op in &insn.operands {
                match op {
                    Operand::Mem { .. } => break,
                    Operand::Reg(r, _) => dst_regs.push(r.clone()),
                    Operand::Imm(_) => {}
                }
            }
            if breg == "pc" {
                for d in &dst_regs {
                    set_reg(&mut st, d, Origins::new(), conditional);
                }
                return (st, vec![fall], false);
            }
            if let Some(slot) = slot {
                for (i, d) in dst_regs.iter().enumerate() {
                    let skey = slot + 4 * i as i64;
                    let origins = match st.slots.get(&skey).cloned() {
                        Some(o) => Some(o),
                        None if top_entry && skey >= 0 => {
                            let o = Origins::from([format!("s{}", 4 + skey / 4)]);
                            st.slots.insert(skey, o.clone());
                            Some(o)
                        }
                        None => None,
                    };
                    set_reg(&mut st, d, origins.unwrap_or_default(), conditional);
                }
                if insn.writeback && breg == "sp" {
                    if let Some(d) = st.sp_delta {
                        st.sp_delta = Some(d + disp);
                    }
                }
                return (st, vec![fall], false);
            }
            for r in [&breg, &idx] {
                if !r.is_empty() {
                    for o in reg_taint(&st, r) {
                        note.note(
                            &o,
                            insn.addr,
                            "read",
                            format!("address base of {mnemonic}"),
                        );
                    }
                }
            }
            for d in &dst_regs {
                set_reg(&mut st, d, Origins::new(), conditional);
            }
            if insn.writeback && breg == "sp" {
                if let Some(d) = st.sp_delta {
                    st.sp_delta = Some(d + disp);
                }
            }
            if updates {
                let o = src_reg_origins(&st, dst_regs.first().map(|s| s.as_str()));
                if conditional {
                    st.flags.extend(o);
                } else {
                    st.flags = o;
                }
            }
            return (st, vec![fall], false);
        }

        // mov lr, pc
        if base == "mov" && insn.operands.len() >= 2 {
            let dst_lr = matches!(&insn.operands[0], Operand::Reg(r, _) if r == "lr");
            let src_pc = matches!(&insn.operands[1], Operand::Reg(r, _) if r == "pc");
            if dst_lr && src_pc {
                st.lr_is_ret = true;
                set_reg(&mut st, "lr", Origins::new(), conditional);
                return (st, vec![fall], false);
            }
        }

        // plain mov
        if base == "mov" {
            let dst = match insn.operands.first() {
                Some(Operand::Reg(r, _)) => r.clone(),
                _ => String::new(),
            };
            let src = insn.operands.get(1);
            if let Some(Operand::Reg(sreg, shifted)) = src {
                if !shifted {
                    let t = reg_taint(&st, sreg);
                    if !dst.is_empty() {
                        set_reg(&mut st, &dst, t.clone(), conditional);
                        if let Some(v) = st.reg_addr.get(sreg).copied() {
                            st.reg_addr.insert(dst.clone(), v);
                        }
                    }
                    if updates {
                        if conditional {
                            st.flags.extend(t);
                        } else {
                            st.flags = t;
                        }
                    }
                    return (st, vec![fall], false);
                }
            }
            if !dst.is_empty() {
                let origins = if matches!(src, Some(Operand::Reg(_, _))) {
                    src_reg_origins(&st, Some(&dst))
                } else {
                    Origins::new()
                };
                set_reg(&mut st, &dst, origins, conditional);
            }
            if updates {
                st.flags = src_reg_origins(&st, Some(&dst));
            }
            return (st, vec![fall], false);
        }

        // generic data processing
        if matches!(
            base,
            "add" | "sub" | "rsb" | "adc" | "sbc" | "rsc" | "and" | "orr" | "eor" | "bic"
                | "mul" | "mla" | "umull" | "smull" | "umlal" | "smlal" | "lsl" | "lsr" | "asr"
                | "ror" | "mvn" | "clz"
        ) {
            let mut dst = String::new();
            for op in &insn.operands {
                if let Operand::Reg(r, _) = op {
                    dst = r.clone();
                    break;
                }
            }
            let origins = src_reg_origins(&st, Some(&dst));
            if !dst.is_empty() {
                set_reg(&mut st, &dst, origins.clone(), conditional);
                for op in &insn.operands[1.min(insn.operands.len())..] {
                    if let Operand::Reg(sreg, _) = op {
                        if let Some(Some(addr)) = st.reg_addr.get(sreg).copied() {
                            if matches!(base, "add" | "sub") {
                                let mut imm = 0i64;
                                for op2 in &insn.operands[2.min(insn.operands.len())..] {
                                    if let Operand::Imm(v) = op2 {
                                        imm = *v;
                                    }
                                }
                                st.reg_addr.insert(
                                    dst.clone(),
                                    Some(addr + if base == "add" { imm } else { -imm }),
                                );
                                break;
                            }
                        }
                    }
                }
            }
            if updates {
                if conditional {
                    st.flags.extend(origins);
                } else {
                    st.flags = origins;
                }
            }
            return (st, vec![fall], false);
        }

        // comparisons
        if matches!(base, "tst" | "teq" | "cmp" | "cmn") {
            let o = src_reg_origins(&st, None);
            if conditional {
                st.flags.extend(o);
            } else {
                st.flags = o;
            }
            return (st, vec![fall], false);
        }

        // anything else
        for o in src_reg_origins(&st, None) {
            note.note(&o, insn.addr, "read", format!("source of {mnemonic}"));
        }
        let dests: Vec<String> = insn
            .operands
            .iter()
            .filter_map(|op| match op {
                Operand::Reg(r, _) if r != "pc" => Some(r.clone()),
                _ => None,
            })
            .collect();
        for r in dests {
            set_reg(&mut st, &r, Origins::new(), conditional);
        }
        if updates {
            let o = src_reg_origins(&st, None);
            if conditional {
                st.flags.extend(o);
            } else {
                st.flags = o;
            }
        }
        (st, vec![fall], false)
    }

    #[allow(clippy::too_many_arguments)]
    fn transfer_branch(
        &mut self,
        insn: &DetailInsn,
        st: State,
        base: &str,
        conditional: bool,
        fall: u32,
        module_lower: &str,
        depth: i64,
        note: &mut Note,
    ) -> (State, Vec<u32>, bool) {
        if matches!(base, "mov" | "ldr") {
            for o in st.regs.get("r0").cloned().unwrap_or_default() {
                note.note(&o, insn.addr, "read", "returned in r0".into());
            }
            return (st, Vec::new(), true);
        }
        let mut target_va: Option<u32> = None;
        let mut target_reg: Option<String> = None;
        for op in &insn.operands {
            match op {
                Operand::Imm(v) => target_va = Some(*v as u32),
                Operand::Reg(r, _) => target_reg = Some(r.clone()),
                Operand::Mem { .. } => {}
            }
        }
        let is_call = matches!(base, "bl" | "blx") || (base == "bx" && st.lr_is_ret);
        if base == "bx" && target_reg.as_deref() == Some("lr") {
            for o in st.regs.get("r0").cloned().unwrap_or_default() {
                note.note(&o, insn.addr, "read", "returned in r0".into());
            }
            if conditional {
                return (st, vec![fall], false);
            }
            return (st, Vec::new(), true);
        }
        if base == "b" && !conditional && target_va.is_none() {
            return (st, Vec::new(), true);
        }

        let mut arg_origins: Vec<(String, Origins)> = Vec::new();
        for r in ARG_REGS {
            if let Some(v) = st.regs.get(r) {
                if !v.is_empty() {
                    arg_origins.push((r.to_string(), v.clone()));
                }
            }
        }
        if let Some(d) = st.sp_delta {
            for k in 0..MAX_STACK_ARG_SLOTS {
                let slot = d + 4 * k;
                if let Some(v) = st.slots.get(&slot) {
                    if !v.is_empty() {
                        arg_origins.push((format!("s{}", 4 + k), v.clone()));
                    }
                }
            }
        }
        let mut block_slots: Vec<(String, i64)> = Vec::new();
        for r in ARG_REGS {
            if let Some(Some(addr)) = st.reg_addr.get(r).copied() {
                block_slots.push((r.to_string(), addr));
            }
        }

        if is_call {
            let mut resolved: Option<(String, i64)> = None;
            if let Some(tva) = target_va {
                if let Some(module) = self.images.modules.get(module_lower) {
                    let rva = tva.wrapping_sub(module.image_base()) as i64;
                    if module.read_bytes(rva, 4).is_some() {
                        if let Some(thunk) = self.images.resolve_thunk(module_lower, rva) {
                            resolved = Some((thunk.0, thunk.1 as i64));
                        } else {
                            resolved = Some((module_lower.to_string(), rva));
                        }
                    } else if let Some(hit) = self.images.module_for_va(tva).cloned() {
                        resolved = Some((hit.0, hit.1 as i64));
                    }
                }
            }
            if let Some((target_module, target_rva)) = resolved {
                let entry = State {
                    regs: st.regs.clone(),
                    slots: st.slots.clone(),
                    sp_delta: st.sp_delta,
                    flags: Origins::new(),
                    reg_addr: st.reg_addr.clone(),
                    lr_is_ret: false,
                };
                let (verdicts, _reasons) =
                    self.classify(&target_module, target_rva, entry, depth + 1, false);
                for (pos, origins) in &arg_origins {
                    for o in origins {
                        match verdicts.get(o).map(|s| s.as_str()).unwrap_or("dead") {
                            "read" => note.note(
                                o,
                                insn.addr,
                                "read",
                                format!("read by callee at 0x{target_rva:x} (arg {pos})"),
                            ),
                            "unknown" => note.note(
                                o,
                                insn.addr,
                                "unknown",
                                format!(
                                    "passed to callee at 0x{target_rva:x} whose read of arg {pos} is unverified"
                                ),
                            ),
                            _ => {}
                        }
                    }
                }
                for (_r, skey) in &block_slots {
                    for o in st.slots.get(skey).cloned().unwrap_or_default() {
                        match verdicts.get(&o).map(|s| s.as_str()).unwrap_or("dead") {
                            "read" => note.note(
                                &o,
                                insn.addr,
                                "read",
                                format!("stack block read by callee at 0x{target_rva:x}"),
                            ),
                            "unknown" => note.note(
                                &o,
                                insn.addr,
                                "unknown",
                                format!("stack block passed to callee at 0x{target_rva:x}"),
                            ),
                            _ => {}
                        }
                    }
                }
            } else {
                for (pos, origins) in &arg_origins {
                    for o in origins {
                        note.note(
                            o,
                            insn.addr,
                            "unknown",
                            format!("passed to unverifiable callee (arg {pos}, {base})"),
                        );
                    }
                }
                for (_r, skey) in &block_slots {
                    for o in st.slots.get(skey).cloned().unwrap_or_default() {
                        note.note(
                            &o,
                            insn.addr,
                            "unknown",
                            "stack block passed to unverifiable callee".into(),
                        );
                    }
                }
            }
            let mut after = st.clone();
            for r in ARG_REGS.iter().chain(["lr"].iter()) {
                after.regs.remove(*r);
                after.reg_addr.remove(*r);
            }
            if let Some(d) = after.sp_delta {
                for k in 0..MAX_STACK_ARG_SLOTS {
                    after.slots.remove(&(d + 4 * k));
                }
            }
            after.flags = Origins::new();
            after.lr_is_ret = false;
            if base == "b" {
                return (after, Vec::new(), true);
            }
            return (after, vec![fall], false);
        }

        if base == "bx" {
            return (st, Vec::new(), true);
        }
        if let Some(tva) = target_va {
            if conditional {
                return (st, vec![tva, fall], false);
            }
            return (st, vec![tva], false);
        }
        (st, vec![fall], false)
    }
}
