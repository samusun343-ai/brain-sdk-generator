//! Call-site scan: Rust port of `_scan_callsites` /
//! `_callsite_evidence` in `extract/infer_scan.py`, the tuple-window
//! setup classification in `extract/callsite_setup.py`
//! (`classify_tuple_window`, `is_prologue_tuple`), and the argument
//! setup hint in `extract/infer_common.py` (`_arg_setup_hint`,
//! `_classify_arg_setup`, `_import_iat_map`, `_string_at_rva`).
//!
//! Logic is translated literally over (mnemonic, op_str) text fed by
//! our decoder + operand formatter, like `scan.rs`. This supplies
//! the real callsites input the final-witness stage previously ran
//! without (empty list in its golden harness).

use crate::arm::{base_mnemonic, disasm_arm};
use crate::opstr::format_operands;
use crate::owncode::{
    all_dest_regs, dest_reg, dest_regs, parse_imm, reg_num, sp_offset, TextInsn,
};
use crate::pe::{ascii_replace, Export, PEFile};
use crate::thumb::disasm_thumb;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// One call site, mirroring `infer_common.CallSite` field for field.
/// `arg_types`/`arg_consts` are pos -> hint -> count (Python Counter);
/// `arg_strong` is pos -> set of strong hints.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CallSite {
    pub target_dll: String,
    pub target_key: String,
    pub argc: Option<i64>,
    pub arg_types: BTreeMap<i64, BTreeMap<String, i64>>,
    pub arg_strong: BTreeMap<i64, BTreeSet<String>>,
    pub arg_consts: BTreeMap<i64, BTreeMap<String, i64>>,
    /// Caller-side boolean value generation per position:
    /// "condmov" (conditional mov #0/#1 materializing a
    /// comparison result) and "byteload" (ldrb/ldrsb) counts.
    pub arg_boolgen: BTreeMap<i64, BTreeMap<String, i64>>,
    /// How the caller materialized each argument:
    /// "stack-addr" (&local), "adr", "literal" (literal-pool
    /// section address), "loaded" (memory load), "fwd"
    /// (register/stack forward), "const", "arith".  The
    /// stack-addr share separates single-scalar out
    /// parameters from struct pointers.
    pub arg_setup: BTreeMap<i64, BTreeMap<String, i64>>,
    /// Stack-addr argument position -> caller stack slot offset
    /// (the local whose address is passed).  Internal anchor for
    /// the post-call out-param consumption census below.
    pub arg_out_slots: BTreeMap<i64, i64>,
    /// Post-call consumption of a stack-addr argument's slot,
    /// per position: load width/sign/offset kinds, then how the
    /// loaded value is used (deref / call / cmp / arith / store
    /// / returned / never-loaded / preinit).  This is the
    /// witness that separates a single-scalar out parameter
    /// (loaded value used as a scalar) from a pointer-to-
    /// pointer out (loaded value dereferenced or called),
    /// which are identical before the call.
    pub arg_out_use: BTreeMap<i64, BTreeMap<String, i64>>,
    /// Consumer calls the loaded out value flows into:
    /// (argument position, target_dll, target_key, consumer pos).
    pub arg_out_flow: Vec<(i64, String, String, i64)>,
    /// Constants the loaded out value is compared against,
    /// per argument position.
    pub arg_out_cmp: BTreeMap<i64, Vec<i64>>,
    pub retval_checked_null: bool,
    pub retval_used_ptr: bool,
    pub retval_stored: bool,
    pub retval_returned: bool,
    pub retval_ignored: bool,
    /// The return value is compared against -1 (the
    /// INVALID_HANDLE_VALUE pattern) shortly after the call.
    pub retval_checked_minus1: bool,
    /// Constants the return value is compared against
    /// (cmp/cmn immediate, cmn negated): the census that
    /// distinguishes BOOL (only 0), HRESULT-style (0 and
    /// sign), enum/status (several small values) and
    /// sentinel patterns.  checked_null alone fires on any
    /// cmp r0, so this is the precise form.
    pub retval_cmp_consts: Vec<i64>,
    /// The caller calls through the returned value (blx/bx on
    /// a register holding it): a function-pointer return.
    pub retval_called: bool,
    /// Consumer call sites the return value flows into as an
    /// argument: (target_dll, target_key, argument position).
    /// Tracked through register copies and stack slots within
    /// the caller, across intervening calls for callee-saved
    /// registers.  This is the generation/destruction pairing
    /// evidence: a created handle is later passed to its
    /// destroyer, a BOOL/HRESULT return is not.
    pub retval_flow: Vec<(String, String, i64)>,
    pub strings: i64,
}

impl CallSite {
    /// The subset shape `final_witness::CallSite` reads, with the
    /// caller module filled in (analyses record it per module).
    pub fn to_fw(&self, caller: &str) -> crate::final_witness::CallSite {
        use crate::model::Json;
        let counts = |m: &BTreeMap<i64, BTreeMap<String, i64>>| {
            m.iter()
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        Json::Obj(
                            v.iter()
                                .map(|(h, n)| (h.clone(), Json::int(*n)))
                                .collect(),
                        ),
                    )
                })
                .collect()
        };
        crate::final_witness::CallSite {
            caller: caller.to_string(),
            target_dll: self.target_dll.clone(),
            target_key: self.target_key.clone(),
            argc: self.argc,
            arg_strong: self
                .arg_strong
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        Json::Arr(v.iter().map(|s| Json::str(s)).collect()),
                    )
                })
                .collect(),
            arg_consts: counts(&self.arg_consts),
            arg_types: counts(&self.arg_types),
        }
    }
}

/// IAT-slot RVA -> (dll_lower, name, ordinal): `_import_iat_map`.
pub type IatMap = HashMap<i64, (String, Option<String>, Option<u32>)>;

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

pub fn import_iat_map(pe: &PEFile, data: &[u8]) -> IatMap {
    let mut out = IatMap::new();
    if pe.data_directories.len() <= 1 {
        return out;
    }
    let ir = pe.data_directories[1].0;
    if ir == 0 {
        return out;
    }
    let mut pos = match pe.rva_to_offset(ir) {
        Some(p) => p,
        None => return out,
    };
    while pos + 20 <= data.len() {
        let rd = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
        let (ilt_rva, name_rva, iat_rva) = (rd(pos), rd(pos + 12), rd(pos + 16));
        pos += 20;
        if ilt_rva == 0 && iat_rva == 0 && name_rva == 0 {
            break;
        }
        let dll = match pe.read_cstring_at_rva(data, name_rva, 512) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let mut slot: i64 = 0;
        while slot < 100000 {
            let thunk = match read_u32(pe, data, ilt_rva as i64 + slot * 4) {
                Some(t) if t != 0 => t,
                _ => break,
            };
            if thunk & 0x8000_0000 != 0 {
                out.insert(
                    iat_rva as i64 + slot * 4,
                    (dll.to_lowercase(), None, Some(thunk & 0xFFFF)),
                );
            } else {
                let mut name = None;
                if let Some(off) = pe.rva_to_offset(thunk) {
                    if off + 2 <= data.len() {
                        let end = data[off + 2..(off + 258).min(data.len())]
                            .iter()
                            .position(|&b| b == 0)
                            .map(|p| off + 2 + p);
                        if let Some(end) = end {
                            if end > off + 2 {
                                name = Some(ascii_replace(&data[off + 2..end]));
                            }
                        }
                    }
                }
                out.insert(
                    iat_rva as i64 + slot * 4,
                    (dll.to_lowercase(), name, None),
                );
            }
            slot += 1;
        }
    }
    out
}

fn literal_target_rva(
    pe: &PEFile,
    data: &[u8],
    insn_rva: i64,
    op_str: &str,
    is_thumb: bool,
) -> (Option<i64>, Option<i64>) {
    let imm = match parse_imm(op_str) {
        Some(v) => v,
        None => return (None, None),
    };
    let lit_rva = insn_rva + if is_thumb { 4 } else { 8 } + imm;
    match read_u32(pe, data, lit_rva) {
        None => (Some(lit_rva), None),
        Some(val) => (Some(lit_rva), Some(val as i64 - pe.image_base as i64)),
    }
}

fn literal_word(
    pe: &PEFile,
    data: &[u8],
    insn_rva: i64,
    op_str: &str,
    is_thumb: bool,
) -> Option<u32> {
    let imm = parse_imm(op_str)?;
    let lit_rva = insn_rva + if is_thumb { 4 } else { 8 } + imm;
    read_u32(pe, data, lit_rva)
}

fn section_containing(pe: &PEFile, rva: i64) -> bool {
    pe.sections.iter().any(|s| {
        let span = s.raw_size.max(s.virtual_size) as i64;
        s.virtual_address as i64 <= rva && rva < s.virtual_address as i64 + span
    })
}

/// A literal address landing in an executable section is a code
/// pointer (callback), not a generic data pointer.  The low bit
/// is the Thumb state bit, not part of the address.
fn code_section_containing(pe: &PEFile, rva: i64) -> bool {
    let rva = rva & !1;
    pe.sections.iter().any(|s| {
        let span = s.raw_size.max(s.virtual_size) as i64;
        s.characteristics & 0x2000_0000 != 0
            && s.virtual_address as i64 <= rva
            && rva < s.virtual_address as i64 + span
    })
}

/// `_string_at_rva`: Some(true) = utf16, Some(false) = ascii.
fn string_at_rva(pe: &PEFile, data: &[u8], rva: i64) -> Option<bool> {
    if rva < 0 {
        return None;
    }
    let off = pe.rva_to_offset(rva as u32)?;
    if off > data.len() {
        return None;
    }
    let raw = &data[off..(off + 256).min(data.len())];
    if raw.len() >= 6 && raw[1] == 0 && raw[3] == 0 {
        let mut n = 0usize;
        let mut i = 0usize;
        while i + 1 < raw.len() {
            let (lo, hi) = (raw[i], raw[i + 1]);
            if hi == 0 && (0x20..0x7F).contains(&lo) {
                n += 1;
                i += 2;
            } else {
                break;
            }
        }
        if n >= 3 {
            return Some(true);
        }
    }
    let end = raw.iter().position(|&b| b == 0)?;
    if end >= 3 {
        let txt = &raw[..end];
        if txt.iter().all(|&b| (0x20..0x7F).contains(&b)) {
            return Some(false);
        }
    }
    None
}

enum Hint {
    Literal,
    Named(&'static str),
    None,
}

fn classify_arg_setup(insns: &[TextInsn], idx: usize) -> Hint {
    let (_off, mnemonic, op_str, _sz) = &insns[idx];
    let mnemonic = base_mnemonic(mnemonic);
    if mnemonic == "ldr" && op_str.contains("[pc") {
        if parse_imm(op_str).is_none() {
            return Hint::None;
        }
        return Hint::Literal;
    }
    if (mnemonic == "add" || mnemonic == "sub") && op_str.contains(", sp") {
        return Hint::Named("LPVOID");
    }
    if mnemonic == "mov" {
        return Hint::Named(if op_str.contains('#') { "DWORD" } else { "fwd" });
    }
    if mnemonic == "ldr" {
        if op_str.contains("[sp") {
            return Hint::Named("fwd");
        }
        if op_str.contains('[') {
            return Hint::Named("LPVOID");
        }
        return Hint::Named("DWORD");
    }
    if mnemonic == "adr" {
        return Hint::Named("LPVOID");
    }
    if matches!(
        mnemonic,
        "and" | "orr" | "eor" | "add" | "sub" | "lsl" | "lsr" | "mvn"
    ) {
        return Hint::Named("DWORD");
    }
    Hint::None
}

/// `_arg_setup_hint`: (hint, is_strong, const_kind).
fn arg_setup_hint(
    pe: &PEFile,
    data: &[u8],
    insns: &[TextInsn],
    j: usize,
    is_thumb: bool,
    base_rva: i64,
    func_starts: &BTreeSet<i64>,
) -> (Option<&'static str>, bool, Option<String>) {
    let (off, raw_mne, op_str, _sz) = &insns[j];
    if raw_mne == "ldr" && op_str.contains("[pc") {
        let word = literal_word(pe, data, base_rva + *off as i64, op_str, is_thumb);
        if let Some(w) = word {
            if w == 0 || w == 1 {
                return (Some("DWORD"), false, Some(format!("const:{w}")));
            }
        }
        let (_lit, val_rva) =
            literal_target_rva(pe, data, base_rva + *off as i64, op_str, is_thumb);
        if let Some(val_rva) = val_rva {
            if let Some(utf16) = string_at_rva(pe, data, val_rva) {
                return (Some(if utf16 { "LPWSTR" } else { "LPSTR" }), true, None);
            }
            // Code-section residence alone is not enough: ROM
            // text sections also hold string literals and
            // constant data.  A callback address lands exactly
            // on a known function start.
            if code_section_containing(pe, val_rva)
                && func_starts.contains(&(val_rva & !1))
            {
                return (Some("FARPROC"), true, None);
            }
            if section_containing(pe, val_rva) {
                return (Some("LPVOID"), true, None);
            }
            // A literal-pool word outside every section is a
            // constant value; keep the value, not just its
            // existence, so constant-set evidence survives.
            if let Some(w) = word {
                return (Some("DWORD"), false, Some(format!("const:{w}")));
            }
            return (Some("DWORD"), false, None);
        }
        return (Some("DWORD"), false, None);
    }
    let mne = base_mnemonic(raw_mne);
    if mne == "adr" {
        return (Some("LPVOID"), true, None);
    }
    if (mne == "add" || mne == "sub") && op_str.contains(", sp") {
        return (Some("LPVOID"), true, None);
    }
    let hint = match classify_arg_setup(insns, j) {
        Hint::Literal => return (Some("DWORD"), false, None),
        Hint::Named(h) => Some(h),
        Hint::None => None,
    };
    if hint == Some("DWORD") && (mne == "mov" || mne == "mvn") && op_str.contains('#') {
        if let Some(mut imm) = parse_imm(op_str) {
            if mne == "mvn" {
                imm = (!imm as u32) as i32 as i64;
            }
            return (Some("DWORD"), false, Some(format!("const:{}", imm as u32)));
        }
    }
    (hint, false, None)
}

// --- callsite_setup tuple classification ---------------------------

const TUPLE_SRC_FIRST: &[&str] = &[
    "str", "strb", "strh", "stm", "stmfd", "stmia", "stmdb", "stmib", "stmda", "push", "cmp",
    "cmn", "tst", "teq", "b", "bl", "blx", "bx",
];
const TUPLE_LDM_POP: &[&str] = &["ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb", "pop"];
const TUPLE_MULTI_DEST: &[&str] = &["smull", "umull", "smlal", "umlal"];

fn tuple_reg_list(op_str: &str) -> Vec<i64> {
    let (start, end) = match (op_str.find('{'), op_str.find('}')) {
        (Some(s), Some(e)) if e > s => (s, e),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for part in op_str[start + 1..end].split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            if let (Some(na), Some(nb)) = (reg_num(a.trim()), reg_num(b.trim())) {
                out.extend((na as i64)..=(nb as i64));
                continue;
            }
        }
        if let Some(n) = reg_num(part) {
            out.push(n as i64);
        }
    }
    out
}

fn tuple_dest_regs(mnemonic: &str, op_str: &str) -> HashSet<i64> {
    // _TUPLE_NO_DEST == _TUPLE_SRC_FIRST (stm* already included).
    if TUPLE_SRC_FIRST.contains(&mnemonic) {
        return HashSet::new();
    }
    if TUPLE_LDM_POP.contains(&mnemonic) {
        return tuple_reg_list(op_str)
            .into_iter()
            .filter(|r| *r <= 3)
            .collect();
    }
    if TUPLE_MULTI_DEST.contains(&mnemonic) {
        return op_str
            .split(',')
            .take(2)
            .filter_map(|p| reg_num(p.trim()))
            .filter(|n| *n <= 3)
            .map(|n| n as i64)
            .collect();
    }
    // ^\s*(r\d+)\s*(?:,|\])
    let s = op_str.trim_start();
    let digits: usize = s
        .strip_prefix('r')
        .map(|rest| rest.bytes().take_while(|b| b.is_ascii_digit()).count())
        .unwrap_or(0);
    if digits > 0 {
        let rest = s[1 + digits..].trim_start();
        if rest.starts_with(',') || rest.starts_with(']') {
            if let Ok(n) = s[1..1 + digits].parse::<i64>() {
                if n <= 3 {
                    return HashSet::from([n]);
                }
            }
        }
    }
    HashSet::new()
}

fn tuple_read_regs(mnemonic: &str, op_str: &str) -> HashSet<i64> {
    fn mentions(text: &str) -> HashSet<i64> {
        // \br([0-3])\b
        let bytes = text.as_bytes();
        let mut out = HashSet::new();
        for i in 0..bytes.len() {
            if bytes[i] == b'r'
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
                && i + 1 < bytes.len()
                && (b'0'..=b'3').contains(&bytes[i + 1])
                && (i + 2 >= bytes.len()
                    || !(bytes[i + 2].is_ascii_alphanumeric() || bytes[i + 2] == b'_'))
            {
                out.insert((bytes[i + 1] - b'0') as i64);
            }
        }
        out
    }
    if TUPLE_SRC_FIRST.contains(&mnemonic) {
        let mut regs = mentions(op_str);
        regs.extend(tuple_reg_list(op_str).into_iter().filter(|r| *r <= 3));
        return regs;
    }
    if TUPLE_LDM_POP.contains(&mnemonic) {
        return mentions(op_str.split('{').next().unwrap_or(""));
    }
    let parts: Vec<&str> = op_str.split(',').collect();
    let skip = if TUPLE_MULTI_DEST.contains(&mnemonic) {
        2
    } else {
        1
    };
    mentions(&parts[skip.min(parts.len())..].join(","))
}

/// `classify_tuple_window`: dead-at-call register numbers, sorted.
pub fn classify_tuple_window(window: &[(String, String)]) -> Vec<i64> {
    let mut writes: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
    let mut uses: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
    for (pos, (mnemonic, op_str)) in window.iter().enumerate() {
        for r in tuple_dest_regs(mnemonic, op_str) {
            writes.entry(r).or_default().push(pos);
        }
        for r in tuple_read_regs(mnemonic, op_str) {
            uses.entry(r).or_default().push(pos);
        }
    }
    let mut dead = Vec::new();
    for (reg, ws) in &writes {
        let last = *ws.last().unwrap();
        let used_after = uses
            .get(reg)
            .map(|us| us.iter().any(|u| *u > last))
            .unwrap_or(false);
        if !used_after {
            dead.push(*reg);
        }
    }
    dead
}

/// `is_prologue_tuple` (R7 LR-save stop).
pub fn is_prologue_tuple(mnemonic: &str, op_str: &str) -> bool {
    if matches!(mnemonic, "push" | "stmdb" | "stmfd") {
        if mnemonic != "push" && !op_str.contains("sp!") {
            return false;
        }
        let (start, end) = match (op_str.find('{'), op_str.find('}')) {
            (Some(s), Some(e)) if e > s => (s, e),
            _ => return false,
        };
        return op_str[start + 1..end]
            .split(',')
            .any(|r| r.trim() == "lr" || r.trim().ends_with("-lr"));
    }
    mnemonic == "str" && op_str.trim() == "lr, [sp, #-4]!"
}

// --- _callsite_evidence --------------------------------------------

const CALLSITE_BARRIER: &[&str] = &[
    "b", "bl", "blx", "bx", "pop", "ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb",
];

fn is_setup_window_barrier(
    raw_mnemonic: &str,
    mnemonic: &str,
    op_str: &str,
    immediate: bool,
) -> bool {
    if mnemonic == "ldr" && op_str.starts_with("pc,") {
        return true;
    }
    if mnemonic == "mov" && op_str.trim_start().starts_with("pc,") {
        return true;
    }
    if !CALLSITE_BARRIER.contains(&mnemonic) {
        return false;
    }
    if immediate {
        if mnemonic == "b" && raw_mnemonic != "b" {
            return false;
        }
        if matches!(
            mnemonic,
            "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda" | "ldmdb"
        ) && !op_str.contains("pc")
        {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn callsite_evidence(
    pe: &PEFile,
    data: &[u8],
    insns: &[TextInsn],
    idx: usize,
    target: &(String, String),
    is_thumb: bool,
    base_rva: i64,
    floor_rva: Option<i64>,
    is_tail: bool,
    func_starts: &BTreeSet<i64>,
) -> CallSite {
    let mut cs = CallSite {
        target_dll: target.0.clone(),
        target_key: target.1.clone(),
        ..Default::default()
    };
    let mut written: BTreeMap<i64, usize> = BTreeMap::new();
    let mut stack_offs: BTreeSet<i64> = BTreeSet::new();
    // Stack offset -> (source register, index of the store).  The
    // store index matters: a stack argument's type evidence is the
    // last write to the source register *before that store*, not
    // the last write before the call.  Compilers reuse one scratch
    // register to fill several stack slots, so keying every slot
    // to the register's final value copies the final slot's type
    // (e.g. a string literal address) onto earlier scalar slots.
    let mut stack_writers: BTreeMap<i64, (i64, usize)> = BTreeMap::new();
    let mut window: Vec<(String, String)> = Vec::new();
    let lo = idx.saturating_sub(18);
    let mut window_lo = idx;
    for j in (lo..idx).rev() {
        let (off, raw_mnemonic, op_str, _sz) = &insns[j];
        if let Some(floor) = floor_rva {
            if base_rva + *off as i64 <= floor - 1 {
                break;
            }
        }
        let mnemonic = base_mnemonic(raw_mnemonic);
        if is_setup_window_barrier(raw_mnemonic, mnemonic, op_str, j + 1 == idx) {
            break;
        }
        if mnemonic == "str" && op_str.contains("[sp") {
            if let Some(imm) = sp_offset(op_str) {
                if (0..256).contains(&imm) && imm % 4 == 0 {
                    stack_offs.insert(imm);
                    if !stack_writers.contains_key(&imm) {
                        // ^\s*(r\d+)\s*,
                        let s = op_str.trim_start();
                        if let Some(rest) = s.strip_prefix('r') {
                            let digits =
                                rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                            if digits > 0 && rest[digits..].trim_start().starts_with(',') {
                                if let Ok(n) = rest[..digits].parse::<i64>() {
                                    stack_writers.insert(imm, (n, j));
                                }
                            }
                        }
                    }
                }
            }
        }
        for r in dest_regs(mnemonic, op_str) {
            written.entry(r as i64).or_insert(j);
        }
        window_lo = j;
        window.push((mnemonic.to_string(), op_str.clone()));
        if is_prologue_tuple(mnemonic, op_str) {
            break;
        }
    }
    window.reverse();
    let mut stack_n: i64 = 0;
    while stack_offs.contains(&(4 * stack_n)) {
        stack_n += 1;
    }
    let dead = classify_tuple_window(&window);
    let call_mnemonic = base_mnemonic(&insns[idx].1).to_string();
    let dispatch_reg = if call_mnemonic == "bx" || call_mnemonic == "blx" {
        reg_num(insns[idx].2.trim()).filter(|n| *n <= 3).map(|n| n as i64)
    } else {
        None
    };
    let dead_written: BTreeMap<i64, usize> = written
        .iter()
        .filter(|(r, _)| dead.contains(r) && Some(**r) != dispatch_reg)
        .map(|(r, j)| (*r, *j))
        .collect();
    let record = |cs: &mut CallSite, pos: i64, j: usize| {
        let (hint, strong, const_kind) =
            arg_setup_hint(pe, data, insns, j, is_thumb, base_rva, func_starts);
        if let Some(hint) = hint {
            *cs.arg_types
                .entry(pos)
                .or_default()
                .entry(hint.to_string())
                .or_insert(0) += 1;
            if strong {
                cs.arg_strong
                    .entry(pos)
                    .or_default()
                    .insert(hint.to_string());
                if hint == "LPWSTR" || hint == "LPSTR" {
                    cs.strings += 1;
                }
            }
        } else if strong {
            // Python: strong setdefault happens regardless of hint;
            // hint is never None when strong in _arg_setup_hint.
            unreachable!()
        }
        let has_const = const_kind.is_some();
        if let Some(kind) = const_kind {
            *cs.arg_consts.entry(pos).or_default().entry(kind).or_insert(0) += 1;
        }
        // Boolean value generation at the writer instruction:
        // a conditional mov of literal 0/1 is a comparison
        // result materialized as a boolean; a byte load is
        // weaker (small enums load the same way) and is only
        // recorded.
        let raw_mne = insns[j].1.as_str();
        let base = base_mnemonic(raw_mne);
        let boolgen = if base == "mov"
            && raw_mne != "mov"
            && raw_mne != "movs"
            && matches!(parse_imm(&insns[j].2), Some(0) | Some(1))
        {
            Some("condmov")
        } else if base == "ldrb" || base == "ldrsb" {
            Some("byteload")
        } else {
            None
        };
        if let Some(kind) = boolgen {
            *cs.arg_boolgen
                .entry(pos)
                .or_default()
                .entry(kind.to_string())
                .or_insert(0) += 1;
        }
        let op = insns[j].2.as_str();
        let setup = if (base == "add" || base == "sub") && op.contains(", sp") {
            "stack-addr"
        } else if base == "adr" {
            "adr"
        } else if base == "ldr" && op.contains("[pc") {
            if strong { "literal" } else { "const" }
        } else if base == "ldr" && op.contains("[sp") {
            "fwd"
        } else if base.starts_with("ldr") {
            "loaded"
        } else if base == "mov" && !op.contains('#') {
            "fwd"
        } else if has_const {
            "const"
        } else {
            "arith"
        };
        *cs.arg_setup
            .entry(pos)
            .or_default()
            .entry(setup.to_string())
            .or_insert(0) += 1;
        if setup == "stack-addr" {
            if let Some(imm) = parse_imm(op) {
                let slot = if base == "sub" { -imm } else { imm };
                cs.arg_out_slots.insert(pos, slot);
            }
        }
    };
    if !dead_written.is_empty() {
        let mut argc = dead_written.keys().max().unwrap() + 1;
        if stack_n > 0 {
            argc = argc.max(4 + stack_n);
        }
        cs.argc = Some(argc);
        for (r, j) in &dead_written {
            record(&mut cs, *r, *j);
        }
        for off in &stack_offs {
            if off / 4 >= stack_n {
                continue;
            }
            let pos = 4 + off / 4;
            let (reg, store_idx) = match stack_writers.get(off) {
                Some(v) => *v,
                None => continue,
            };
            if Some(reg) == dispatch_reg {
                continue;
            }
            // Last write to the source register before the store
            // (see stack_writers).  No such write in the window
            // means the value came from outside it: no evidence,
            // rather than the register's unrelated final value.
            let writer = (window_lo..store_idx).rev().find(|&j| {
                dest_regs(base_mnemonic(&insns[j].1), &insns[j].2)
                    .iter()
                    .any(|r| *r as i64 == reg)
            });
            if let Some(j) = writer {
                record(&mut cs, pos, j);
            }
        }
    } else if stack_n > 0 {
        cs.argc = Some(4 + stack_n);
    }
    // Pre-initialization of an out slot: a store to the slot in
    // the setup window means the parameter is in/out (or the
    // caller seeds a default), not a pure out.  Recorded as a
    // use kind so the census carries it beside post-call uses.
    if !cs.arg_out_slots.is_empty() {
        let slots: Vec<(i64, i64)> =
            cs.arg_out_slots.iter().map(|(p, s)| (*p, *s)).collect();
        for (pos, slot) in slots {
            for j in window_lo..idx {
                let m = base_mnemonic(&insns[j].1);
                if matches!(m, "str" | "strh" | "strb")
                    && insns[j].2.contains("[sp")
                    && sp_offset(&insns[j].2) == Some(slot)
                {
                    *cs.arg_out_use
                        .entry(pos)
                        .or_default()
                        .entry("preinit".to_string())
                        .or_insert(0) += 1;
                    break;
                }
            }
        }
    }
    if is_tail {
        return cs;
    }
    for j in (idx + 1)..(idx + 11).min(insns.len()) {
        let (_off, raw_mnemonic, op_str, _sz) = &insns[j];
        if raw_mnemonic == "b" || raw_mnemonic == "b.w" {
            break;
        }
        if raw_mnemonic == "mov" && op_str.trim_start().starts_with("pc,") {
            break;
        }
        if raw_mnemonic == "ldr" && op_str.starts_with("pc,") {
            break;
        }
        let mnemonic = base_mnemonic(raw_mnemonic);
        if matches!(mnemonic, "cmp" | "tst" | "teq") && op_str.starts_with("r0") {
            cs.retval_checked_null = true;
            if mnemonic == "cmp" {
                if let Some(v) = parse_imm(op_str) {
                    cs.retval_cmp_consts.push(v);
                }
            }
        } else if matches!(mnemonic, "beq" | "bne" | "bhi" | "blo" | "bcs" | "bcc")
            && j <= idx + 3
        {
            // no-op, as in Python
        } else if mnemonic == "ldr" && op_str.contains("[r0") {
            cs.retval_used_ptr = true;
        } else if mnemonic == "str" && op_str.contains("[r0") {
            cs.retval_used_ptr = true;
        } else if mnemonic == "str" && op_str.starts_with("r0") {
            cs.retval_stored = true;
        } else if mnemonic == "mov"
            && ["r4, r0", "r5, r0", "r6, r0", "r7, r0", "r1, r0", "r2, r0", "r3, r0"]
                .iter()
                .any(|p| op_str.starts_with(p))
        {
            cs.retval_stored = true;
        } else if (mnemonic == "bx" || mnemonic == "pop")
            && (op_str.contains("lr") || op_str.contains("pc"))
        {
            cs.retval_returned = true;
            break;
        } else if mnemonic == "bl" || mnemonic == "blx" {
            break;
        } else if mnemonic == "mov" && op_str.starts_with("r0,") {
            cs.retval_ignored = true;
            break;
        }
        if dest_reg(mnemonic, op_str) == Some("r0") {
            break;
        }
    }
    cs
}

// --- _scan_callsites ------------------------------------------------

pub fn export_key(exp: &Export) -> String {
    match &exp.name {
        Some(n) if !n.is_empty() => n.clone(),
        _ => format!("Ordinal_{}", exp.ordinal),
    }
}

fn resolve_direct_target(
    tgt_va: i64,
    pe: &PEFile,
    module_lower: &str,
    exports_by_rva: &HashMap<i64, &Export>,
    global_va_map: &HashMap<i64, (String, String)>,
    stub_map: &HashMap<i64, (String, String)>,
) -> Option<(String, String)> {
    let tgt_rva = tgt_va - pe.image_base as i64;
    if let Some(exp) = exports_by_rva
        .get(&(tgt_rva & !1))
        .or_else(|| exports_by_rva.get(&tgt_rva))
    {
        return Some((module_lower.to_string(), export_key(exp)));
    }
    if let Some(hit) = stub_map
        .get(&(tgt_rva & !1))
        .or_else(|| stub_map.get(&tgt_rva))
    {
        return Some(hit.clone());
    }
    if let Some(hit) = global_va_map
        .get(&(tgt_va & !1))
        .or_else(|| global_va_map.get(&tgt_va))
    {
        return Some(hit.clone());
    }
    None
}

fn find_literal_for_reg(
    pe: &PEFile,
    data: &[u8],
    insns: &[TextInsn],
    idx: usize,
    reg: &str,
    base_rva: i64,
    is_thumb: bool,
) -> Option<i64> {
    let lo = idx.saturating_sub(8);
    for j in (lo..idx).rev() {
        let (off, mnemonic, op_str, _sz) = &insns[j];
        let base = base_mnemonic(mnemonic);
        if matches!(base, "bl" | "blx" | "bx" | "b") {
            break;
        }
        if base == "ldr" && op_str.contains("[pc") {
            let dest = dest_reg("ldr", op_str);
            if let (Some(d), Some(r)) = (dest.and_then(reg_num), reg_num(reg)) {
                if d == r {
                    let (_lit, val_rva) = literal_target_rva(
                        pe,
                        data,
                        base_rva + *off as i64,
                        op_str,
                        is_thumb,
                    );
                    return val_rva;
                }
            }
        }
    }
    None
}

fn resolve_literal_target(val_rva: Option<i64>, iat_map: &IatMap) -> Option<(String, String)> {
    let (dll, name, ordinal) = iat_map.get(&val_rva?)?;
    let key = match name {
        Some(n) if !n.is_empty() => n.clone(),
        _ => format!("Ordinal_{}", ordinal.unwrap_or(0)),
    };
    Some((dll.clone(), key))
}

/// `_scan_callsites`. `exports_by_rva`/`func_starts` are built the
/// way `analyze_module` builds them (see `module_inputs`).
pub fn scan_callsites(
    pe: &PEFile,
    data: &[u8],
    module_lower: &str,
    exports_by_rva: &HashMap<i64, &Export>,
    iat_map: &IatMap,
    func_starts: &BTreeSet<i64>,
    global_va_map: &HashMap<i64, (String, String)>,
) -> Vec<CallSite> {
    let mut sites: Vec<CallSite> = Vec::new();
    let sorted_starts: Vec<i64> = func_starts.iter().copied().collect();
    // Sweeps: (code range in data, base_rva, is_thumb).
    let mut sweeps: Vec<((usize, usize), i64, bool)> = Vec::new();
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 != 0 && s.raw_size > 0 {
            sweeps.push((
                (
                    s.raw_offset as usize,
                    (s.raw_offset + s.raw_size) as usize,
                ),
                s.virtual_address as i64,
                false,
            ));
        }
    }
    let mut thumb_ranges: Vec<i64> = exports_by_rva
        .values()
        .filter(|e| e.rva & 1 == 1)
        .map(|e| (e.rva & !1) as i64)
        .collect();
    thumb_ranges.sort();
    for (i, start) in thumb_ranges.iter().enumerate() {
        let end = thumb_ranges.get(i + 1).copied();
        let nxt = func_starts.iter().find(|f| **f > *start).copied();
        let mut cand = [end, nxt].into_iter().flatten().min();
        if cand.is_none() || cand.unwrap() - start > 4096 {
            cand = Some(start + 1024);
        }
        let cand = cand.unwrap();
        let off = match pe.rva_to_offset(*start as u32) {
            Some(o) => o,
            None => continue,
        };
        if cand <= *start {
            continue;
        }
        sweeps.push(((off, off + (cand - start) as usize), *start, true));
    }

    let mut seen: HashSet<(i64, String, String)> = HashSet::new();
    for ((lo, hi), base_rva, is_thumb) in sweeps {
        let code = if lo >= data.len() {
            &[][..]
        } else {
            &data[lo..hi.min(data.len())]
        };
        let base_va = pe.image_base.wrapping_add(base_rva as u32);
        let decoded = if is_thumb {
            disasm_thumb(code, base_va)
        } else {
            disasm_arm(code, base_va)
        };
        let insns: Vec<TextInsn> = decoded
            .iter()
            .map(|ins| {
                (
                    ins.addr.wrapping_sub(base_va),
                    ins.mnemonic.clone(),
                    format_operands(ins),
                    ins.size,
                )
            })
            .collect();
        // Import jump stubs in this sweep (shapes A and B).
        let mut stub_map: HashMap<i64, (String, String)> = HashMap::new();
        for si in 0..insns.len().saturating_sub(1) {
            let (rva_off, mne, op, _sz) = &insns[si];
            let (_n_off, n_mne, n_op, _nsz) = &insns[si + 1];
            let mut hit = None;
            if base_mnemonic(mne) == "ldr"
                && op.starts_with("ip, [pc")
                && base_mnemonic(n_mne) == "ldr"
                && n_op.starts_with("pc, [ip")
            {
                let (_lit, val_rva) =
                    literal_target_rva(pe, data, base_rva + *rva_off as i64, op, is_thumb);
                hit = val_rva.and_then(|v| iat_map.get(&v));
            } else if si + 2 < insns.len()
                && base_mnemonic(mne) == "ldr"
                && op.starts_with("ip, [pc")
                && base_mnemonic(n_mne) == "ldr"
                && n_op.starts_with("ip, [ip")
            {
                let (_t_off, t_mne, t_op, _tsz) = &insns[si + 2];
                if base_mnemonic(t_mne) == "bx" && t_op.trim() == "ip" {
                    let (_lit, val_rva) = literal_target_rva(
                        pe,
                        data,
                        base_rva + *rva_off as i64,
                        op,
                        is_thumb,
                    );
                    hit = val_rva.and_then(|v| iat_map.get(&v));
                }
            }
            if let Some((dll, nm, ordinal)) = hit {
                let key = match nm {
                    Some(n) if !n.is_empty() => n.clone(),
                    _ => format!("Ordinal_{}", ordinal.unwrap_or(0)),
                };
                stub_map.insert(base_rva + *rva_off as i64, (dll.clone(), key));
            }
        }
        let mut sweep_calls: Vec<(usize, (String, String), usize)> = Vec::new();
        for idx in 0..insns.len() {
            let (rva_off, raw_mnemonic, op_str, _sz) = &insns[idx];
            let mnemonic = base_mnemonic(raw_mnemonic);
            let rva = base_rva + *rva_off as i64;
            let mut target: Option<(String, String)> = None;
            let mut floor_rva: Option<i64> = None;
            match mnemonic {
                "bl" => {
                    if let Some(imm) = parse_imm(op_str) {
                        target = resolve_direct_target(
                            imm,
                            pe,
                            module_lower,
                            exports_by_rva,
                            global_va_map,
                            &stub_map,
                        );
                    }
                }
                "blx" => {
                    if op_str.starts_with('#') {
                        if let Some(imm) = parse_imm(op_str) {
                            target = resolve_direct_target(
                                imm,
                                pe,
                                module_lower,
                                exports_by_rva,
                                global_va_map,
                                &stub_map,
                            );
                        }
                    } else {
                        let reg = op_str.trim();
                        let lit = find_literal_for_reg(
                            pe, data, &insns, idx, reg, base_rva, is_thumb,
                        );
                        target = resolve_literal_target(lit, iat_map);
                    }
                }
                "bx" => {
                    let reg = op_str.trim();
                    if idx >= 1
                        && insns[idx - 1].1 == "mov"
                        && insns[idx - 1].2.contains("lr, pc")
                    {
                        let lit = find_literal_for_reg(
                            pe, data, &insns, idx, reg, base_rva, is_thumb,
                        );
                        target = resolve_literal_target(lit, iat_map);
                    }
                }
                "b" => {
                    if let Some(imm) = parse_imm(op_str) {
                        target = resolve_direct_target(
                            imm,
                            pe,
                            module_lower,
                            exports_by_rva,
                            global_va_map,
                            &stub_map,
                        );
                        let ci = sorted_starts.partition_point(|s| *s <= rva);
                        let containing = if ci > 0 {
                            Some(sorted_starts[ci - 1])
                        } else {
                            None
                        };
                        floor_rva = containing;
                        if let Some(t) = &target {
                            if t.0 == module_lower {
                                let tgt_rva = (imm - pe.image_base as i64) & !1;
                                if containing == Some(tgt_rva) {
                                    target = None;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            let target = match target {
                Some(t) => t,
                None => continue,
            };
            let key = (rva, target.0.clone(), target.1.clone());
            if !seen.insert(key) {
                continue;
            }
            let cs = callsite_evidence(
                pe,
                data,
                &insns,
                idx,
                &target,
                is_thumb,
                base_rva,
                floor_rva,
                mnemonic == "b",
                func_starts,
            );
            if mnemonic == "b" && cs.argc.is_none() {
                continue;
            }
            if mnemonic != "b" {
                sweep_calls.push((idx, target.clone(), sites.len()));
            }
            sites.push(cs);
        }
        track_retval_flow(&insns, base_rva, &sorted_starts, &sweep_calls, &mut sites);
        track_out_slots(&insns, base_rva, &sorted_starts, &sweep_calls, &mut sites);
    }
    sites
}

/// Forward-track each call's return value (r0) through register
/// copies and stack slots in the caller, recording consumer
/// calls it reaches as an argument and -1 comparisons.  The
/// window is bounded and stops at a return; intervening calls
/// clobber r0-r3 aliases but callee-saved copies and stack
/// slots survive, which is how a created handle reaches its
/// destroyer later in the same function.
fn track_retval_flow(
    insns: &[TextInsn],
    base_rva: i64,
    func_starts: &[i64],
    calls: &[(usize, (String, String), usize)],
    sites: &mut [CallSite],
) {
    let call_at: HashMap<usize, &(String, String)> =
        calls.iter().map(|(idx, t, _)| (*idx, t)).collect();
    for (start, _target, site_idx) in calls {
        let mut alias: HashSet<u8> = HashSet::from([0]);
        let mut slots: HashMap<i64, usize> = HashMap::new();
        // Do not track across the next known function start:
        // the sweep is a whole section, and a value live at a
        // return is not live in the following function.
        let start_rva = base_rva + insns[*start].0 as i64;
        let next_func = func_starts
            .iter()
            .copied()
            .find(|f| *f > start_rva)
            .unwrap_or(i64::MAX);
        let mut end = (*start + 251).min(insns.len());
        while end > *start + 1 && base_rva + insns[end - 1].0 as i64 >= next_func {
            end -= 1;
        }
        for j in (*start + 1)..end {
            let (_off, raw_mnemonic, op_str, _sz) = &insns[j];
            let mnemonic = base_mnemonic(raw_mnemonic);
            if (mnemonic == "bx" && op_str.trim() == "lr")
                || (matches!(mnemonic, "pop" | "ldm" | "ldmia" | "ldmfd")
                    && op_str.contains("pc"))
                || (mnemonic == "mov" && op_str.trim() == "pc, lr")
            {
                break;
            }
            if let Some(consumer) = call_at.get(&j) {
                if j != *start {
                    for pos in 0..4u8 {
                        if alias.contains(&pos) {
                            sites[*site_idx].retval_flow.push((
                                consumer.0.clone(),
                                consumer.1.clone(),
                                pos as i64,
                            ));
                        }
                    }
                    for (slot, stored_at) in &slots {
                        if *slot >= 0 && *slot % 4 == 0 && *slot < 64
                            && j - *stored_at <= 18
                        {
                            sites[*site_idx].retval_flow.push((
                                consumer.0.clone(),
                                consumer.1.clone(),
                                4 + slot / 4,
                            ));
                        }
                    }
                }
                alias.retain(|r| *r >= 4);
                if alias.is_empty() && slots.is_empty() {
                    break;
                }
                continue;
            }
            if matches!(mnemonic, "blx" | "bx") {
                if let Some(r) = reg_num(op_str.trim()) {
                    if r != 14 && alias.contains(&r) {
                        sites[*site_idx].retval_called = true;
                    }
                }
            }
            if matches!(mnemonic, "bl" | "blx") {
                alias.retain(|r| *r >= 4);
                if alias.is_empty() && slots.is_empty() {
                    break;
                }
                continue;
            }
            if matches!(mnemonic, "cmp" | "cmn") {
                let first = op_str.split(',').next().unwrap_or("").trim();
                if let Some(r) = reg_num(first) {
                    if alias.contains(&r) {
                        let imm = parse_imm(op_str);
                        if let Some(v) = imm {
                            sites[*site_idx]
                                .retval_cmp_consts
                                .push(if mnemonic == "cmn" { -v } else { v });
                        }
                        if (mnemonic == "cmp" && imm == Some(-1))
                            || (mnemonic == "cmn" && imm == Some(1))
                        {
                            sites[*site_idx].retval_checked_minus1 = true;
                        }
                    }
                }
                continue;
            }
            if mnemonic == "mov" {
                let parts: Vec<&str> = op_str.split(',').collect();
                if parts.len() == 2 {
                    if let (Some(dst), Some(src)) =
                        (reg_num(parts[0].trim()), reg_num(parts[1].trim()))
                    {
                        if alias.contains(&src) {
                            alias.insert(dst);
                        } else {
                            alias.remove(&dst);
                        }
                        continue;
                    }
                }
            }
            if mnemonic == "str" && op_str.contains("[sp") {
                if let (Some(src), Some(off)) = (
                    op_str.split(',').next().and_then(|p| reg_num(p.trim())),
                    sp_offset(op_str),
                ) {
                    if alias.contains(&src) {
                        slots.insert(off, j);
                    } else {
                        slots.remove(&off);
                    }
                    continue;
                }
            }
            if mnemonic == "ldr" && op_str.contains("[sp") {
                if let (Some(dst), Some(off)) = (
                    op_str.split(',').next().and_then(|p| reg_num(p.trim())),
                    sp_offset(op_str),
                ) {
                    if slots.contains_key(&off) {
                        alias.insert(dst);
                    } else {
                        alias.remove(&dst);
                    }
                    continue;
                }
            }
            for r in all_dest_regs(mnemonic, op_str) {
                alias.remove(&r);
            }
            if alias.is_empty() && slots.is_empty() {
                break;
            }
        }
    }
}

/// Forward-track each stack-addr argument's slot after the
/// call: the load(s) from the slot (width/sign/offset) and how
/// the loaded value is then used.  Same window and alias
/// discipline as `track_retval_flow`; a store to the slot ends
/// tracking for that position (slot reuse must not be read as
/// consumption of the out value).
fn track_out_slots(
    insns: &[TextInsn],
    base_rva: i64,
    func_starts: &[i64],
    calls: &[(usize, (String, String), usize)],
    sites: &mut [CallSite],
) {
    let call_at: HashMap<usize, &(String, String)> =
        calls.iter().map(|(idx, t, _)| (*idx, t)).collect();
    for (start, _target, site_idx) in calls {
        if sites[*site_idx].arg_out_slots.is_empty() {
            continue;
        }
        let start_rva = base_rva + insns[*start].0 as i64;
        let next_func = func_starts
            .iter()
            .copied()
            .find(|f| *f > start_rva)
            .unwrap_or(i64::MAX);
        let mut end = (*start + 251).min(insns.len());
        while end > *start + 1 && base_rva + insns[end - 1].0 as i64 >= next_func {
            end -= 1;
        }
        let positions: Vec<(i64, i64)> = sites[*site_idx]
            .arg_out_slots
            .iter()
            .map(|(p, s)| (*p, *s))
            .collect();
        for (pos, slot) in positions {
            let mut alias: HashSet<u8> = HashSet::new();
            let mut loaded = false;
            let mut done = false;
            let bump = |sites: &mut [CallSite], kind: &str| {
                *sites[*site_idx]
                    .arg_out_use
                    .entry(pos)
                    .or_default()
                    .entry(kind.to_string())
                    .or_insert(0) += 1;
            };
            for j in (*start + 1)..end {
                let (_off, raw_mnemonic, op_str, _sz) = &insns[j];
                let mnemonic = base_mnemonic(raw_mnemonic);
                if (mnemonic == "bx" && op_str.trim() == "lr")
                    || (matches!(mnemonic, "pop" | "ldm" | "ldmia" | "ldmfd")
                        && op_str.contains("pc"))
                    || (mnemonic == "mov" && op_str.trim() == "pc, lr")
                {
                    if alias.contains(&0) {
                        bump(sites, "returned");
                    }
                    break;
                }
                // Slot load / slot overwrite.
                if op_str.contains("[sp") {
                    if let Some(off) = sp_offset(op_str) {
                        let delta = off - slot;
                        if (0..64).contains(&delta) {
                            let dst = op_str
                                .split(',')
                                .next()
                                .and_then(|p| reg_num(p.trim()));
                            match mnemonic {
                                "ldr" | "ldrh" | "ldrsh" | "ldrb" | "ldrsb" => {
                                    let (w, sign) = match mnemonic {
                                        "ldr" => (4, "u"),
                                        "ldrh" => (2, "u"),
                                        "ldrsh" => (2, "s"),
                                        "ldrb" => (1, "u"),
                                        _ => (1, "s"),
                                    };
                                    bump(
                                        sites,
                                        &format!("load-w{w}-{sign}-d{delta}"),
                                    );
                                    loaded = true;
                                    if delta == 0 {
                                        if let Some(d) = dst {
                                            alias.insert(d);
                                        }
                                    }
                                    continue;
                                }
                                "str" | "strh" | "strb" if delta == 0 => {
                                    // Overwrite ends tracking; a
                                    // store of the loaded value
                                    // back is a scalar use first.
                                    let src = op_str
                                        .split(',')
                                        .next()
                                        .and_then(|p| reg_num(p.trim()));
                                    if src.map(|s| alias.contains(&s)) == Some(true) {
                                        bump(sites, "store-back");
                                    }
                                    done = true;
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if let Some(consumer) = call_at.get(&j) {
                    if j != *start {
                        for cpos in 0..4u8 {
                            if alias.contains(&cpos) {
                                sites[*site_idx].arg_out_flow.push((
                                    pos,
                                    consumer.0.clone(),
                                    consumer.1.clone(),
                                    cpos as i64,
                                ));
                                bump(sites, "flow");
                            }
                        }
                    }
                    alias.retain(|r| *r >= 4);
                    continue;
                }
                if matches!(mnemonic, "blx" | "bx") {
                    if let Some(r) = reg_num(op_str.trim()) {
                        if r != 14 && alias.contains(&r) {
                            bump(sites, "call");
                        }
                    }
                }
                if matches!(mnemonic, "bl" | "blx") {
                    alias.retain(|r| *r >= 4);
                    continue;
                }
                if alias.is_empty() {
                    continue;
                }
                let reads = crate::owncode::read_regs(mnemonic, op_str);
                if reads.iter().any(|r| alias.contains(r)) {
                    match mnemonic {
                        "ldr" | "ldrh" | "ldrsh" | "ldrb" | "ldrsb"
                        | "str" | "strh" | "strb"
                            if op_str.contains("[r")
                                && reads.iter().any(|r| alias.contains(r)) =>
                        {
                            // Base-register deref of the loaded
                            // value (store source alone is the
                            // "store" kind below).
                            let base = op_str
                                .split("[r")
                                .nth(1)
                                .and_then(|s| {
                                    s.chars()
                                        .take_while(|c| c.is_ascii_digit())
                                        .collect::<String>()
                                        .parse::<u8>()
                                        .ok()
                                });
                            if base.map(|b| alias.contains(&b)) == Some(true) {
                                bump(sites, "deref");
                            } else if mnemonic.starts_with("str") {
                                bump(sites, "store");
                            }
                        }
                        "cmp" | "cmn" | "tst" | "teq" => {
                            bump(sites, "cmp");
                            if let Some(v) = parse_imm(op_str) {
                                sites[*site_idx]
                                    .arg_out_cmp
                                    .entry(pos)
                                    .or_default()
                                    .push(if mnemonic == "cmn" { -v } else { v });
                            }
                        }
                        "add" | "sub" | "and" | "orr" | "eor" | "mul"
                        | "lsl" | "lsr" | "asr" | "rsb" | "bic" | "mvn" => {
                            bump(sites, "arith");
                        }
                        "mov" => {}
                        _ => {}
                    }
                }
                if mnemonic == "mov" {
                    let parts: Vec<&str> = op_str.split(',').collect();
                    if parts.len() == 2 {
                        if let (Some(dst), Some(src)) = (
                            reg_num(parts[0].trim()),
                            reg_num(parts[1].trim()),
                        ) {
                            if alias.contains(&src) {
                                alias.insert(dst);
                            } else {
                                alias.remove(&dst);
                            }
                            continue;
                        }
                    }
                }
                for r in all_dest_regs(mnemonic, op_str) {
                    alias.remove(&r);
                }
            }
            if !loaded && !done {
                bump(sites, "never-loaded");
            }
        }
    }
}

/// The per-module inputs `analyze_module` builds for the scan:
/// exports by RVA (non-forwarder, first wins), function starts
/// (.pdata + exports + entry), IAT map.
pub fn module_inputs<'a>(
    pe: &'a PEFile,
    data: &[u8],
) -> (HashMap<i64, &'a Export>, BTreeSet<i64>, IatMap) {
    let mut exports_by_rva: HashMap<i64, &Export> = HashMap::new();
    for e in &pe.exports {
        if e.forwarder.is_none() {
            exports_by_rva.entry((e.rva & !1) as i64).or_insert(e);
        }
    }
    let pdata = crate::pdata::parse_pdata(pe, data);
    let mut func_starts: BTreeSet<i64> =
        pdata.starts().iter().map(|s| *s as i64).collect();
    for e in &pe.exports {
        if e.forwarder.is_none() {
            func_starts.insert((e.rva & !1) as i64);
        }
    }
    if pe.entry_rva != 0 {
        func_starts.insert((pe.entry_rva & !1) as i64);
    }
    (exports_by_rva, func_starts, import_iat_map(pe, data))
}

/// Global VA map the way `run_inference` builds it from ROM modules:
/// VA -> (module_lower, export key), later modules overwrite.
pub fn global_va_map(modules: &[(String, PEFile)]) -> HashMap<i64, (String, String)> {
    let mut map = HashMap::new();
    for (name, pe) in modules {
        for e in &pe.exports {
            if e.forwarder.is_none() {
                let va = pe
                    .image_base
                    .wrapping_add(e.rva & !1)
                    as i64;
                map.insert(va, (name.to_lowercase(), export_key(e)));
            }
        }
    }
    map
}
