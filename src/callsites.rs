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

/// Caller-side allocation size record for one stack-addr
/// argument (proof catalog P66, cycle 107).  The caller
/// allocated the object whose address is passed; under correct
/// usage its size is an *upper* bound on what the callee
/// requires, never a lower bound by itself (a buffer capacity
/// is the caller's choice).  `u_frame` is the distance from
/// the slot to the top of the locals segment containing it --
/// the object cannot extend into the saved-register segment,
/// so this is a true upper bound when the frame is static.
/// `u_nextaddr` is the distance to the next higher stack
/// offset whose address is taken in the same function: the
/// exact object size if that is a distinct local, an
/// underestimate if it is a field address of the same object,
/// so it is a candidate, not a bound.  `s_candidate` is the
/// minimum of the two.  Classes other than "static" are
/// unreadable and carry no sizes: the extraction never
/// guesses (no name semantics, no built-in table).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AllocInfo {
    /// "static" | "dynamic" | "body-sp-mod" | "no-frame" |
    /// "slot-outside-locals" | "unknown-func" |
    /// "conditional-prologue"
    pub class: String,
    pub slot: i64,
    pub frame_total: Option<i64>,
    pub u_frame: Option<i64>,
    pub u_nextaddr: Option<i64>,
    pub s_candidate: Option<i64>,
}

/// One call site, mirroring `infer_common.CallSite` field for field.
/// `arg_types`/`arg_consts` are pos -> hint -> count (Python Counter);
/// `arg_strong` is pos -> set of strong hints.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CallSite {
    pub target_dll: String,
    pub target_key: String,
    /// RVA of the call instruction in the caller module
    /// (original-evidence anchor, R5 stage 1).  Record only:
    /// no rule reads it.  `None` for sites constructed outside
    /// the scan.
    pub caller_rva: Option<i64>,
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
    /// Caller allocation size per stack-addr position (P66).
    /// Record only until a consumption gate is established.
    pub arg_alloc: BTreeMap<i64, AllocInfo>,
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
    /// Precise consumer zero test of the return value:
    /// cmp r0,#0 / tst r0,r0 / teq r0,r0 in the immediate
    /// window, or the same shapes on an alias register in
    /// the flow tracker.  Unlike retval_checked_null (any
    /// cmp/tst/teq on r0, operand unchecked), this only
    /// fires on a comparison against zero.
    pub retval_zero_test: bool,
    /// Cycle 109 second-evidence shapes the established
    /// tracker does not read, recorded by a parallel tracker
    /// that does not disturb the established alias/flow
    /// state.  `retval_zero_test_flag`: a flag-setting op on
    /// an alias (movs/subs#0/adds#0/ands-self/orrs-self)
    /// whose flags are consumed by an eq/ne branch or
    /// predicated instruction before any other flag setter.
    /// `retval_cmp1_flag`: subs alias,#1 consumed the same
    /// way (=1 test).  `retval_bit0_test`: tst alias,#1
    /// consumed the same way.  `retval_zero_test_mem`: the
    /// value was stored to [base,#off], reloaded from the
    /// same slot in the same function with no intervening
    /// call, and zero-tested.  `retval_store_widths`: store
    /// widths (1/2/4) of the value to memory.
    /// `retval_normalize`: "and1"/"eor1" consumer
    /// normalization shapes.
    pub retval_zero_test_flag: bool,
    pub retval_cmp1_flag: bool,
    pub retval_bit0_test: bool,
    pub retval_zero_test_mem: bool,
    pub retval_store_widths: Vec<i64>,
    pub retval_normalize: Vec<String>,
    /// The value (through any alias2 copy, including movs)
    /// is dereferenced as a memory base.  Veto shape the
    /// established used-ptr window misses when the copy is
    /// an S-suffix move.
    pub retval_deref_alias: bool,
    /// The caller reads r1 (the high half of a 64-bit
    /// return) before it is overwritten or a call clobbers
    /// it: str r1,[..], mov rX,r1, or cmp r1,.. in the
    /// immediate window.  Census for return width; pair
    /// consumption alone does not separate double from
    /// int64.
    pub retval_pair_used: bool,
    /// The caller stores the return pair to adjacent slots
    /// (str r0,[rX,#k] with str r1,[rX,#k+4], or an stm
    /// containing r0,r1 adjacently): the pair is kept as one
    /// 8-byte object, not two independent values.  Census
    /// for return width; a two-value return (quotient/
    /// remainder) is stored apart, not adjacently as a unit
    /// -- although a struct of two words stores the same way,
    /// so this is one witness, not a proof.
    pub retval_pair_store_adjacent: bool,
    /// The caller forwards the return pair into the next
    /// call's argument pair: "explicit" (mov r2,r0 with
    /// mov r3,r1 before a call) or "implicit" (r0/r1 both
    /// unwritten when the next call happens, so the pair
    /// occupies its first two argument registers).  The
    /// implicit form also fires when the next call simply
    /// takes the low word as its only argument, so it is
    /// census-only until calibrated.
    pub retval_pair_forward: Option<String>,
    /// The caller compares the return pair as one 64-bit
    /// value: cmp on r1 followed by a predicated cmp/cmn
    /// on r0 (the int64 compare idiom), or the reverse
    /// order.  Census for int64-shaped consumption.
    pub retval_pair_cmp: bool,
    /// Argument-pair setup census per starting position
    /// (0, 1 or 2): how the caller materialized the
    /// register pair (pos, pos+1) as one 8-byte value --
    /// "adjacent-load" (ldr rP,[rX,#k] with
    /// ldr rP+1,[rX,#k+4], or an ldm of the pair),
    /// "sign-extend" (mov rP+1, rP, asr #31), or
    /// "zero-extend" (mov rP+1, #0 while rP is computed).
    /// Position 1 is recorded as well as 0/2 so the pair
    /// alignment convention is measured from the image
    /// rather than assumed.
    pub arg_pair_setup: BTreeMap<i64, BTreeMap<String, i64>>,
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
    /// Argument position -> string literal containing '%'
    /// materialized directly at the setup writer (literal pool
    /// load, adr, or add/sub pc).  Record for the format-string
    /// census / layer (proof catalog P09): the literal's own
    /// text is the evidence, never the callee name.  Literals
    /// without '%' are not recorded (the strong LPSTR/LPWSTR
    /// hint already covers them); a format string reached by
    /// forwarding, a table load, or dynamic construction is
    /// absent here, which is itself the census denominator.
    pub arg_format_literals: BTreeMap<i64, FormatLiteral>,
}

/// One '%'-containing string literal at a call argument.
#[derive(Debug, Clone, PartialEq)]
pub struct FormatLiteral {
    pub utf16: bool,
    pub text: String,
    /// "literal-pool" | "adr" | "add-pc" | "sub-pc"
    pub route: String,
    /// The string did not terminate within the read cap; its
    /// specifier count is a lower bound only.
    pub truncated: bool,
    /// RVA of the literal in the caller module (cycle 237,
    /// record-only): the identity that joins a consumed site
    /// literal to its format occurrence.  -1 when unknown
    /// (records restored from pre-237 analyses).
    pub rva: i64,
}

impl Default for FormatLiteral {
    fn default() -> Self {
        FormatLiteral {
            utf16: false,
            text: String::new(),
            route: String::new(),
            truncated: false,
            rva: -1,
        }
    }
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
            arg_format_literals: self.arg_format_literals.clone(),
            caller_rva: self.caller_rva,
            target_key_resolved: self.target_key.clone(),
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
    // "[pc]" with no #imm is offset 0 (opstr omits a zero immediate);
    // without this, import stubs whose literal follows immediately
    // are invisible to stub/callsite resolution (cycle 91).
    let imm = match parse_imm(op_str) {
        Some(v) => v,
        None if op_str.contains("[pc]") => 0,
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

/// Decode the string literal at `rva` when it contains '%'
/// (format-string census, P09).  Wider than `string_at_rva`:
/// UTF-16 with non-ASCII units and byte strings with high bytes
/// (e.g. Shift-JIS) are accepted, because a format string in
/// either encoding still carries ASCII conversion specifiers.
/// Control bytes other than tab/CR/LF reject the candidate, so
/// a '%' byte inside binary data does not become a literal.
fn format_literal_at_rva(
    pe: &PEFile,
    data: &[u8],
    rva: i64,
    route: &str,
) -> Option<FormatLiteral> {
    if rva < 0 {
        return None;
    }
    let off = pe.rva_to_offset(rva as u32)?;
    if off >= data.len() {
        return None;
    }
    const CAP: usize = 512;
    let raw = &data[off..(off + CAP * 2).min(data.len())];
    // UTF-16 when the second and fourth bytes are zero (the
    // first two units are ASCII-range) -- the same gate
    // string_at_rva uses, but the tail may be non-ASCII.
    if raw.len() >= 4 && raw[1] == 0 && raw[3] == 0 && raw[0] != 0 {
        let mut units: Vec<u16> = Vec::new();
        let mut truncated = true;
        let mut i = 0usize;
        while i + 1 < raw.len() && units.len() < CAP {
            let u = u16::from_le_bytes([raw[i], raw[i + 1]]);
            if u == 0 {
                truncated = false;
                break;
            }
            if u < 0x20 && !matches!(u, 0x09 | 0x0A | 0x0D) {
                return None;
            }
            units.push(u);
            i += 2;
        }
        if units.len() >= 2 && units.contains(&0x25) {
            return Some(FormatLiteral {
                utf16: true,
                text: String::from_utf16_lossy(&units),
                route: route.to_string(),
                truncated,
                rva,
            });
        }
        return None;
    }
    let mut bytes: Vec<u8> = Vec::new();
    let mut truncated = true;
    for &b in raw.iter().take(CAP) {
        if b == 0 {
            truncated = false;
            break;
        }
        if b < 0x20 && !matches!(b, 0x09 | 0x0A | 0x0D) {
            return None;
        }
        bytes.push(b);
    }
    if bytes.len() >= 2 && bytes.contains(&b'%') {
        return Some(FormatLiteral {
            utf16: false,
            // Latin-1 widening: specifiers are ASCII, the rest
            // is census context only.
            text: bytes.iter().map(|&b| b as char).collect(),
            route: route.to_string(),
            truncated,
            rva,
        });
    }
    None
}

/// The format literal materialized by one setup-writer
/// instruction, if any: literal-pool load, adr, add/sub pc.
fn writer_format_literal(
    pe: &PEFile,
    data: &[u8],
    insns: &[TextInsn],
    j: usize,
    is_thumb: bool,
    base_rva: i64,
) -> Option<FormatLiteral> {
    let (off, raw_mne, op_str, _sz) = &insns[j];
    let mne = base_mnemonic(raw_mne);
    let insn_rva = base_rva + *off as i64;
    if mne == "ldr" && op_str.contains("[pc") {
        let (_lit, val_rva) =
            literal_target_rva(pe, data, insn_rva, op_str, is_thumb);
        return format_literal_at_rva(pe, data, val_rva?, "literal-pool");
    }
    if mne == "adr" {
        let imm = parse_imm(op_str)?;
        // Thumb adr: Align(PC,4) + imm, PC = insn + 4.  ARM
        // adr (add/sub pc in this decoder's output is handled
        // below) would be insn + 8 + imm.
        let pc = if is_thumb {
            (insn_rva + 4) & !3
        } else {
            insn_rva + 8
        };
        return format_literal_at_rva(pe, data, pc + imm, "adr");
    }
    if (mne == "add" || mne == "sub") && op_str.contains(", pc") {
        let imm = parse_imm(op_str)?;
        let pc = insn_rva + if is_thumb { 4 } else { 8 };
        let target = if mne == "add" { pc + imm } else { pc - imm };
        return format_literal_at_rva(
            pe,
            data,
            target,
            if mne == "add" { "add-pc" } else { "sub-pc" },
        );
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
        // [pc] with no #imm is a literal at offset 0 (cycle 98);
        // register-offset [pc, rm] is not a literal setup.
        if parse_imm(op_str).is_none() && !op_str.contains("[pc]") {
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


/// Parse a simple load/store operand "rD, [rB, #off]" (or
/// "[rB]") into (register, base register, offset).  Register-
/// offset and writeback forms return None: pair adjacency is
/// only claimed for the plain immediate form.
fn mem_pair_operand(op_str: &str) -> Option<(i64, String, i64)> {
    let (reg_part, mem_part) = op_str.split_once(',')?;
    let reg = reg_num(reg_part.trim())? as i64;
    let mem = mem_part.trim();
    let inner = mem.strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.split(',');
    let base = parts.next()?.trim().to_string();
    if reg_num(&base).is_none() {
        return None;
    }
    let off = match parts.next() {
        None => 0,
        Some(t) => {
            let t = t.trim();
            if !t.starts_with('#') {
                return None;
            }
            parse_imm(t)?
        }
    };
    if parts.next().is_some() {
        return None;
    }
    Some((reg, base, off))
}

/// Register list of an ldm/stm operand, in written order.
fn block_reg_list(op_str: &str) -> Vec<i64> {
    let (Some(a), Some(b)) = (op_str.find('{'), op_str.find('}')) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in op_str[a + 1..b].split(',') {
        let part = part.trim();
        if let Some((x, y)) = part.split_once('-') {
            if let (Some(nx), Some(ny)) = (reg_num(x.trim()), reg_num(y.trim())) {
                out.extend((nx as i64)..=(ny as i64));
                continue;
            }
        }
        if let Some(n) = reg_num(part) {
            out.push(n as i64);
        }
    }
    out
}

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

/// Stack slot offset of a stack-addr setup writer
/// (`add/sub rN, sp, #imm`).  A zero immediate is omitted by
/// the operand formatter (`add rN, sp`), which previously
/// dropped slot 0 from `arg_out_slots` entirely (cycle 107
/// census: 1,028 of 37,041 stack-addr positions).  A
/// register-offset form (`add rN, sp, rX`) has no static slot
/// and returns None.
fn stack_addr_slot(base: &str, op: &str) -> Option<i64> {
    if let Some(imm) = parse_imm(op) {
        return Some(if base == "sub" { -imm } else { imm });
    }
    if op.trim_end().ends_with(", sp") {
        return Some(0);
    }
    None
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
            if let Some(slot) = stack_addr_slot(base, op) {
                cs.arg_out_slots.insert(pos, slot);
            }
        }
        if let Some(lit) =
            writer_format_literal(pe, data, insns, j, is_thumb, base_rva)
        {
            cs.arg_format_literals.insert(pos, lit);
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
    // Argument-pair setup census (see CallSite::arg_pair_setup):
    // scan the setup window for pair materialization shapes at
    // starting positions 0, 1 and 2.
    {
        let mut loads: Vec<(i64, String, i64)> = Vec::new();
        for j in window_lo..idx {
            let m = base_mnemonic(&insns[j].1);
            let op = insns[j].2.as_str();
            if m == "ldr" {
                if let Some(v) = mem_pair_operand(op) {
                    loads.push(v);
                }
            } else if matches!(m, "ldm" | "ldmia" | "ldmfd" | "ldmdb" | "ldmib" | "ldmda") {
                let regs = block_reg_list(op);
                for w in regs.windows(2) {
                    if w[1] == w[0] + 1 && w[0] <= 2 {
                        *cs.arg_pair_setup
                            .entry(w[0])
                            .or_default()
                            .entry("adjacent-load".to_string())
                            .or_insert(0) += 1;
                    }
                }
            } else if m == "mov" {
                // mov rP+1, rP, asr #31 (sign extension into a pair)
                // and mov rP+1, #0 (zero extension, only counted
                // when rP itself is written in the window).
                let parts: Vec<&str> = op.split(',').map(|t| t.trim()).collect();
                if parts.len() >= 2 {
                    if let Some(dst) = reg_num(parts[0]).map(|n| n as i64) {
                        if (1..=3).contains(&dst) {
                            let pos = dst - 1;
                            if parts.len() == 3
                                && reg_num(parts[1]).map(|n| n as i64) == Some(pos)
                                && parts[2] == "asr #0x1f"
                            {
                                *cs.arg_pair_setup
                                    .entry(pos)
                                    .or_default()
                                    .entry("sign-extend".to_string())
                                    .or_insert(0) += 1;
                            } else if parts.len() == 2
                                && parse_imm(parts[1]) == Some(0)
                                && written.contains_key(&pos)
                            {
                                *cs.arg_pair_setup
                                    .entry(pos)
                                    .or_default()
                                    .entry("zero-extend".to_string())
                                    .or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }
        for (r0, b0, o0) in &loads {
            if *r0 > 2 {
                continue;
            }
            if loads
                .iter()
                .any(|(r1, b1, o1)| *r1 == r0 + 1 && b1 == b0 && *o1 == o0 + 4)
            {
                *cs.arg_pair_setup
                    .entry(*r0)
                    .or_default()
                    .entry("adjacent-load".to_string())
                    .or_insert(0) += 1;
            }
        }
    }
    if is_tail {
        return cs;
    }
    let mut pair_window_open = true;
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
                    if v == 0 {
                        cs.retval_zero_test = true;
                    }
                }
            } else if op_str.trim() == "r0, r0" {
                cs.retval_zero_test = true;
            }
        }
        // High-half consumption before r1 is overwritten or
        // a call clobbers it (the loop breaks on bl/blx and
        // on an r0 write; an r1 write ends the pair window
        // via the dest check below).
        if pair_window_open
            && !cs.retval_pair_used
            && ((mnemonic == "str" && op_str.starts_with("r1,"))
                || (mnemonic == "mov"
                    && op_str.split(',').nth(1).map(|t| t.trim()) == Some("r1"))
                || (mnemonic == "cmp" && op_str.starts_with("r1")))
        {
            cs.retval_pair_used = true;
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
        if dest_reg(mnemonic, op_str) == Some("r1") {
            // r1 overwritten: later r1 reads read the new
            // value, so pair evidence ends here.  The rest
            // of the window still runs for the other tags.
            pair_window_open = false;
        }
    }
    // Return-pair shape census (see CallSite fields): a
    // separate pass over the post-call window so the shapes
    // below do not disturb the established retval tags.
    {
        let mut stores: Vec<(i64, String, i64)> = Vec::new();
        let mut mov_lo_to_r2 = false;
        let mut mov_hi_to_r3 = false;
        let mut wrote_r0 = false;
        let mut wrote_r1 = false;
        let mut cmp_hi = false;
        let mut cmp_lo_pred = false;
        for j in (idx + 1)..(idx + 13).min(insns.len()) {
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
            if mnemonic == "bl" || mnemonic == "blx" {
                if mov_lo_to_r2 && mov_hi_to_r3 {
                    cs.retval_pair_forward = Some("explicit".to_string());
                } else if !wrote_r0 && !wrote_r1 {
                    cs.retval_pair_forward = Some("implicit".to_string());
                }
                break;
            }
            if (mnemonic == "bx" || mnemonic == "pop")
                && (op_str.contains("lr") || op_str.contains("pc"))
            {
                break;
            }
            if mnemonic == "str" {
                if let Some(v) = mem_pair_operand(op_str) {
                    if v.0 == 0 || v.0 == 1 {
                        stores.push(v);
                    }
                }
            } else if matches!(
                mnemonic,
                "stm" | "stmia" | "stmfd" | "stmdb" | "stmib" | "stmda" | "push"
            ) {
                let regs = block_reg_list(op_str);
                if regs.windows(2).any(|w| w == [0, 1]) && !wrote_r0 && !wrote_r1 {
                    cs.retval_pair_store_adjacent = true;
                }
            } else if mnemonic == "mov" {
                let parts: Vec<&str> =
                    op_str.split(',').map(|t| t.trim()).collect();
                if parts.len() == 2 && !wrote_r0 && !wrote_r1 {
                    if parts == ["r2", "r0"] {
                        mov_lo_to_r2 = true;
                    }
                    if parts == ["r3", "r1"] {
                        mov_hi_to_r3 = true;
                    }
                }
            } else if matches!(mnemonic, "cmp" | "cmn") {
                // 64-bit compare consumption in either order:
                // unconditional compare on one half followed by
                // a predicated compare on the other half.
                if op_str.starts_with("r1") && !wrote_r1 {
                    cmp_hi = true;
                }
                if op_str.starts_with("r0") && !wrote_r0 {
                    cmp_lo_pred = true;
                }
                if raw_mnemonic.as_str() != mnemonic
                    && ((op_str.starts_with("r0") && cmp_hi)
                        || (op_str.starts_with("r1") && cmp_lo_pred))
                {
                    cs.retval_pair_cmp = true;
                }
            }
            if dest_reg(mnemonic, op_str) == Some("r0") {
                wrote_r0 = true;
            }
            if dest_reg(mnemonic, op_str) == Some("r1") {
                wrote_r1 = true;
            }
            if wrote_r0 && wrote_r1 {
                break;
            }
        }
        if stores.iter().any(|(r0, b0, o0)| {
            *r0 == 0
                && stores
                    .iter()
                    .any(|(r1, b1, o1)| *r1 == 1 && b1 == b0 && *o1 == o0 + 4)
        }) {
            cs.retval_pair_store_adjacent = true;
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

// --- P66 caller allocation size (cycle 107) -----------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum SpMod {
    /// push / stmdb sp! / str lr,[sp,#-4]!: saved-register segment.
    Saved(i64),
    /// sub sp, #imm: locals segment.
    Locals(i64),
    /// Register-amount or mov-to-sp: frame size not static.
    Dynamic,
    /// add sp / pop / ldm sp!: teardown or growth.
    Other,
    /// Conditional sp modification: path-dependent frame.
    Conditional,
}

fn sp_mod(raw_mnemonic: &str, op_str: &str) -> Option<SpMod> {
    let mne = base_mnemonic(raw_mnemonic);
    let conditional = raw_mnemonic != mne && raw_mnemonic != format!("{mne}s");
    let wrap = |m: SpMod| {
        if conditional {
            SpMod::Conditional
        } else {
            m
        }
    };
    match mne {
        "push" => {
            let n = block_reg_list(op_str).len() as i64;
            if n == 0 {
                Some(SpMod::Other)
            } else {
                Some(wrap(SpMod::Saved(4 * n)))
            }
        }
        "stmdb" | "stmfd" if op_str.contains("sp!") => {
            let n = block_reg_list(op_str).len() as i64;
            if n == 0 {
                Some(SpMod::Other)
            } else {
                Some(wrap(SpMod::Saved(4 * n)))
            }
        }
        "str" if op_str.trim() == "lr, [sp, #-4]!" => {
            Some(wrap(SpMod::Saved(4)))
        }
        "sub" if op_str.trim_start().starts_with("sp,") => {
            match parse_imm(op_str) {
                Some(imm) if imm > 0 => Some(wrap(SpMod::Locals(imm))),
                _ => Some(SpMod::Dynamic),
            }
        }
        "add" if op_str.trim_start().starts_with("sp,") => {
            if parse_imm(op_str).is_some() {
                Some(SpMod::Other)
            } else {
                Some(SpMod::Dynamic)
            }
        }
        "mov" if op_str.trim_start().starts_with("sp,") => {
            Some(SpMod::Dynamic)
        }
        "pop" => Some(SpMod::Other),
        "ldm" | "ldmia" | "ldmfd" | "ldmdb" | "ldmib" | "ldmda"
            if op_str.contains("sp!") =>
        {
            Some(SpMod::Other)
        }
        "stm" | "stmia" | "stmib" | "stmda" if op_str.contains("sp!") => {
            Some(SpMod::Other)
        }
        _ => None,
    }
}

/// Analyze the caller frame for one stack-addr argument slot.
/// `insns` is the whole sweep, `call_idx` the call instruction,
/// `sorted_starts` the known function starts (RVA).  Only a
/// static frame -- every sp modification before the call is in
/// the prologue window (first 10 instructions, before any
/// branch or call) -- yields sizes.  A sp modification later in
/// the linear layout may be an epilogue on another path, an
/// alloca, or an outgoing-args adjustment; linear order cannot
/// distinguish them, so it is unreadable, not guessed.
fn analyze_alloc(
    insns: &[TextInsn],
    base_rva: i64,
    call_idx: usize,
    sorted_starts: &[i64],
    slot: i64,
) -> AllocInfo {
    let mut info = AllocInfo {
        class: "unknown-func".to_string(),
        slot,
        ..Default::default()
    };
    let call_rva = base_rva + insns[call_idx].0 as i64;
    let ci = sorted_starts.partition_point(|s| *s <= call_rva);
    if ci == 0 {
        return info;
    }
    let func_start = sorted_starts[ci - 1];
    if call_rva - func_start > 262144 {
        return info;
    }
    let next_start = sorted_starts.get(ci).copied().unwrap_or(i64::MAX);
    // Instruction index range of the containing function.
    let rva_of = |j: usize| base_rva + insns[j].0 as i64;
    let mut lo = call_idx;
    while lo > 0 && rva_of(lo - 1) >= func_start {
        lo -= 1;
    }
    if rva_of(lo) < func_start || rva_of(lo) > call_rva {
        return info;
    }
    let mut hi = call_idx + 1;
    while hi < insns.len() && rva_of(hi) < next_start && hi - lo <= 32768 {
        hi += 1;
    }
    // Collect sp modifications before the call.
    let mut segments: Vec<SpMod> = Vec::new();
    let mut first_branch: Option<usize> = None;
    for j in lo..call_idx {
        let (_off, raw, op, _sz) = &insns[j];
        let mne = base_mnemonic(raw);
        if first_branch.is_none()
            && matches!(mne, "b" | "bl" | "blx" | "bx")
        {
            first_branch = Some(j - lo);
        }
        if let Some(m) = sp_mod(raw, op) {
            let offset = j - lo;
            let in_prologue = offset < 10
                && first_branch.map(|b| offset < b).unwrap_or(true);
            match m {
                SpMod::Dynamic => {
                    info.class = "dynamic".to_string();
                    return info;
                }
                SpMod::Conditional => {
                    info.class = "conditional-prologue".to_string();
                    return info;
                }
                SpMod::Saved(_) | SpMod::Locals(_) if in_prologue => {
                    segments.push(m);
                }
                _ => {
                    info.class = "body-sp-mod".to_string();
                    return info;
                }
            }
        }
    }
    if segments.is_empty() {
        info.class = "no-frame".to_string();
        return info;
    }
    let total: i64 = segments
        .iter()
        .map(|m| match m {
            SpMod::Saved(n) | SpMod::Locals(n) => *n,
            _ => 0,
        })
        .sum();
    info.frame_total = Some(total);
    // Segment ranges as offsets from sp at the call: the first
    // allocated segment is highest.
    let mut prefix = 0i64;
    let mut u_frame = None;
    for m in &segments {
        let (kind_locals, size) = match m {
            SpMod::Saved(n) => (false, *n),
            SpMod::Locals(n) => (true, *n),
            _ => (false, 0),
        };
        let top = total - prefix;
        let bottom = top - size;
        if bottom <= slot && slot < top {
            if kind_locals {
                u_frame = Some(top - slot);
            }
            break;
        }
        prefix += size;
    }
    let Some(u_frame) = u_frame else {
        info.class = "slot-outside-locals".to_string();
        return info;
    };
    // Next higher stack offset whose address is taken anywhere
    // in the function (same static frame on every path).
    let mut u_nextaddr: Option<i64> = None;
    for j in lo..hi {
        let (_off, raw, op, _sz) = &insns[j];
        let mne = base_mnemonic(raw);
        let k = if (mne == "add" || mne == "sub") && op.contains(", sp") {
            // Dest must not be sp itself (that is an sp mod).
            if op.trim_start().starts_with("sp,") {
                None
            } else {
                parse_imm(op).map(|imm| if mne == "sub" { -imm } else { imm })
            }
        } else if mne == "mov" && op.trim_end().ends_with(", sp") {
            Some(0)
        } else {
            None
        };
        if let Some(k) = k {
            if k > slot {
                let d = k - slot;
                u_nextaddr = Some(u_nextaddr.map(|u| u.min(d)).unwrap_or(d));
            }
        }
    }
    info.class = "static".to_string();
    info.u_frame = Some(u_frame);
    info.u_nextaddr = u_nextaddr;
    info.s_candidate = Some(match u_nextaddr {
        Some(u) => u_frame.min(u),
        None => u_frame,
    });
    info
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
            let mut cs = callsite_evidence(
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
            cs.caller_rva = Some(rva);
            // P66 caller allocation size per stack-addr position.
            if !cs.arg_out_slots.is_empty() {
                let slots: Vec<(i64, i64)> =
                    cs.arg_out_slots.iter().map(|(p, s)| (*p, *s)).collect();
                for (pos, slot) in slots {
                    let info = analyze_alloc(
                        &insns,
                        base_rva,
                        idx,
                        &sorted_starts,
                        slot,
                    );
                    cs.arg_alloc.insert(pos, info);
                }
            }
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

/// Split a raw mnemonic into (base op, sets-flags S suffix,
/// condition suffix).  ARM forms are name+S+cond (`movseq`),
/// Thumb forms are name+S (`movs`, `subs`) with conditional
/// branches as `beq`/`bne`.  `base_mnemonic` strips only the
/// condition, so S forms are invisible to the established
/// tracker; this is for the cycle-109 parallel tracker.
fn split_mnemonic(raw: &str) -> (String, bool, Option<String>) {
    const CONDS: [&str; 18] = [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge",
        "lt", "gt", "le", "al", "cs", "cc", "nv",
    ];
    const OPS: [&str; 51] = [
        "b", "bl", "blx", "bx", "mov", "mvn", "ldr", "str", "ldrb", "strb",
        "ldrh", "strh", "ldrsb", "ldrsh", "add", "sub", "adc", "sbc",
        "rsc", "rsb", "and", "orr", "eor", "bic", "cmp", "cmn", "tst",
        "teq", "mul", "mla", "umull", "smull", "lsl", "lsr", "asr", "ror",
        "adr", "ldm", "stm", "ldmia", "ldmfd", "ldmdb", "ldmib", "ldmda",
        "stmia", "stmfd", "stmdb", "stmib", "stmda", "push", "pop",
    ];
    let strip_s = |s: &str| -> Option<(String, bool)> {
        if OPS.contains(&s) {
            Some((s.to_string(), false))
        } else if let Some(b) = s.strip_suffix('s') {
            if OPS.contains(&b)
                && matches!(
                    b,
                    "mov" | "mvn" | "add" | "sub" | "adc" | "sbc" | "rsc"
                        | "rsb" | "and" | "orr" | "eor" | "bic" | "mul"
                        | "mla" | "lsl" | "lsr" | "asr" | "ror"
                )
            {
                Some((b.to_string(), true))
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(v) = strip_s(raw) {
        return (v.0, v.1, None);
    }
    if raw.len() > 2 {
        let (head, cond) = raw.split_at(raw.len() - 2);
        if CONDS.contains(&cond) {
            if let Some(v) = strip_s(head) {
                return (v.0, v.1, Some(cond.to_string()));
            }
        }
    }
    (raw.to_string(), false, None)
}

/// Parse `rA, [rB]`, `rA, [rB, #off]` (no writeback, no
/// register offset, no post-index): (reg, base, offset).
fn mem_operand(op_str: &str) -> Option<(u8, u8, i64)> {
    let (first, rest) = op_str.split_once(',')?;
    let reg = reg_num(first.trim())?;
    let rest = rest.trim();
    if !rest.starts_with('[') || !rest.ends_with(']') || rest.contains('!') {
        return None;
    }
    let inner = &rest[1..rest.len() - 1];
    let mut parts = inner.split(',').map(|t| t.trim());
    let base = reg_num(parts.next()?)?;
    let off = match parts.next() {
        None => 0,
        Some(p) => {
            if parts.next().is_some() {
                return None;
            }
            parse_imm(p)?
        }
    };
    Some((reg, base, off))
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
        // Cycle-109 parallel tracker state (see CallSite
        // retval_zero_test_flag).  alias2: reg -> origin
        // ("direct" | "scopy" | "mem"); mem_slots: stored
        // (base, offset, width) awaiting reload; pending:
        // (kind, from_mem, age) flag test awaiting eq/ne
        // consumption.  This state writes only the new
        // fields; established alias/slots/flow are untouched.
        let mut alias2: HashMap<u8, &'static str> = HashMap::from([(0, "direct")]);
        let mut mem_slots: HashSet<(u8, i64, i64)> = HashSet::new();
        let mut pending: Option<(&'static str, bool, usize)> = None;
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
            // --- cycle-109 parallel tracker (new fields only) ---
            {
                let (op2, s_flag, cond2) = split_mnemonic(raw_mnemonic);
                let eqne =
                    matches!(cond2.as_deref(), Some("eq") | Some("ne"));
                if let Some((kind, from_mem, age)) = pending {
                    if eqne && age <= 6 {
                        match kind {
                            "zero" => {
                                sites[*site_idx].retval_zero_test_flag = true;
                                if from_mem {
                                    sites[*site_idx].retval_zero_test_mem =
                                        true;
                                }
                            }
                            "cmp1" => {
                                sites[*site_idx].retval_cmp1_flag = true
                            }
                            _ => sites[*site_idx].retval_bit0_test = true,
                        }
                        pending = None;
                    } else if cond2.is_some() || age > 6 {
                        pending = None;
                    } else {
                        pending = Some((kind, from_mem, age + 1));
                    }
                }
                let is_call2 = call_at.contains_key(&j)
                    || matches!(op2.as_str(), "bl" | "blx");
                if is_call2 {
                    pending = None;
                    mem_slots.clear();
                    alias2.retain(|r, _| *r >= 4);
                } else {
                    let parts: Vec<&str> =
                        op_str.split(',').map(|t| t.trim()).collect();
                    let mut sets_pending = false;
                    let mut handled: Option<u8> = None;
                    let zero_attr = |sites: &mut [CallSite],
                                     origin: &str| {
                        match origin {
                            "mem" => {
                                sites[*site_idx].retval_zero_test_mem = true
                            }
                            "scopy" => {
                                sites[*site_idx].retval_zero_test_flag = true
                            }
                            _ => {}
                        }
                    };
                    match op2.as_str() {
                        "cmp" | "cmn" => {
                            if let Some(r) =
                                parts.first().and_then(|p| reg_num(p))
                            {
                                if let Some(origin) = alias2.get(&r).copied()
                                {
                                    let imm = parse_imm(op_str);
                                    let v = if op2 == "cmn" {
                                        imm.map(|x| -x)
                                    } else {
                                        imm
                                    };
                                    if v == Some(0) {
                                        zero_attr(sites, origin);
                                    } else if v == Some(1)
                                        && origin != "direct"
                                    {
                                        sites[*site_idx].retval_cmp1_flag =
                                            true;
                                    }
                                }
                            }
                        }
                        "tst" | "teq" => {
                            if parts.len() == 2 {
                                if parts[0] == parts[1] {
                                    if let Some(r) = reg_num(parts[0]) {
                                        if let Some(origin) =
                                            alias2.get(&r).copied()
                                        {
                                            zero_attr(sites, origin);
                                        }
                                    }
                                } else if op2 == "tst"
                                    && parse_imm(parts[1]) == Some(1)
                                {
                                    if let Some(r) = reg_num(parts[0]) {
                                        if let Some(origin) =
                                            alias2.get(&r).copied()
                                        {
                                            pending = Some((
                                                "bit0",
                                                origin == "mem",
                                                0,
                                            ));
                                            sets_pending = true;
                                        }
                                    }
                                }
                            }
                        }
                        "mov" => {
                            if parts.len() == 2 {
                                if let (Some(dst), Some(src)) = (
                                    reg_num(parts[0]),
                                    reg_num(parts[1]),
                                ) {
                                    handled = Some(dst);
                                    match alias2.get(&src).copied() {
                                        Some(origin) => {
                                            if s_flag {
                                                pending = Some((
                                                    "zero",
                                                    origin == "mem",
                                                    0,
                                                ));
                                                sets_pending = true;
                                                alias2.insert(
                                                    dst,
                                                    if origin == "mem" {
                                                        "mem"
                                                    } else {
                                                        "scopy"
                                                    },
                                                );
                                            } else {
                                                alias2.insert(dst, origin);
                                            }
                                        }
                                        None => {
                                            alias2.remove(&dst);
                                        }
                                    }
                                }
                            }
                        }
                        "sub" | "add" => {
                            if parts.len() == 3 {
                                if let (Some(dst), Some(src)) = (
                                    reg_num(parts[0]),
                                    reg_num(parts[1]),
                                ) {
                                    handled = Some(dst);
                                    let imm = parse_imm(parts[2]);
                                    match (
                                        alias2.get(&src).copied(),
                                        imm,
                                    ) {
                                        (Some(origin), Some(0)) => {
                                            if s_flag {
                                                pending = Some((
                                                    "zero",
                                                    origin == "mem",
                                                    0,
                                                ));
                                                sets_pending = true;
                                                alias2.insert(
                                                    dst,
                                                    if origin == "mem" {
                                                        "mem"
                                                    } else {
                                                        "scopy"
                                                    },
                                                );
                                            } else {
                                                alias2.insert(dst, origin);
                                            }
                                        }
                                        (Some(origin), Some(1))
                                            if op2 == "sub" && s_flag =>
                                        {
                                            pending = Some((
                                                "cmp1",
                                                origin == "mem",
                                                0,
                                            ));
                                            sets_pending = true;
                                            alias2.remove(&dst);
                                        }
                                        _ => {
                                            alias2.remove(&dst);
                                        }
                                    }
                                }
                            }
                        }
                        "and" | "orr" | "eor" => {
                            if parts.len() == 3 {
                                if let Some(dst) = reg_num(parts[0]) {
                                    handled = Some(dst);
                                    let src = reg_num(parts[1]);
                                    let origin = src
                                        .and_then(|r| alias2.get(&r).copied());
                                    if parts[1] == parts[2]
                                        && op2 != "eor"
                                        && s_flag
                                    {
                                        if let Some(origin) = origin {
                                            pending = Some((
                                                "zero",
                                                origin == "mem",
                                                0,
                                            ));
                                            sets_pending = true;
                                            alias2.insert(
                                                dst,
                                                if origin == "mem" {
                                                    "mem"
                                                } else {
                                                    "scopy"
                                                },
                                            );
                                        } else {
                                            alias2.remove(&dst);
                                        }
                                    } else if parse_imm(parts[2]) == Some(1)
                                        && origin.is_some()
                                        && op2 != "orr"
                                    {
                                        let kind = if op2 == "and" {
                                            "and1"
                                        } else {
                                            "eor1"
                                        };
                                        if !sites[*site_idx]
                                            .retval_normalize
                                            .iter()
                                            .any(|k| k == kind)
                                        {
                                            sites[*site_idx]
                                                .retval_normalize
                                                .push(kind.to_string());
                                        }
                                        if op2 == "and" && s_flag {
                                            pending = Some((
                                                "bit0",
                                                origin == Some("mem"),
                                                0,
                                            ));
                                            sets_pending = true;
                                        }
                                        alias2.remove(&dst);
                                    } else {
                                        alias2.remove(&dst);
                                    }
                                }
                            }
                        }
                        "rsb" => {
                            if parts.len() == 3 && s_flag {
                                if let Some(src) = reg_num(parts[1]) {
                                    if let Some(origin) =
                                        alias2.get(&src).copied()
                                    {
                                        if parse_imm(parts[2]) == Some(0) {
                                            pending = Some((
                                                "zero",
                                                origin == "mem",
                                                0,
                                            ));
                                            sets_pending = true;
                                        }
                                    }
                                }
                            }
                            if let Some(dst) =
                                parts.first().and_then(|p| reg_num(p))
                            {
                                handled = Some(dst);
                                alias2.remove(&dst);
                            }
                        }
                        "str" | "strb" | "strh" => {
                            let width = match op2.as_str() {
                                "str" => 4,
                                "strh" => 2,
                                _ => 1,
                            };
                            if let Some((src, base, off)) =
                                mem_operand(op_str)
                            {
                                if alias2.contains_key(&base) {
                                    sites[*site_idx].retval_deref_alias =
                                        true;
                                }
                                if alias2.contains_key(&src) {
                                    if !sites[*site_idx]
                                        .retval_store_widths
                                        .contains(&width)
                                    {
                                        sites[*site_idx]
                                            .retval_store_widths
                                            .push(width);
                                    }
                                    // sp width-4 reload is already
                                    // tracked by the established
                                    // tracker; do not re-attribute.
                                    if !(base == 13 && width == 4) {
                                        mem_slots.insert((base, off, width));
                                    }
                                } else {
                                    mem_slots.retain(|(b, o, _)| {
                                        !(*b == base && *o == off)
                                    });
                                }
                            } else if op_str.contains('!') {
                                mem_slots.clear();
                            }
                        }
                        "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" => {
                            let width = match op2.as_str() {
                                "ldr" => 4,
                                "ldrh" | "ldrsh" => 2,
                                _ => 1,
                            };
                            if let Some((dst, base, off)) =
                                mem_operand(op_str)
                            {
                                if alias2.contains_key(&base) {
                                    sites[*site_idx].retval_deref_alias =
                                        true;
                                }
                                handled = Some(dst);
                                if mem_slots.contains(&(base, off, width))
                                {
                                    alias2.insert(dst, "mem");
                                } else {
                                    alias2.remove(&dst);
                                }
                            }
                        }
                        "stm" | "stmia" | "stmfd" | "stmdb" | "stmib"
                        | "stmda" | "push" => {
                            let regs = crate::owncode::parse_reg_list(
                                op_str,
                            );
                            if regs.iter().any(|r| alias2.contains_key(r))
                                && !sites[*site_idx]
                                    .retval_store_widths
                                    .contains(&4)
                            {
                                sites[*site_idx]
                                    .retval_store_widths
                                    .push(4);
                            }
                        }
                        _ => {
                            for r in all_dest_regs(&op2, op_str) {
                                alias2.remove(&r);
                                mem_slots.retain(|(b, _, _)| *b != r);
                            }
                        }
                    }
                    if let Some(dst) = handled {
                        mem_slots.retain(|(b, _, _)| *b != dst);
                    }
                    if (s_flag
                        || matches!(
                            op2.as_str(),
                            "cmp" | "cmn" | "tst" | "teq"
                        ))
                        && !sets_pending
                    {
                        pending = None;
                    }
                    if op2 == "b" && cond2.is_none() {
                        pending = None;
                    }
                }
            }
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
                if alias.is_empty() && slots.is_empty() && alias2.is_empty() && mem_slots.is_empty() {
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
                if alias.is_empty() && slots.is_empty() && alias2.is_empty() && mem_slots.is_empty() {
                    break;
                }
                continue;
            }
            if matches!(mnemonic, "tst" | "teq") {
                let mut parts = op_str.split(',').map(|t| t.trim());
                if let (Some(a), Some(b)) = (parts.next(), parts.next()) {
                    if a == b {
                        if let Some(r) = reg_num(a) {
                            if alias.contains(&r) {
                                sites[*site_idx].retval_zero_test = true;
                            }
                        }
                    }
                }
                continue;
            }
            if matches!(mnemonic, "cmp" | "cmn") {
                let first = op_str.split(',').next().unwrap_or("").trim();
                if let Some(r) = reg_num(first) {
                    if alias.contains(&r) {
                        let imm = parse_imm(op_str);
                        if imm == Some(0) {
                            sites[*site_idx].retval_zero_test = true;
                        }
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
            if alias.is_empty() && slots.is_empty() && alias2.is_empty() && mem_slots.is_empty() {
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

#[cfg(test)]
mod alloc_tests {
    use super::*;

    fn insns(rows: &[(&str, &str)]) -> Vec<TextInsn> {
        rows.iter()
            .enumerate()
            .map(|(i, (m, op))| {
                ((i * 4) as u32, m.to_string(), op.to_string(), 4u8)
            })
            .collect()
    }

    #[test]
    fn static_frame_top_object() {
        // push {r4, lr}; sub sp, #0x20; add r0, sp, #0x10; bl
        // locals segment is [0, 0x20), slot 0x10 -> U_frame 0x10.
        let code = insns(&[
            ("push", "{r4, lr}"),
            ("sub", "sp, sp, #0x20"),
            ("add", "r0, sp, #0x10"),
            ("bl", "#0x1000"),
        ]);
        let info = analyze_alloc(&code, 0, 3, &[0], 0x10);
        assert_eq!(info.class, "static");
        assert_eq!(info.u_frame, Some(0x10));
        assert_eq!(info.u_nextaddr, None);
        assert_eq!(info.s_candidate, Some(0x10));
    }

    #[test]
    fn nextaddr_bounds_object() {
        // Two locals whose addresses are taken: slot 0 and slot
        // 0x10 in a 0x40 locals segment -> candidate 0x10.
        let code = insns(&[
            ("stmdb", "sp!, {r4-r7, lr}"),
            ("sub", "sp, sp, #0x40"),
            ("add", "r0, sp, #0"),
            ("add", "r1, sp, #0x10"),
            ("bl", "#0x1000"),
        ]);
        let info = analyze_alloc(&code, 0, 4, &[0], 0);
        assert_eq!(info.class, "static");
        assert_eq!(info.u_frame, Some(0x40));
        assert_eq!(info.u_nextaddr, Some(0x10));
        assert_eq!(info.s_candidate, Some(0x10));
    }

    #[test]
    fn dynamic_and_body_sp_mod_unreadable() {
        let dyn_code = insns(&[
            ("push", "{r4, lr}"),
            ("sub", "sp, sp, r4"),
            ("add", "r0, sp, #0"),
            ("bl", "#0x1000"),
        ]);
        assert_eq!(
            analyze_alloc(&dyn_code, 0, 3, &[0], 0).class,
            "dynamic"
        );
        // Epilogue-shaped add sp between prologue and call in
        // linear order: unreadable, not guessed.
        let body = insns(&[
            ("push", "{r4, lr}"),
            ("sub", "sp, sp, #0x20"),
            ("cmp", "r0, #0"),
            ("beq", "#0x40"),
            ("add", "sp, sp, #0x20"),
            ("pop", "{r4, pc}"),
            ("add", "r0, sp, #0x10"),
            ("bl", "#0x1000"),
        ]);
        assert_eq!(
            analyze_alloc(&body, 0, 7, &[0], 0x10).class,
            "body-sp-mod"
        );
    }

    #[test]
    fn stack_addr_slot_zero_omitted() {
        assert_eq!(stack_addr_slot("add", "r0, sp"), Some(0));
        assert_eq!(stack_addr_slot("add", "r0, sp, #0x10"), Some(0x10));
        assert_eq!(stack_addr_slot("sub", "r0, sp, #0x10"), Some(-0x10));
        assert_eq!(stack_addr_slot("add", "r0, sp, r1"), None);
    }

    #[test]
    fn slot_in_saved_segment_unreadable() {
        // sub first, then push: saved segment is [0,8), locals
        // above it.  A slot at 0 points into saved registers.
        let code = insns(&[
            ("sub", "sp, sp, #0x20"),
            ("push", "{r4, lr}"),
            ("add", "r0, sp, #0"),
            ("bl", "#0x1000"),
        ]);
        assert_eq!(
            analyze_alloc(&code, 0, 3, &[0], 0).class,
            "slot-outside-locals"
        );
        let info = analyze_alloc(&code, 0, 3, &[0], 0x18);
        assert_eq!(info.class, "static");
        assert_eq!(info.u_frame, Some(0x10));
    }

    #[test]
    fn split_mnemonic_s_and_cond() {
        assert_eq!(split_mnemonic("movs"), ("mov".into(), true, None));
        assert_eq!(
            split_mnemonic("movseq"),
            ("mov".into(), true, Some("eq".into()))
        );
        assert_eq!(
            split_mnemonic("beq"),
            ("b".into(), false, Some("eq".into()))
        );
        assert_eq!(
            split_mnemonic("ldrne"),
            ("ldr".into(), false, Some("ne".into()))
        );
        assert_eq!(split_mnemonic("strb"), ("strb".into(), false, None));
        assert_eq!(split_mnemonic("subs"), ("sub".into(), true, None));
        assert_eq!(split_mnemonic("bl"), ("bl".into(), false, None));
    }

    #[test]
    fn mem_operand_shapes() {
        assert_eq!(mem_operand("r0, [r4, #0x8]"), Some((0, 4, 8)));
        assert_eq!(mem_operand("r0, [r4]"), Some((0, 4, 0)));
        assert_eq!(mem_operand("r0, [sp, #-0x10]"), Some((0, 13, -16)));
        assert_eq!(mem_operand("r0, [r4, #8]!"), None);
        assert_eq!(mem_operand("r0, [r4], #8"), None);
        assert_eq!(mem_operand("r0, [r4, r1]"), None);
    }
}
