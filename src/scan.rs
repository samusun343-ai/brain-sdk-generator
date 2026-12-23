//! Per-function own-code scan: Rust port of
//! `_scan_function_owncode` in `extract/infer_scan.py`.
//!
//! The logic is translated literally over (mnemonic, op_str) text,
//! including its documented corrections (prologue spill saves,
//! APCS clobber, predicated-epilogue frame guard, internal-branch
//! and early-return resume, frame-base/synth-pointer tracking,
//! copy-deref, per-call live/const/origin/store snapshots).
//! Golden: `_owncode_dict` over every function start of the
//! 151-module image.

use crate::arm::{base_mnemonic, disasm_arm};
use crate::opstr::format_operands;
use crate::owncode::{
    all_dest_regs, apcs_total_argc, body_fingerprint, body_fingerprint2, dest_reg, dest_regs,
    dispatcher_code, effective_imm, parse_imm, parse_reg_list, read_regs, reg_num, sp_offset,
    spill_arg_for, width_shape_census, TextInsn,
};
use crate::model::Json;
use crate::pe::PEFile;
use crate::thumb::disasm_thumb;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct OwnCode {
    pub argc_reg: Option<i64>,
    pub argc_stack: i64,
    pub argc: Option<i64>,
    pub is_thunk: bool,
    pub thunk_kind: String,
    pub returns_value: bool,
    pub returns_boolish: bool,
    pub returns_ptr: bool,
    /// Every return point leaves r0 holding the incoming arg0
    /// (never written, copied back, or restored from its spill
    /// slot): the return value is arg0 itself (cycle 98).
    pub returns_arg0: bool,
    pub saw_return: bool,
    pub frame_bytes: i64,
    pub n_insns: usize,
    pub body_hash: Option<String>,
    pub body_n_insns: usize,
    pub body_hash2: Option<String>,
    pub body_n_insns2: usize,
    pub dispatch_code: Option<[i64; 2]>,
    pub arg_deref: Vec<u8>,
    pub arg_deref_subidx: Vec<u8>,
    /// Per-access deref detail "pos:offset:width:rw" for
    /// parameter positions: the field-layout census that
    /// arg_deref alone discards.
    pub arg_deref_detail: Vec<String>,
    /// Channel-X deref detail "pos:kind:width:rw:aux" for the
    /// census blind spots arg_deref_detail discards: indexed
    /// [rn,+-rm{,shift}], post-index [rn],#imm/+-rm, pre-index
    /// writeback [rn,#imm]!, and block ldm/stm transfers.
    /// Record only (cycle 217): no type decision reads this.
    pub arg_deref_x_detail: Vec<String>,
    /// Derived-base deref detail "pos:delta:width:rw:kind"
    /// (cycle 219, record only): accesses through a base
    /// derived from a parameter by pointer arithmetic
    /// (add/sub immediate or register, writeback advance,
    /// spill/store-load propagation).  Delta is the known
    /// cumulative displacement plus bracket offset, or
    /// "var"/"var<scale>" for variable derivation.  Plain
    /// accesses through a non-derived base are not recorded
    /// (arg_deref_detail already has them).  No type
    /// decision reads this.
    pub arg_deref_derived_detail: Vec<String>,
    /// Large-immediate sub derivations excluded as rebasing
    /// suspects, "pos:imm" (cycle 219, record only).
    pub arg_deref_derived_rebase: Vec<String>,
    /// Loop-shape deref detail "pos:width:rw:shape"
    /// (cycle 224, P80 record only): every access through an
    /// argument-origin base (direct/copy/spill/stack/derived,
    /// the cycle-219 attribution) classified by the innermost
    /// back-edge loop interval containing it: term
    /// (terminator-compare loop: a width-1/2 load value is
    /// zero-tested in the interval), fixed (count loop with
    /// an immediate-initialized counter/bound), count (other
    /// count-compare loop), loop (back-edge interval with no
    /// terminator/count evidence), or single (outside any
    /// loop interval).  No type decision reads this.
    pub arg_deref_loop_detail: Vec<String>,
    pub stack_ptr: Vec<i64>,
    /// Parameter positions the body uses as a scalar (shift,
    /// logical op, multiply, or compare against a nonzero
    /// constant), as opposed to dereferencing it.  Register
    /// args are 0..3, stack args 4+slot.
    pub arg_arith: Vec<i64>,
    /// Parameter positions the body calls through (blx/bx on a
    /// register holding the parameter): callback parameters.
    pub arg_call: Vec<i64>,
    /// Parameter positions the body tests against zero
    /// (cmp/cmn/tst #0): the boolean-parameter body pattern.
    pub arg_test0: Vec<i64>,
    /// Scalar-use detail "pos:kind" refining arg_arith: kind is
    /// bool-norm (and/cmp/teq against 1, the boolean
    /// normalization shape), mask, logic, shift, mul,
    /// cmp-nonzero or extend.  A position whose only scalar
    /// use is bool-norm is not flags/count evidence.
    pub arg_arith_detail: Vec<String>,
    /// Zero-test positions from the extended patterns teq #0,
    /// subs rd, rs, #0 and movs rd, rs (flag-setting move of
    /// the parameter): same semantics as arg_test0, recorded
    /// separately so the extension stays measurable.
    pub arg_test0_ext: Vec<i64>,
    /// Parameter positions used with signed semantics
    /// (arithmetic shift, sign extension, signed multiply).
    pub arg_signed: Vec<i64>,
    /// Parameter positions used with unsigned semantics
    /// (logical shift, zero extension, unsigned multiply).
    pub arg_unsigned: Vec<i64>,
    pub stack_sources: Vec<String>,
    pub rbw_regs: Vec<u8>,
    pub is_tailcall_alias: bool,
    pub alias_target_va: Option<i64>,
    /// analyze_module post-field (export key of the alias target);
    /// None until the module-analysis stage fills it.
    pub alias_target_key: Option<String>,
    pub alias_argc: Option<i64>,
    pub alias_target_rva: Option<i64>,
    pub alias_argc_reg: Option<i64>,
    pub alias_argc_stack: Option<i64>,
    pub alias_target_rbw: Option<Vec<u8>>,
    pub alias_returns_value: Option<bool>,
    pub alias_returns_boolish: Option<bool>,
    pub alias_returns_ptr: Option<bool>,
    pub alias_returns_arg0: Option<bool>,
    pub alias_saw_return: Option<bool>,
    pub alias_arg_deref: Option<Vec<u8>>,
    pub alias_stack_ptr: Option<Vec<i64>>,
    pub is_stub: bool,
    pub wrapper_shape: String,
    pub sealed_zero: bool,
    pub live_at_call: Vec<u8>,
    pub indirect_call_live: Vec<u8>,
    pub indirect_call_targets: Vec<(Option<u8>, Option<i64>, bool)>,
    pub indirect_call_target_origins: Vec<String>,
    pub jumpthrough_call_live: Vec<u8>,
    pub call_live: Vec<(Option<i64>, Vec<u8>)>,
    pub call_const_regs: Vec<(Option<i64>, Vec<u8>)>,
    pub call_synth_addr_regs: Vec<(Option<i64>, Vec<u8>)>,
    pub call_arg_origin: Vec<(Option<i64>, Vec<Option<u8>>)>,
    pub call_synth_addr_bases: Vec<(Option<i64>, Vec<(u8, i64)>)>,
    pub call_stack_stores: Vec<(Option<i64>, Vec<(i64, String, Option<i64>)>)>,
    pub tail_b_target_va: Option<i64>,
    pub tail_b_setup_const: Vec<u8>,
    pub tail_b_setup_written: Vec<u8>,
    pub call_targets: Vec<i64>,
    pub unresolved_calls: i64,
    pub sealed_via_callee: bool,
    pub marshal_shape: bool,
    pub spill_addrtake_slots: Vec<u8>,
    pub saw_tailcall: bool,
    /// analyze_module post-fields; empty/None until that stage.
    pub internal_callee: Option<Json>,
    pub jumpthrough_targets: Vec<(i64, String, String)>,
    pub arg_deref_transfer: Vec<u8>,
    /// Deref detail propagated through internal calls by the
    /// transfer fixpoint, same "pos:offset:width:rw" shape as
    /// arg_deref_detail but weaker (one or more hops).
    pub arg_deref_detail_transfer: Vec<String>,
    /// Return-value kind at each return point, finer than
    /// returns_boolish/returns_ptr: const01, bool-condmov,
    /// bool-and1, ptr, field-load, arg-copy, call-result,
    /// const-other, other.
    pub return_kinds_detail: Vec<String>,
    /// "pos:kind" atomic accesses (ldrex/strex/swp/swpb)
    /// through a parameter: the lock/counter parameter shape.
    pub arg_atomic: Vec<String>,
    /// "pos:cond" conditional branches on a compare of a
    /// parameter: signed vs unsigned vs zero test shape.
    pub arg_branch_cond: Vec<String>,
    pub passthrough_argc: Option<i64>,
    pub passthrough_target_rva: Option<i64>,
    pub passthrough_forwarded: Option<Vec<u8>>,
    pub passthrough_consumed: Option<Vec<u8>>,
    pub passthrough_calls: Option<Vec<(i64, Vec<u8>)>>,
    /// Conditionally-present keys in the Python dict: None means
    /// the key is absent, not null.
    pub passthrough_direct: Option<bool>,
    pub passthrough_single_caller: Option<bool>,
    pub passthrough_gapped_direct: Option<bool>,
    pub passthrough_shared_unanimous: Option<bool>,
    pub passthrough_shared_k: Option<i64>,
    pub setup_tailcall: Option<Json>,
    pub returns_field: Option<(i64, i64)>,
    pub returns_count_field: Option<(i64, i64)>,
    /// 64-bit width-shape census detail strings
    /// (owncode::width_shape_census): fp64/fp32/int64/pair
    /// idiom classes present in the body.  Census only; the
    /// width gate requires a caller-side second witness.
    pub width_shape: Vec<String>,
    /// CFG width facts (cfg_width::cfg_width_facts): return-pair
    /// all-paths production and argument-pair idiom provenance.
    pub cfg_width: Vec<String>,
    /// Transfer width facts (cycle 113, P76 record-only):
    /// width shapes of internal callees attributed to this
    /// wrapper under argument-origin identity (argument pairs)
    /// or return passthrough (return pair), as
    /// "{fact}@x{callee_rva:x}h{hops}" strings.  Body idioms
    /// carry a ":via-{argpair,ret,call}" edge class and are
    /// slot-unattributed.  Filled by the analyze_module
    /// transfer-width fixpoint; no type decision reads this.
    pub transfer_width: Vec<String>,
    /// Per-call edge record (cycle 119, record-only), same
    /// order and length as call_arg_origin: "direct" (target
    /// VA in call_arg_origin), "direct-unresolved" (immediate
    /// target outside the image), or
    /// "indirect:{origin}:{slot_va}:{tgt_reg}:{tgt_const}"
    /// with -1 for absent values.  slot_va is the in-image VA
    /// the target register was loaded from through a
    /// pc-literal/constant base (the IAT-slot shape); identity
    /// resolution against the module IAT happens in
    /// analyze_module.  No type decision reads this.
    pub call_edge_record: Vec<String>,
    /// Indirect-transfer attribution facts (cycle 119,
    /// record-only; cycle 121 adds the terminal ordinal):
    /// "{dll}|{key}|{ord}|{terminal_pos}|{pos}|{hops}|{via}"
    /// with ord=-1 for name imports (terminal ordinal then
    /// resolved against the terminal module's export table).
    /// meaning this declaration's argument pos (or "ret" for a
    /// return-passthrough) is forwarded, through direct-thunk /
    /// indirect-IAT edges and internal wrapper chains under
    /// argument-origin identity, to dll!key's argument
    /// terminal_pos (or its return).  Filled by the
    /// analyze_module indirect-transfer fixpoint; the same
    /// (dll, key, ord, terminal_pos, pos) keeps the minimum hop
    /// count so one original evidence is one vote.  No type
    /// decision reads this.
    pub indirect_transfer: Vec<String>,
    /// Per-call resolved edge classes (cycle 119, record-only),
    /// same order and length as call_arg_origin:
    /// "internal", "internal-nogate", "thunk|{dll}|{key}",
    /// "iat|{dll}|{key}", "direct-other", "direct-unresolved",
    /// "indirect|{origin}", "indirect-slotmiss|{origin}".
    /// Filled by analyze_module; no type decision reads this.
    pub call_edge_resolved: Vec<String>,
    /// Per-call origin-null reason census (cycle 232, P85
    /// record-only), same order and length as call_arg_origin:
    /// four comma-joined entries for r0-r3, each either
    /// "origin:{pos}" (existing origin established) or a
    /// "+"-joined flag list explaining the null: "stack:{pos}"
    /// (stack-argument load/copy, pos>=4 unrepresentable in
    /// call_arg_origin), "derived:{pos}:{delta}" (cycle-219
    /// derived-origin map entry, delta integer or "var"),
    /// "x:{pos}" (channel-X writeback-surviving origin),
    /// "const", "synth" (synthesized address), "frame",
    /// "regorig:{kind}", or "unknown" when no flag applies.
    /// Identity flags are suppressed for registers clobbered
    /// by a previous call and not rewritten since.
    /// No type decision reads this.
    pub call_arg_origin_reason: Vec<String>,
    /// Per-call extended argument identity (cycle 232, P85
    /// record-only), same order and length as call_arg_origin:
    /// four comma-joined entries for r0-r3, each "-" or a
    /// "+"-joined list of "{pos}:{delta}" identity entries
    /// (delta integer or "var") from the cycle-219
    /// derived-origin map unified with stack-argument loads
    /// (pos>=4) and channel-X writeback origins.  Superset of
    /// call_arg_origin (existing origin appears as delta 0
    /// unless a derived delta supersedes it); the difference
    /// is the newly established identity.  Suppressed for
    /// call-clobbered registers.  No type decision reads this.
    pub call_arg_origin_ext: Vec<String>,
    /// Deref detail propagated through internal calls under
    /// extended identity (cycle 232, P85 record-only):
    /// "pos:delta:offset:width:rw" with delta the composed
    /// identity displacement (integer or "var"), filled by
    /// the analyze_module parallel fixpoint.  Contains the
    /// existing arg_deref_detail_transfer at delta 0 (modulo
    /// cap) plus accesses visible only through extended
    /// identity.  Veto use only; no type decision reads this.
    pub arg_deref_detail_transfer_ext: Vec<String>,
}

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

fn s32(w: u32) -> i64 {
    w as i32 as i64
}

fn branch_target(pe: &PEFile, rva: i64, op_str: &str) -> Option<i64> {
    let imm = parse_imm(op_str)?;
    if pe.image_base as i64 <= imm && imm < image_end_va(pe) {
        return Some(imm);
    }
    Some(pe.image_base as i64 + rva + 8 + imm)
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
    // "[pc]" with no #imm is offset 0 (cycle 91).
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

/// Python `int(token, 0)` for the immediate shapes capstone prints.
fn parse_int_token(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(rest, 16).ok().map(|v| -v)
    } else if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(rest, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

/// Register name token at the start of `s` (after whitespace):
/// `[a-z]+\d*` or a named register. Returns (name, rest).
fn reg_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let end = s
        .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let name = &s[..end];
    if reg_num(name).is_none() && !name.bytes().next().unwrap().is_ascii_lowercase() {
        return None;
    }
    Some((name, &s[end..]))
}

/// `^\s*(r\d+)\s*,\s*(r\d+)\s*,` -> (dst, src)
fn reg_reg_comma(op: &str) -> Option<(u8, u8)> {
    let (a, rest) = reg_token(op)?;
    if !a.starts_with('r') || reg_num(a).is_none() {
        return None;
    }
    let rest = rest.trim_start().strip_prefix(',')?;
    let (b, rest) = reg_token(rest)?;
    if !b.starts_with('r') || reg_num(b).is_none() {
        return None;
    }
    rest.trim_start().strip_prefix(',')?;
    Some((reg_num(a)?, reg_num(b)?))
}

/// `^\s*(r\d+)\s*,\s*(r\d+)\s*,\s*#` -> (dst, src): the
/// synth-pointer / copy-deref patterns, unlike constant synthesis
/// whose regex stops at the second comma (so a shifted register
/// operand's shift amount is read as the immediate -- bug-compatible
/// with the Python original).
fn reg_reg_hash(op: &str) -> Option<(u8, u8)> {
    let (a, rest) = reg_token(op)?;
    if !a.starts_with('r') || reg_num(a).is_none() {
        return None;
    }
    let rest = rest.trim_start().strip_prefix(',')?;
    let (b, rest) = reg_token(rest)?;
    if !b.starts_with('r') || reg_num(b).is_none() {
        return None;
    }
    let rest = rest.trim_start().strip_prefix(',')?.trim_start();
    if !rest.starts_with('#') {
        return None;
    }
    Some((reg_num(a)?, reg_num(b)?))
}

/// `^\s*(r\d+)\s*,\s*(r\d+)\s*$` -> (dst, src)
fn reg_reg_exact(op: &str) -> Option<(u8, u8)> {
    let (a, rest) = reg_token(op)?;
    if !a.starts_with('r') {
        return None;
    }
    let rest = rest.trim_start().strip_prefix(',')?;
    let (b, rest) = reg_token(rest)?;
    if !b.starts_with('r') || !rest.trim().is_empty() {
        return None;
    }
    Some((reg_num(a)?, reg_num(b)?))
}

/// First `[reg` base in operand text.
fn bracket_base(op: &str) -> Option<u8> {
    let i = op.find('[')?;
    let (name, _) = reg_token(&op[i + 1..])?;
    reg_num(name)
}

/// Immediate offset inside a bracket operand: `[r0, #8]` -> 8,
/// `[r0, #-4]` -> -4, `[r0]` -> None.
fn bracket_offset(op: &str) -> Option<i64> {
    let i = op.find('[')?;
    let rest = &op[i + 1..];
    let j = rest.find('#')?;
    let tail = &rest[j + 1..];
    let (sign, tail) = match tail.strip_prefix('-') {
        Some(t) => (-1i64, t),
        None => (1i64, tail.strip_prefix('+').unwrap_or(tail)),
    };
    let digits: String = tail
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == 'x')
        .collect();
    if digits.is_empty() {
        return None;
    }
    let v = if let Some(hex) = digits.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    Some(sign * v)
}

/// `\[reg\s*,\s*reg\b` two-register memory operand.
fn two_reg_bracket(op: &str) -> bool {
    let i = match op.find('[') {
        Some(i) => i,
        None => return false,
    };
    let rest = &op[i + 1..];
    let (_, rest) = match reg_token(rest) {
        Some(v) => v,
        None => return false,
    };
    let rest = match rest.trim_start().strip_prefix(',') {
        Some(r) => r,
        None => return false,
    };
    match reg_token(rest) {
        Some((name, _)) => reg_num(name).is_some(),
        None => false,
    }
}


/// Channel-X classification of one memory access (cycle 217):
/// (kind, width, rw, aux) for indexed / post-index / pre-index
/// writeback single transfers and block ldm/stm transfers.
/// Plain [rn{,#imm}] accesses return None: arg_deref_detail
/// already records those.  Aux encodes shift/sign/writeback
/// (indexed, post-index register tail), the immediate (post-
/// index immediate tail, prewb), or mode+writeback (block).
fn x_deref_class(mnemonic: &str, op: &str) -> Option<(&'static str, i64, &'static str, String)> {
    if matches!(
        mnemonic,
        "stm" | "stmfd" | "stmia" | "stmdb" | "stmib" | "stmda" | "ldm" | "ldmia" | "ldmfd"
            | "ldmib" | "ldmda" | "ldmdb"
    ) {
        let n = parse_reg_list(op).len() as i64;
        if n == 0 {
            return None;
        }
        let mode = mnemonic.strip_prefix("ldm").or_else(|| mnemonic.strip_prefix("stm"))?;
        let mode = if mode.is_empty() { "ia" } else { mode };
        let wb = op.split('{').next().map(|h| h.contains('!')).unwrap_or(false);
        let rw = if mnemonic.starts_with("stm") { "w" } else { "r" };
        return Some(("block", 4 * n, rw, format!("{mode}{}", if wb { "wb" } else { "" })));
    }
    if !matches!(
        mnemonic,
        "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "str" | "strb" | "strh" | "ldrd" | "strd"
    ) {
        return None;
    }
    let width = match mnemonic {
        "ldrb" | "strb" | "ldrsb" => 1,
        "ldrh" | "strh" | "ldrsh" => 2,
        "ldrd" | "strd" => 8,
        _ => 4,
    };
    let rw = if mnemonic.starts_with("str") { "w" } else { "r" };
    let i = op.find('[')?;
    let j = i + op[i..].find(']')?;
    let inner = &op[i + 1..j];
    let after = op[j + 1..].trim_start();
    let parts: Vec<&str> = inner.split(',').map(|t| t.trim()).collect();
    // Shift phrase of an index register: "lsl #2" -> "lsl2".
    let shift_of = |parts: &[&str]| -> String {
        for t in parts {
            for sh in ["lsl", "lsr", "asr", "ror"] {
                if let Some(rest) = t.strip_prefix(sh) {
                    let amt = rest.trim().trim_start_matches('#');
                    return format!("{sh}{amt}");
                }
            }
            if *t == "rrx" {
                return "rrx".into();
            }
        }
        String::new()
    };
    if let Some(tail) = after.strip_prefix(',') {
        // Post-index: [rn], #imm | [rn], +-rm{, shift}
        let tail = tail.trim();
        if let Some(imm) = tail.strip_prefix('#') {
            return Some(("postidx", width, rw, imm.trim().to_string()));
        }
        let tparts: Vec<&str> = tail.split(',').map(|t| t.trim()).collect();
        let sign = if tparts[0].starts_with('-') { "-" } else { "+" };
        return Some(("postidx", width, rw, format!("idx{sign}{}", shift_of(&tparts[1..]))));
    }
    let wb = after.starts_with('!');
    if parts.len() >= 2 {
        let second = parts[1].trim_start_matches('-');
        if reg_num(second).is_some() {
            let sign = if parts[1].starts_with('-') { "-" } else { "+" };
            return Some((
                "indexed",
                width,
                rw,
                format!("idx{sign}{}{}", shift_of(&parts[2..]), if wb { "wb" } else { "" }),
            ));
        }
        if wb {
            if let Some(imm) = parts[1].strip_prefix('#') {
                return Some(("prewb", width, rw, imm.trim().to_string()));
            }
        }
    } else if wb {
        return Some(("prewb", width, rw, "0".into()));
    }
    None
}

/// `[sp, #imm]!` / `[sp], #imm` at end of op_str -> imm.
fn sp_writeback_imm(op: &str) -> Option<i64> {
    let t = op.trim_end();
    for pat in ["[sp, #", "[sp], #"] {
        if let Some(i) = t.rfind(pat) {
            let tail = &t[i + pat.len()..];
            let (num, suffix) = if pat.ends_with(", #") {
                match tail.strip_suffix("]!") {
                    Some(n) => (n, true),
                    None => continue,
                }
            } else {
                (tail, true)
            };
            if suffix {
                if let Some(v) = parse_int_token(num) {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// `str src, [sp{, #imm}]` outgoing-store shape -> (src, imm).
fn str_sp_store(op: &str) -> Option<(u8, i64)> {
    let (src, rest) = reg_token(op)?;
    let src = reg_num(src)?;
    let rest = rest.trim_start().strip_prefix(',')?.trim_start();
    let rest = rest.strip_prefix("[sp")?;
    let (imm, rest) = if let Some(r) = rest.trim_start().strip_prefix(", #") {
        let end = r.find(']')?;
        (parse_int_token(&r[..end])?, &r[end..])
    } else {
        (0, rest)
    };
    let rest = rest.trim_start().strip_prefix(']')?;
    let rest = rest.trim();
    if rest.is_empty() {
        return Some((src, imm));
    }
    // post-indexed immediate tail `, #imm`
    let tail = rest.strip_prefix(", #")?;
    parse_int_token(tail)?;
    Some((src, imm))
}

/// V2 frame-base load bracket: `[reg{, #imm}]` -> (reg, off).
fn bracket_reg_imm(op: &str) -> Option<(u8, i64)> {
    let i = op.find('[')?;
    let (name, rest) = reg_token(&op[i + 1..])?;
    let reg = reg_num(name)?;
    let rest = rest.trim_start();
    if let Some(r) = rest.strip_prefix(", #") {
        let end = r.find(']')?;
        // the regex requires `]` right after the immediate
        let num = r[..end].trim();
        if num.contains(char::is_whitespace) {
            return None;
        }
        return Some((reg, parse_int_token(num)?));
    }
    if rest.starts_with(']') {
        return Some((reg, 0));
    }
    None
}

fn sp_reg_operand(op_str: &str) -> Option<u8> {
    // `sp, sp, (r\d+|ip|sl|sb|fp|lr)\s*$`
    let rest = op_str.strip_prefix("sp, sp, ")?;
    let name = rest.trim();
    if name.contains(|c: char| c.is_whitespace() || c == ',') {
        return None;
    }
    reg_num(name)
}

/// Derived-base origin state (cycle 219): displacement of a
/// register value from the parameter it derives from.
#[derive(Clone, PartialEq, Debug)]
enum DerivedDelta {
    Known(i64),
    /// Variable displacement; scale when discriminable
    /// (signed multiplier of the index register).
    Var(Option<i64>),
}

/// (pos, delta, derived): derived means the value passed
/// through pointer arithmetic or a writeback advance, as
/// opposed to a plain copy / spill / stack load.
type DerivedEntry = (i64, DerivedDelta, bool);
type DerivedMap = HashMap<u8, Vec<DerivedEntry>>;
type DerivedSlots = HashMap<i64, Vec<DerivedEntry>>;

fn merge_derived_entries(entries: Vec<DerivedEntry>) -> Vec<DerivedEntry> {
    let mut out: Vec<DerivedEntry> = Vec::new();
    for (pos, delta, derived) in entries {
        if let Some(e) = out.iter_mut().find(|e| e.0 == pos) {
            if e.1 != delta {
                e.1 = DerivedDelta::Var(None);
            }
            e.2 = e.2 || derived;
        } else {
            out.push((pos, delta, derived));
        }
    }
    out.sort_by_key(|e| e.0);
    out
}

fn derived_add_imm(entries: &[DerivedEntry], imm: i64) -> Vec<DerivedEntry> {
    entries
        .iter()
        .map(|(pos, delta, _)| {
            let d = match delta {
                DerivedDelta::Known(v) => DerivedDelta::Known(v + imm),
                DerivedDelta::Var(s) if imm == 0 => DerivedDelta::Var(*s),
                DerivedDelta::Var(_) => DerivedDelta::Var(None),
            };
            (*pos, d, true)
        })
        .collect()
}

fn derived_add_var(entries: &[DerivedEntry], scale: Option<i64>) -> Vec<DerivedEntry> {
    entries
        .iter()
        .map(|(pos, delta, _)| {
            let d = match delta {
                DerivedDelta::Known(0) => DerivedDelta::Var(scale),
                _ => DerivedDelta::Var(None),
            };
            (*pos, d, true)
        })
        .collect()
}

fn format_derived_delta(delta: &DerivedDelta) -> String {
    match delta {
        DerivedDelta::Known(v) => v.to_string(),
        DerivedDelta::Var(None) => "var".into(),
        DerivedDelta::Var(Some(s)) => format!("var{s}"),
    }
}

/// Intersection join of derived entry lists across paths:
/// a position survives only if present on every path, and
/// disagreeing deltas widen to var.
fn join_derived_entries(paths: &[Vec<DerivedEntry>]) -> Vec<DerivedEntry> {
    if paths.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (pos, delta, derived) in &paths[0] {
        let mut delta = delta.clone();
        let mut derived = *derived;
        let mut present = true;
        for p in &paths[1..] {
            match p.iter().find(|e| e.0 == *pos) {
                Some(e) => {
                    if e.1 != delta {
                        delta = DerivedDelta::Var(None);
                    }
                    derived = derived || e.2;
                }
                None => {
                    present = false;
                    break;
                }
            }
        }
        if present {
            out.push((*pos, delta, derived));
        }
    }
    merge_derived_entries(out)
}

fn join_derived_map(paths: &[DerivedMap]) -> DerivedMap {
    let mut out = DerivedMap::new();
    if paths.is_empty() {
        return out;
    }
    for reg in paths[0].keys() {
        let lists: Vec<Vec<DerivedEntry>> = paths
            .iter()
            .map(|p| p.get(reg).cloned().unwrap_or_default())
            .collect();
        let joined = join_derived_entries(&lists);
        if !joined.is_empty() {
            out.insert(*reg, joined);
        }
    }
    out
}

fn join_derived_slots(paths: &[DerivedSlots]) -> DerivedSlots {
    let mut out = DerivedSlots::new();
    if paths.is_empty() {
        return out;
    }
    for coord in paths[0].keys() {
        let lists: Vec<Vec<DerivedEntry>> = paths
            .iter()
            .map(|p| p.get(coord).cloned().unwrap_or_default())
            .collect();
        let joined = join_derived_entries(&lists);
        if !joined.is_empty() {
            out.insert(*coord, joined);
        }
    }
    out
}

/// Origin entries for a register: the derived map when it
/// tracks the register, otherwise the existing attribution
/// (direct unwritten r0-3, stack/spill load, copy) at
/// delta 0, not derived.
#[allow(clippy::too_many_arguments)]
fn derived_origin_entries(
    reg: u8,
    written_before: &HashSet<u8>,
    derived_origin: &DerivedMap,
    stack_loaded: &HashMap<u8, i64>,
    spill_loaded: &HashMap<u8, u8>,
    copy_of: &HashMap<u8, u8>,
) -> Vec<DerivedEntry> {
    if let Some(entries) = derived_origin.get(&reg) {
        return entries.clone();
    }
    let mut entries = Vec::new();
    if !written_before.contains(&reg) && reg <= 3 {
        entries.push((reg as i64, DerivedDelta::Known(0), false));
    }
    if let Some(v) = stack_loaded.get(&reg) {
        entries.push((4 + *v, DerivedDelta::Known(0), false));
    }
    if let Some(v) = spill_loaded.get(&reg) {
        entries.push((*v as i64, DerivedDelta::Known(0), false));
    }
    if let Some(v) = copy_of.get(&reg) {
        entries.push((*v as i64, DerivedDelta::Known(0), false));
    }
    merge_derived_entries(entries)
}

/// Stack-slot coordinate (entry-relative) of a plain
/// `[sp/fp/r7/frame-base{, #imm}]` operand, matching the
/// incoming-coordinate convention of spill/stack loads.
fn derived_slot_coord(
    op: &str,
    sp_delta_before: i64,
    fp_base: Option<i64>,
    r7fp_base: Option<i64>,
    frame_base: &HashMap<u8, i64>,
) -> Option<i64> {
    let (breg, off) = bracket_reg_imm(op)?;
    match breg {
        13 => Some(off - sp_delta_before),
        11 => fp_base.map(|fb| fb + off),
        7 => r7fp_base.map(|rb| rb + off),
        _ => frame_base.get(&breg).map(|fb| fb + off),
    }
}

/// Loop-shape classification per instruction (cycle 224,
/// P80 record only).  A loop interval is [target, branch]
/// for a back-edge branch (b/b<cond>, not bl/blx/bx) whose
/// target lies inside the function at or before the branch.
/// Each instruction takes the shape of the smallest interval
/// containing it, or "single" outside every interval.
/// Interval shapes, in precedence order: "term" when a
/// width-1/2 load destination is zero-tested later in the
/// interval, "fixed" when count evidence exists and the
/// counter or bound register was last assigned an immediate
/// before the interval, "count" for other count evidence
/// (nonzero-immediate or register compare, flag-setting
/// counter step), else "loop".
fn loop_shape_of_insns(
    pe: &PEFile,
    start: i64,
    insns: &[TextInsn],
) -> Vec<&'static str> {
    let mut va_to_idx: HashMap<i64, usize> = HashMap::new();
    for (i, (off, _m, _s, _z)) in insns.iter().enumerate() {
        va_to_idx
            .entry(pe.image_base as i64 + start + *off as i64)
            .or_insert(i);
    }
    let first_reg = |op: &str| -> Option<u8> {
        reg_token(op).and_then(|(n, _)| reg_num(n))
    };
    fn tokens<'a>(op: &'a str) -> Vec<&'a str> {
        op.split(',').map(|t| t.trim()).collect()
    }
    // Last assignment before `lo` writes `reg` with an
    // immediate move.
    let imm_init = |reg: u8, lo: usize| -> bool {
        for (_off, raw, op, _z) in insns[..lo].iter().rev() {
            let m = base_mnemonic(raw);
            if dest_regs(m, op).contains(&reg)
                || all_dest_regs(m, op).contains(&reg)
            {
                return matches!(m, "mov" | "movw")
                    && first_reg(op) == Some(reg)
                    && op.contains('#');
            }
        }
        false
    };
    let classify = |lo: usize, hi: usize| -> &'static str {
        // Terminator evidence: width-1/2 load dest zero-tested
        // later in the interval.
        let mut load_dests: Vec<(usize, u8)> = Vec::new();
        for i in lo..=hi {
            let m = base_mnemonic(&insns[i].1);
            if matches!(m, "ldrb" | "ldrh" | "ldrsb" | "ldrsh") {
                if let Some(d) = first_reg(&insns[i].2) {
                    load_dests.push((i, d));
                }
            }
        }
        for (li, rd) in &load_dests {
            for i in (*li + 1)..=hi {
                let raw = insns[i].1.as_str();
                let m = base_mnemonic(raw);
                let op = insns[i].2.as_str();
                let zero_test = match m {
                    "cmp" | "teq" => {
                        first_reg(op) == Some(*rd)
                            && parse_imm(op) == Some(0)
                    }
                    "tst" => {
                        let t = tokens(op);
                        t.len() == 2
                            && reg_num(t[0]) == Some(*rd)
                            && reg_num(t[1]) == Some(*rd)
                    }
                    "movs" => reg_reg_exact(op) == Some((*rd, *rd)),
                    "subs" => {
                        let t = tokens(op);
                        t.len() >= 2
                            && reg_num(t[0]) == Some(*rd)
                            && reg_num(t[1]) == Some(*rd)
                            && parse_imm(op) == Some(0)
                    }
                    _ => false,
                };
                if zero_test {
                    return "term";
                }
            }
        }
        // Count evidence: (counter, bound register if any,
        // immediate bound, flag-setting step).  A loop is
        // "fixed" only when both the counter start and the
        // bound are immediate-known: a step-to-zero counter
        // initialized with an immediate, an immediate-bound
        // compare with an immediate-initialized counter, or
        // a register-bound compare with both initialized.
        // for (i = 0; i < n; i++) is count, not fixed.
        let mut evidence: Vec<(u8, Option<u8>, bool, bool)> =
            Vec::new();
        for i in lo..=hi {
            let raw = insns[i].1.as_str();
            let m = base_mnemonic(raw);
            let op = insns[i].2.as_str();
            match m {
                "cmp" => {
                    if let Some(rn) = first_reg(op) {
                        if let Some(imm) = parse_imm(op) {
                            if imm != 0 {
                                evidence.push((rn, None, true, false));
                            }
                        } else {
                            let t = tokens(op);
                            if t.len() == 2 {
                                if let Some(rm) = reg_num(t[1]) {
                                    if rm != rn {
                                        evidence
                                            .push((rn, Some(rm), false, false));
                                    }
                                }
                            }
                        }
                    }
                }
                "subs" | "adds" => {
                    let t = tokens(op);
                    if t.len() >= 2 {
                        if let (Some(rd), Some(rn)) =
                            (reg_num(t[0]), reg_num(t[1]))
                        {
                            if rd == rn
                                && parse_imm(op)
                                    .map(|v| v != 0)
                                    .unwrap_or(false)
                            {
                                evidence.push((rd, None, false, true));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if evidence.is_empty() {
            return "loop";
        }
        let fixed = evidence.iter().any(
            |(counter, bound, imm_bound, step)| {
                imm_init(*counter, lo)
                    && (*step
                        || *imm_bound
                        || bound
                            .map(|b| imm_init(b, lo))
                            .unwrap_or(false))
            },
        );
        if fixed {
            "fixed"
        } else {
            "count"
        }
    };
    let mut intervals: Vec<(usize, usize, &'static str)> = Vec::new();
    for (i, (off, raw, op, _z)) in insns.iter().enumerate() {
        if base_mnemonic(raw) != "b" {
            continue;
        }
        let tgt = match branch_target(pe, start + *off as i64, op) {
            Some(t) => t,
            None => continue,
        };
        if let Some(&lo) = va_to_idx.get(&tgt) {
            if lo <= i {
                intervals.push((lo, i, classify(lo, i)));
            }
        }
    }
    // Largest interval first; the innermost (smallest)
    // containing interval wins.
    intervals.sort_by(|a, b| {
        (b.1 - b.0).cmp(&(a.1 - a.0)).then(a.0.cmp(&b.0))
    });
    let mut shapes = vec!["single"; insns.len()];
    for (lo, hi, shape) in intervals {
        for s in shapes.iter_mut().take(hi + 1).skip(lo) {
            *s = shape;
        }
    }
    shapes
}

#[derive(Clone, Default)]
struct Snap {
    /// Return-value kind of r0 at the branch (see
    /// r0_last_kind).  Carried so the value-domain claim
    /// (returns_boolish / returns_ptr) is path-sensitive at
    /// joins instead of last-write-wins on the linear scan.
    r0_kind: &'static str,
    sp_delta: i64,
    written: HashSet<u8>,
    known_const: HashMap<u8, i64>,
    spill_loaded: HashMap<u8, u8>,
    stack_loaded: HashMap<u8, i64>,
    written_all: HashSet<u8>,
    copy_of: HashMap<u8, u8>,
    synth_ptr_regs: HashSet<u8>,
    frame_base: HashMap<u8, i64>,
    stores_len: usize,
    synth_ptr_base: HashMap<u8, i64>,
    copy_sub: HashSet<u8>,
    derived_origin: DerivedMap,
    derived_slots: DerivedSlots,
    /// Registers clobbered by a call and not rewritten since
    /// (cycle 232): stack/spill/x identity maps are not
    /// cleared by the existing call handling, so extended
    /// identity must suppress them for these registers.
    ext_clobbered: HashSet<u8>,
}

/// Join two r0 return kinds at a control-flow merge.  Equal
/// kinds keep; mixes inside the boolean-valued set
/// {const01, bool-condmov, bool-and1} keep a boolean-valued
/// representative; anything else widens to "other".
fn join_r0_kind(a: &'static str, b: &'static str) -> &'static str {
    if a == b {
        return a;
    }
    let bool_valued = |k: &str| matches!(k, "const01" | "bool-condmov" | "bool-and1");
    if bool_valued(a) && bool_valued(b) {
        if a == "bool-and1" || b == "bool-and1" {
            return "bool-and1";
        }
        return "bool-condmov";
    }
    "other"
}

pub fn scan_function_owncode(
    pe: &PEFile,
    data: &[u8],
    start_rva: u32,
    end_rva: u32,
    is_thumb: bool,
) -> OwnCode {
    let mut oc = OwnCode {
        wrapper_shape: "none".into(),
        ..Default::default()
    };
    let start = (start_rva & !1) as i64;
    let off = match pe.rva_to_offset(start as u32) {
        Some(o) => o,
        None => return oc,
    };
    let size = (end_rva as i64 - start).min(8192);
    if size <= 0 {
        return oc;
    }
    let code = if off >= data.len() {
        &[][..]
    } else {
        &data[off..(off + size as usize).min(data.len())]
    };
    let base_va = pe.image_base.wrapping_add(start as u32);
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
    oc.n_insns = insns.len();
    let (h, n) = body_fingerprint(&insns);
    oc.body_hash = h;
    oc.body_n_insns = n;
    let (h2, n2) = body_fingerprint2(&insns);
    oc.body_hash2 = h2;
    oc.body_n_insns2 = n2;
    oc.dispatch_code = dispatcher_code(&insns);
    if insns.is_empty() {
        return oc;
    }
    // Thunk head check.
    let head = &insns[..insns.len().min(6)];
    let mut bx_idx = None;
    for (i, (_o, m, s, _z)) in head.iter().enumerate() {
        if base_mnemonic(m) == "bx" && s.trim() != "lr" {
            bx_idx = Some(i);
            break;
        }
    }
    if let Some(bx_idx) = bx_idx {
        if bx_idx <= 4 {
            let prior = &head[..bx_idx];
            if prior
                .iter()
                .any(|(_o, m, s, _z)| base_mnemonic(m) == "ldr" && s.contains("[pc"))
                && prior.iter().all(|(_o, m, s, _z)| {
                    matches!(
                        base_mnemonic(m),
                        "str" | "push" | "stmfd" | "stmdb" | "ldr" | "mov"
                    ) && !(m == "mov" && !s.contains("lr, pc"))
                })
                && !prior
                    .iter()
                    .any(|(_o, m, _s, _z)| matches!(base_mnemonic(m), "bl" | "blx"))
            {
                oc.is_thunk = true;
                oc.wrapper_shape = "thunk".into();
                for (rva_off, m, op, _z) in prior {
                    if base_mnemonic(m) == "ldr" && op.contains("[pc") {
                        let (_lit, val_rva) =
                            literal_target_rva(pe, data, start + *rva_off as i64, op, is_thumb);
                        oc.thunk_kind = match val_rva {
                            Some(v) if (0..0x1000000).contains(&v) => "iat".into(),
                            _ => "kernel".into(),
                        };
                        break;
                    }
                }
                return oc;
            }
        }
    }
    if !head.is_empty()
        && base_mnemonic(&head[0].1) == "ldr"
        && head[0].2.starts_with("pc,")
    {
        oc.is_thunk = true;
        oc.thunk_kind = "iat".into();
        oc.wrapper_shape = "thunk".into();
        return oc;
    }
    if base_mnemonic(&insns[0].1) == "b" && insns[0].1 == "b" {
        let tgt = branch_target(pe, start, &insns[0].2);
        if let Some(tgt) = tgt {
            if !(pe.image_base as i64 + start <= tgt
                && tgt < pe.image_base as i64 + end_rva as i64)
            {
                oc.is_tailcall_alias = true;
                oc.alias_target_va = Some(tgt);
                oc.wrapper_shape = "tailcall-alias".into();
                return oc;
            }
        }
    }
    oc.width_shape = width_shape_census(&insns);
    // CFG width facts only where the idiom census already
    // sees a width shape: bounds cost/memory on the full
    // population (analyze is near the VM memory limit) and
    // the gate needs a second witness anyway.
    if !oc.width_shape.is_empty() {
        oc.cfg_width =
            crate::cfg_width::cfg_width_facts(&decoded, is_thumb);
    }
    scan_body(pe, data, start, end_rva as i64, is_thumb, &insns, &mut oc);
    oc
}

#[allow(clippy::too_many_arguments)]
fn scan_body(
    pe: &PEFile,
    data: &[u8],
    start: i64,
    end_rva: i64,
    is_thumb: bool,
    insns: &[TextInsn],
    oc: &mut OwnCode,
) {
    let mut sp_delta: i64 = 0;
    let mut written: HashSet<u8> = HashSet::new();
    let mut written_all: HashSet<u8> = HashSet::new();
    let mut read_before_write: BTreeSet<u8> = BTreeSet::new();
    let mut max_stack_arg: i64 = -1;
    let mut live_at_call: BTreeSet<u8> = BTreeSet::new();
    let mut indirect_call_live: BTreeSet<u8> = BTreeSet::new();
    let mut indirect_call_targets: Vec<(Option<u8>, Option<i64>, bool)> = Vec::new();
    let mut indirect_call_target_origins: Vec<String> = Vec::new();
    let mut call_live: Vec<(Option<i64>, Vec<u8>)> = Vec::new();
    let mut call_targets: Vec<i64> = Vec::new();
    let mut call_const_regs: Vec<(Option<i64>, Vec<u8>)> = Vec::new();
    let mut call_synth_addr_regs: Vec<(Option<i64>, Vec<u8>)> = Vec::new();
    let mut call_arg_origin: Vec<(Option<i64>, Vec<Option<u8>>)> = Vec::new();
    let mut call_edge_record: Vec<String> = Vec::new();
    let mut call_arg_origin_reason: Vec<String> = Vec::new();
    let mut call_arg_origin_ext: Vec<String> = Vec::new();
    let mut call_synth_addr_bases: Vec<(Option<i64>, Vec<(u8, i64)>)> = Vec::new();
    let mut call_stack_stores: Vec<(Option<i64>, Vec<(i64, String, Option<i64>)>)> = Vec::new();
    let mut synth_ptr_base: HashMap<u8, i64> = HashMap::new();
    let mut synth_ptr_regs: HashSet<u8> = HashSet::new();
    let mut stack_stores_raw: Vec<(i64, i64, String, Option<i64>)> = Vec::new();
    let mut tail_b_target_va: Option<i64> = None;
    let mut tail_b_setup_const: Vec<u8> = Vec::new();
    let mut tail_b_setup_written: Vec<u8> = Vec::new();
    let mut unresolved_calls: i64 = 0;
    let mut scanned: usize = 0;
    let mut marshal_shape = false;
    let mut spill_addrtake_slots: BTreeSet<u8> = BTreeSet::new();
    let mut saw_tailcall = false;
    let mut known_const: HashMap<u8, i64> = HashMap::new();
    let mut reg_origin: HashMap<u8, String> = HashMap::new();
    // Cycle 119 record-only: register -> in-image VA it was
    // loaded from through a constant base (IAT-slot shape).
    let mut reg_iat_slot: HashMap<u8, i64> = HashMap::new();
    let mut spill_slots: HashMap<i64, u8> = HashMap::new();
    let mut spill_insn_idx: Option<usize> = None;
    let mut fp_base: Option<i64> = None;
    let mut r7fp_base: Option<i64> = None;
    let mut frame_base: HashMap<u8, i64> = HashMap::new();
    let mut stack_sources: BTreeSet<String> = BTreeSet::new();
    // r0 starts as incoming arg0 until written (cycle 98).
    let mut r0_last_kind = "arg0";
    let mut r0_written_any = false;
    let mut return_kinds: Vec<&str> = Vec::new();
    let mut arg_deref: BTreeSet<u8> = BTreeSet::new();
    let mut arg_deref_subidx: BTreeSet<u8> = BTreeSet::new();
    let mut arg_deref_detail: BTreeSet<String> = BTreeSet::new();
    let mut arg_deref_x_detail: BTreeSet<String> = BTreeSet::new();
    // Channel-X base origin surviving writeback: a post-index /
    // prewb / block-wb base is still the same argument pointer
    // (advanced), but the generic origin maps clear it as a
    // destination.  x_origin keeps reg -> positions for later
    // accesses and mov/add/sub derivations of that base.
    let mut x_origin: HashMap<u8, Vec<i64>> = HashMap::new();
    // Derived-base origin (cycle 219, record only): parallel
    // to the existing origin maps, which are not modified.
    let mut derived_origin: DerivedMap = HashMap::new();
    let mut derived_slots: DerivedSlots = HashMap::new();
    let mut ext_clobbered: HashSet<u8> = HashSet::new();
    let mut arg_deref_derived_detail: BTreeSet<String> = BTreeSet::new();
    let mut arg_deref_derived_rebase: BTreeSet<String> = BTreeSet::new();
    // Loop-shape detail (cycle 224, P80 record only):
    // innermost back-edge interval shape per instruction.
    let loop_shapes = loop_shape_of_insns(pe, start, insns);
    let mut arg_deref_loop_detail: BTreeSet<String> = BTreeSet::new();
    let mut return_kinds_detail: Vec<String> = Vec::new();
    let mut arg_atomic: BTreeSet<String> = BTreeSet::new();
    let mut arg_branch_cond: BTreeSet<String> = BTreeSet::new();
    let mut last_cmp_pos: Option<i64> = None;
    let mut stack_ptr: BTreeSet<i64> = BTreeSet::new();
    let mut arg_arith: BTreeSet<i64> = BTreeSet::new();
    let mut arg_call: BTreeSet<i64> = BTreeSet::new();
    let mut arg_test0: BTreeSet<i64> = BTreeSet::new();
    let mut arg_arith_detail: BTreeSet<String> = BTreeSet::new();
    let mut arg_test0_ext: BTreeSet<i64> = BTreeSet::new();
    let mut arg_signed: BTreeSet<i64> = BTreeSet::new();
    let mut arg_unsigned: BTreeSet<i64> = BTreeSet::new();
    let mut stack_loaded: HashMap<u8, i64> = HashMap::new();
    let mut spill_loaded: HashMap<u8, u8> = HashMap::new();
    let mut copy_of: HashMap<u8, u8> = HashMap::new();
    let mut copy_sub: HashSet<u8> = HashSet::new();
    let mut prev_raw_mnemonic: Option<String> = None;
    let mut prev_op_str: Option<String> = None;
    let insn_vas: HashSet<i64> = insns
        .iter()
        .map(|(o, _m, _s, _z)| pe.image_base as i64 + start + *o as i64)
        .collect();
    let mut cond_targets: HashSet<i64> = HashSet::new();
    let mut resume_snap: Option<Snap> = None;
    let mut branch_snaps: HashMap<i64, Vec<Snap>> = HashMap::new();

    'outer: for idx in 0..insns.len() {
        let (rva_off, raw_mnemonic, op_str, _sz) = &insns[idx];
        let rva_off = *rva_off as i64;
        let raw_mnemonic: &str = raw_mnemonic;
        let op_str: &str = op_str;
        let mnemonic = base_mnemonic(raw_mnemonic);
        if mnemonic != ".byte" && mnemonic != "data" {
            scanned += 1;
        }
        let rva = start + rva_off;
        // Conditional-branch-target join.
        let va_here = pe.image_base as i64 + rva;
        if idx > 0 {
            if let Some(snaps) = branch_snaps.get(&va_here).cloned() {
                let mut prev = None;
                for j in (0..idx).rev() {
                    let bm = base_mnemonic(&insns[j].1);
                    if bm != ".byte" && bm != "data" {
                        prev = Some(&insns[j]);
                        break;
                    }
                }
                let mut away = false;
                if let Some(prev) = prev {
                    let (praw, pop) = (prev.1.as_str(), prev.2.as_str());
                    let pm = base_mnemonic(praw);
                    if praw == "b" && pm == "b" {
                        let ptgt = branch_target(pe, start + prev.0 as i64, pop);
                        if let Some(ptgt) = ptgt {
                            if ptgt != va_here {
                                away = true;
                            }
                        }
                    } else if praw == pm && pm == "bx" && pop.trim() == "lr" {
                        away = true;
                    } else if praw == pm
                        && matches!(pm, "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda" | "ldmdb")
                        && parse_reg_list(pop).contains(&15)
                    {
                        away = true;
                    } else if praw == pm && pm == "mov" && pop.trim() == "pc, lr" {
                        away = true;
                    }
                }
                if away {
                    fn join_set<T: Clone + Eq + std::hash::Hash>(
                        snaps: &[Snap],
                        f: impl Fn(&Snap) -> &HashSet<T>,
                    ) -> HashSet<T> {
                        let mut s = f(&snaps[0]).clone();
                        for t in &snaps[1..] {
                            s.retain(|x| f(t).contains(x));
                        }
                        s
                    }
                    fn join_map<K: Clone + Eq + std::hash::Hash, V: Clone + PartialEq>(
                        snaps: &[Snap],
                        f: impl Fn(&Snap) -> &HashMap<K, V>,
                    ) -> HashMap<K, V> {
                        let mut m = f(&snaps[0]).clone();
                        for t in &snaps[1..] {
                            m.retain(|k, v| f(t).get(k) == Some(v));
                        }
                        m
                    }
                    written = join_set(&snaps, |s| &s.written);
                    known_const = join_map(&snaps, |s| &s.known_const);
                    spill_loaded = join_map(&snaps, |s| &s.spill_loaded);
                    stack_loaded = join_map(&snaps, |s| &s.stack_loaded);
                    written_all = join_set(&snaps, |s| &s.written_all);
                    copy_of = join_map(&snaps, |s| &s.copy_of);
                    synth_ptr_regs = join_set(&snaps, |s| &s.synth_ptr_regs);
                    frame_base = join_map(&snaps, |s| &s.frame_base);
                    synth_ptr_base = join_map(&snaps, |s| &s.synth_ptr_base);
                    copy_sub = join_set(&snaps, |s| &s.copy_sub);
                    if snaps.iter().all(|t| t.sp_delta == snaps[0].sp_delta) {
                        sp_delta = snaps[0].sp_delta;
                    }
                    let min_stores = snaps.iter().map(|t| t.stores_len).min().unwrap_or(0);
                    if stack_stores_raw.len() > min_stores {
                        stack_stores_raw.truncate(min_stores);
                    }
                }
                // Return-kind join: every path reaching this
                // target contributes its r0 kind.  With a
                // fallthrough path the current linear kind is
                // one of them; without it, only branch paths
                // reach here.  Disagreement widens to "other"
                // so returns_boolish / returns_ptr never claim
                // a value domain one path refutes.
                {
                    let mut joined = if away {
                        snaps[0].r0_kind
                    } else {
                        r0_last_kind
                    };
                    for t in &snaps {
                        joined = join_r0_kind(joined, t.r0_kind);
                    }
                    r0_last_kind = joined;
                }
                // Derived-origin join (cycle 219): Snap
                // intersection over branch paths plus the
                // fallthrough state when it reaches here;
                // delta disagreement widens to var.
                {
                    let mut maps: Vec<DerivedMap> =
                        snaps.iter().map(|s| s.derived_origin.clone()).collect();
                    let mut slot_maps: Vec<DerivedSlots> =
                        snaps.iter().map(|s| s.derived_slots.clone()).collect();
                    if !away {
                        maps.push(derived_origin.clone());
                        slot_maps.push(derived_slots.clone());
                    }
                    derived_origin = join_derived_map(&maps);
                    derived_slots = join_derived_slots(&slot_maps);
                    // Clobbered on any reaching path stays
                    // clobbered (cycle 232, veto-safe union).
                    let mut clob: HashSet<u8> = HashSet::new();
                    for s in &snaps {
                        clob.extend(s.ext_clobbered.iter().copied());
                    }
                    if !away {
                        clob.extend(ext_clobbered.iter().copied());
                    }
                    ext_clobbered = clob;
                }
            }
        }
        let sp_delta_before = sp_delta;
        let written_before = written.clone();
        let mut just_loaded: HashSet<u8> = HashSet::new();
        if raw_mnemonic != mnemonic && mnemonic == "b" {
            let btgt = branch_target(pe, rva, op_str);
            if let Some(btgt) = btgt {
                cond_targets.insert(btgt);
            }
            let snap = Snap {
                r0_kind: r0_last_kind,
                sp_delta,
                written: written.clone(),
                known_const: known_const.clone(),
                spill_loaded: spill_loaded.clone(),
                stack_loaded: stack_loaded.clone(),
                written_all: written_all.clone(),
                copy_of: copy_of.clone(),
                synth_ptr_regs: synth_ptr_regs.clone(),
                frame_base: frame_base.clone(),
                stores_len: stack_stores_raw.len(),
                synth_ptr_base: synth_ptr_base.clone(),
                copy_sub: copy_sub.clone(),
                derived_origin: derived_origin.clone(),
                derived_slots: derived_slots.clone(),
                ext_clobbered: ext_clobbered.clone(),
            };
            if let Some(btgt) = btgt {
                branch_snaps.entry(btgt).or_default().push(snap.clone());
            }
            resume_snap = Some(snap);
        }
        // Prologue spill.
        if idx < 3
            && spill_insn_idx.is_none()
            && matches!(mnemonic, "push" | "stmfd" | "stmdb" | "stmia" | "stmib" | "stmda")
        {
            let regs = parse_reg_list(op_str);
            let wb = mnemonic == "push" || op_str.contains('!');
            if !regs.is_empty() && wb {
                let spill_size = 4 * regs.len() as i64;
                let mut sorted = regs.clone();
                sorted.sort_unstable();
                for (rank, r) in sorted.iter().enumerate() {
                    if *r <= 3 {
                        spill_slots.insert(-spill_size + 4 * rank as i64, *r);
                    }
                }
                spill_insn_idx = Some(idx);
            }
        }
        // Frame tracking (unconditional only).
        if raw_mnemonic == mnemonic {
            // Only sp-based block transfers move the frame:
            // stm r0!, {...} in a copy loop is not a push and
            // must not corrupt sp_delta / spill-slot tracking
            // (cycle 98, memcpy return-kind witness).
            let sp_based = matches!(mnemonic, "push" | "pop")
                || op_str.starts_with("sp,")
                || op_str.starts_with("sp!")
                || op_str.starts_with("r13,")
                || op_str.starts_with("r13!");
            if sp_based
                && matches!(mnemonic, "push" | "stmfd" | "stmdb" | "stmia" | "stmib" | "stmda")
            {
                let regs = parse_reg_list(op_str);
                let wb = mnemonic == "push" || op_str.contains('!');
                if !regs.is_empty() && wb {
                    sp_delta += 4 * regs.len() as i64;
                }
            } else if sp_based
                && matches!(mnemonic, "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda" | "ldmdb")
            {
                let regs = parse_reg_list(op_str);
                let wb = mnemonic == "pop" || op_str.contains('!');
                if !regs.is_empty() && wb {
                    sp_delta -= 4 * regs.len() as i64;
                }
            } else if mnemonic == "sub" && op_str.starts_with("sp, sp, #") {
                if let Some(imm) = parse_imm(op_str) {
                    sp_delta += imm;
                }
            } else if mnemonic == "add" && op_str.starts_with("sp, sp, #") {
                if let Some(imm) = parse_imm(op_str) {
                    sp_delta -= imm;
                }
            } else if mnemonic == "sub" && op_str.starts_with("sp, #") {
                if let Some(imm) = parse_imm(op_str) {
                    sp_delta += imm;
                }
            } else if mnemonic == "add" && op_str.starts_with("sp, #") {
                if let Some(imm) = parse_imm(op_str) {
                    sp_delta -= imm;
                }
            } else if matches!(mnemonic, "add" | "sub") && op_str.starts_with("sp, sp, ") {
                if let Some(reg) = sp_reg_operand(op_str) {
                    if let Some(v) = known_const.get(&reg) {
                        sp_delta += if mnemonic == "sub" { *v } else { -*v };
                    }
                }
            } else if matches!(mnemonic, "str" | "ldr") {
                if let Some(imm) = sp_writeback_imm(op_str) {
                    sp_delta -= imm;
                }
            }
        }
        // Known constants / origins.
        let mut const_set: HashSet<u8> = HashSet::new();
        let mut origin_set: HashSet<u8> = HashSet::new();
        let mut slot_set: HashSet<u8> = HashSet::new();
        if mnemonic == "ldr" && op_str.contains("[pc") {
            let dnum = dest_reg("ldr", op_str).and_then(reg_num);
            if let Some(dnum) = dnum {
                reg_origin.insert(dnum, "pc_literal".into());
                origin_set.insert(dnum);
                if let Some(w) = literal_word(pe, data, rva, op_str, is_thumb) {
                    known_const.insert(dnum, s32(w));
                    const_set.insert(dnum);
                }
            }
        } else if matches!(mnemonic, "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh")
            && op_str.contains('[')
        {
            let od = dest_reg(mnemonic, op_str).and_then(reg_num);
            let obn = bracket_base(op_str);
            if let Some(od) = od {
                let ob_origin = obn.and_then(|b| reg_origin.get(&b)).cloned();
                match ob_origin.as_deref() {
                    Some(o @ ("pc_literal_deref" | "pc_literal_deref_outside")) => {
                        reg_origin.insert(od, o.into());
                    }
                    Some("pc_literal" | "const") => {
                        let bv = obn.and_then(|b| known_const.get(&b)).copied();
                        match bv {
                            Some(bv) => {
                                let bv = bv & 0xFFFFFFFF;
                                reg_origin.insert(
                                    od,
                                    if pe.image_base as i64 <= bv && bv < image_end_va(pe) {
                                        "pc_literal_deref".into()
                                    } else {
                                        "pc_literal_deref_outside".into()
                                    },
                                );
                            }
                            None => {
                                reg_origin.insert(od, "other".into());
                            }
                        }
                    }
                    _ => {
                        reg_origin.insert(od, "other".into());
                    }
                }
                origin_set.insert(od);
                // Cycle 119: word load through a constant
                // in-image base records the loaded-from VA
                // (IAT-slot shape).  Post-index loads read the
                // base itself; register-offset loads are not a
                // fixed slot.
                if mnemonic == "ldr" && !two_reg_bracket(op_str) {
                    if let Some(bv) = obn
                        .and_then(|b| known_const.get(&b).copied())
                        .map(|v| v & 0xFFFFFFFF)
                    {
                        if pe.image_base as i64 <= bv && bv < image_end_va(pe) {
                            let off = if op_str.contains("],") {
                                0
                            } else {
                                bracket_offset(op_str).unwrap_or(0)
                            };
                            reg_iat_slot.insert(od, bv + off);
                            slot_set.insert(od);
                        }
                    }
                }
            }
        } else if mnemonic == "mov" && op_str.contains('#') {
            let d = dest_reg(mnemonic, op_str).and_then(reg_num);
            if let (Some(d), Some(imm0)) = (d, parse_imm(op_str)) {
                known_const.insert(d, imm0);
                const_set.insert(d);
            }
        } else if mnemonic == "mov" {
            if let Some((md, ms)) = reg_reg_exact(op_str) {
                if let Some(o) = reg_origin.get(&ms).cloned() {
                    reg_origin.insert(md, o);
                } else if !written.contains(&ms) {
                    reg_origin.insert(md, "incoming".into());
                } else {
                    reg_origin.insert(md, "other".into());
                }
                origin_set.insert(md);
                if let Some(s) = reg_iat_slot.get(&ms).copied() {
                    reg_iat_slot.insert(md, s);
                    slot_set.insert(md);
                }
            }
        } else if matches!(mnemonic, "movw" | "movt") && op_str.contains('#') {
            let d = dest_reg(mnemonic, op_str).and_then(reg_num);
            if let (Some(d), Some(imm0)) = (d, parse_imm(op_str)) {
                if mnemonic == "movw" {
                    known_const.insert(d, imm0 & 0xFFFF);
                } else {
                    let lo = known_const.get(&d).copied().unwrap_or(0) & 0xFFFF;
                    known_const.insert(d, lo | ((imm0 & 0xFFFF) << 16));
                }
                const_set.insert(d);
            }
        } else if mnemonic == "mvn" && op_str.contains('#') {
            let d = dest_reg(mnemonic, op_str).and_then(reg_num);
            if let (Some(d), Some(imm0)) = (d, parse_imm(op_str)) {
                known_const.insert(d, s32((!imm0 as u32) as u32));
                const_set.insert(d);
            }
        } else if mnemonic == "orr" && op_str.contains('#') {
            if let Some((d, s)) = reg_reg_comma(op_str) {
                if let (Some(sv), Some(imm)) =
                    (known_const.get(&s).copied(), effective_imm(op_str))
                {
                    known_const.insert(d, s32(((sv | imm) & 0xFFFFFFFF) as u32));
                    const_set.insert(d);
                }
            }
        } else if matches!(mnemonic, "add" | "sub") && op_str.contains('#') {
            if let Some((d, s)) = reg_reg_comma(op_str) {
                if let (Some(sv), Some(imm)) =
                    (known_const.get(&s).copied(), effective_imm(op_str))
                {
                    let v = if mnemonic == "add" { sv + imm } else { sv - imm };
                    known_const.insert(d, s32((v & 0xFFFFFFFF) as u32));
                    const_set.insert(d);
                }
            }
        }
        // Frame pointer establishment.
        if mnemonic == "add"
            && (op_str.starts_with("fp, sp, #") || op_str.starts_with("r11, sp, #"))
        {
            if let Some(imm) = parse_imm(op_str) {
                fp_base = Some(imm - sp_delta);
            }
        } else if mnemonic == "mov" && matches!(op_str.trim(), "fp, sp" | "r11, sp") {
            fp_base = Some(-sp_delta);
        }
        if mnemonic == "add" && op_str.starts_with("r7, sp, #") {
            if let Some(imm) = parse_imm(op_str) {
                r7fp_base = Some(imm - sp_delta);
            }
        } else if mnemonic == "mov" && op_str.trim() == "r7, sp" {
            r7fp_base = Some(-sp_delta);
        }
        if mnemonic == "mov" && matches!(op_str.trim(), "sp, fp" | "sp, r11") {
            if let Some(fb) = fp_base {
                sp_delta = -fb;
            }
        } else if mnemonic == "mov" && op_str.trim() == "sp, r7" {
            if let Some(rb) = r7fp_base {
                sp_delta = -rb;
            }
        }
        // frame_base tracking.
        let mut frame_base_set: HashSet<u8> = HashSet::new();
        if mnemonic == "mov" {
            if let Some((dst, base)) = mov_frame_base(op_str) {
                match base {
                    13 => {
                        frame_base.insert(dst, -sp_delta);
                    }
                    11 => {
                        if let Some(fb) = fp_base {
                            frame_base.insert(dst, fb);
                        }
                    }
                    7 => {
                        if let Some(rb) = r7fp_base {
                            frame_base.insert(dst, rb);
                        }
                    }
                    _ => {}
                }
                frame_base_set.insert(dst);
            }
        } else if mnemonic == "add" {
            if let Some((dst, base)) = add_frame_base(op_str) {
                if let Some(imm) = parse_imm(op_str) {
                    if dst != 11 {
                        match base {
                            13 => {
                                frame_base.insert(dst, imm - sp_delta);
                            }
                            11 => {
                                if let Some(fb) = fp_base {
                                    frame_base.insert(dst, fb + imm);
                                }
                            }
                            7 => {
                                if let Some(rb) = r7fp_base {
                                    frame_base.insert(dst, rb + imm);
                                }
                            }
                            _ => {}
                        }
                        frame_base_set.insert(dst);
                    }
                }
            }
        }
        // Synth-pointer tracking.
        let mut synth_ptr_set: HashSet<u8> = HashSet::new();
        if mnemonic == "add" {
            if let Some(dst) = add_sp_dest(op_str) {
                synth_ptr_regs.insert(dst);
                synth_ptr_set.insert(dst);
                match effective_imm(op_str) {
                    Some(simm) => {
                        synth_ptr_base.insert(dst, simm - sp_delta);
                    }
                    None => {
                        synth_ptr_base.remove(&dst);
                    }
                }
            } else if let Some((dst2, src2)) = reg_reg_hash(op_str) {
                if synth_ptr_regs.contains(&src2) {
                    synth_ptr_regs.insert(dst2);
                    synth_ptr_set.insert(dst2);
                    match (synth_ptr_base.get(&src2).copied(), effective_imm(op_str)) {
                        (Some(b), Some(simm2)) => {
                            synth_ptr_base.insert(dst2, b + simm2);
                        }
                        _ => {
                            synth_ptr_base.remove(&dst2);
                        }
                    }
                }
            }
        } else if mnemonic == "sub" {
            if let Some((dst2, src2)) = reg_reg_hash(op_str) {
                if synth_ptr_regs.contains(&src2) {
                    synth_ptr_regs.insert(dst2);
                    synth_ptr_set.insert(dst2);
                    match (synth_ptr_base.get(&src2).copied(), effective_imm(op_str)) {
                        (Some(b), Some(simm2)) => {
                            synth_ptr_base.insert(dst2, b - simm2);
                        }
                        _ => {
                            synth_ptr_base.remove(&dst2);
                        }
                    }
                }
            }
        } else if mnemonic == "mov" {
            if let Some(dst) = mov_sp_dest(op_str) {
                synth_ptr_regs.insert(dst);
                synth_ptr_set.insert(dst);
                synth_ptr_base.insert(dst, -sp_delta);
            } else if let Some((dst2, src2)) = reg_reg_exact(op_str) {
                if synth_ptr_regs.contains(&src2) {
                    synth_ptr_regs.insert(dst2);
                    synth_ptr_set.insert(dst2);
                    match synth_ptr_base.get(&src2).copied() {
                        Some(b) => {
                            synth_ptr_base.insert(dst2, b);
                        }
                        None => {
                            synth_ptr_base.remove(&dst2);
                        }
                    }
                }
            }
        }
        // Register reads / writes.
        let dests = dest_regs(mnemonic, op_str);
        let reads = read_regs(mnemonic, op_str);
        if Some(idx) != spill_insn_idx {
            for r in &reads {
                if !written.contains(r) {
                    read_before_write.insert(*r);
                }
            }
        }
        // Spill-slot and stack-argument reads.
        if matches!(mnemonic, "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldrd") {
            let dreg = dest_reg(mnemonic, op_str).and_then(reg_num);
            let subword = matches!(mnemonic, "ldrb" | "ldrh" | "ldrsb" | "ldrsh");
            let mut slot_read = |incoming: i64,
                                 source: Option<&str>,
                                 max_stack_arg: &mut i64,
                                 stack_sources: &mut BTreeSet<String>,
                                 read_before_write: &mut BTreeSet<u8>,
                                 spill_loaded: &mut HashMap<u8, u8>,
                                 stack_loaded: &mut HashMap<u8, i64>,
                                 just_loaded: &mut HashSet<u8>| {
                if let Some(spill) = spill_arg_for(incoming, &spill_slots, subword) {
                    read_before_write.insert(spill);
                    if let Some(dreg) = dreg {
                        spill_loaded.insert(dreg, spill);
                        just_loaded.insert(dreg);
                    }
                } else if (0..256).contains(&incoming) && incoming % 4 == 0 {
                    *max_stack_arg = (*max_stack_arg).max(incoming / 4);
                    if let Some(s) = source {
                        stack_sources.insert(s.into());
                    }
                    if mnemonic == "ldrd" {
                        *max_stack_arg = (*max_stack_arg).max(incoming / 4 + 1);
                        stack_sources.insert("V3-ldrd".into());
                    }
                    if let Some(dreg) = dreg {
                        stack_loaded.insert(dreg, incoming / 4);
                        just_loaded.insert(dreg);
                    }
                }
            };
            if op_str.contains("[sp") {
                if let Some(imm) = sp_offset(op_str) {
                    let incoming = imm - sp_delta;
                    slot_read(
                        incoming,
                        None,
                        &mut max_stack_arg,
                        &mut stack_sources,
                        &mut read_before_write,
                        &mut spill_loaded,
                        &mut stack_loaded,
                        &mut just_loaded,
                    );
                }
            } else if (op_str.contains("[fp") || op_str.contains("[r11")) && fp_base.is_some() {
                if let Some(imm) = sp_offset(op_str) {
                    if imm >= 0 {
                        let incoming = fp_base.unwrap() + imm;
                        slot_read(
                            incoming,
                            None,
                            &mut max_stack_arg,
                            &mut stack_sources,
                            &mut read_before_write,
                            &mut spill_loaded,
                            &mut stack_loaded,
                            &mut just_loaded,
                        );
                    }
                }
            } else if op_str.contains("[r7") && r7fp_base.is_some() {
                if let Some(imm) = sp_offset(op_str) {
                    if imm >= 0 {
                        let incoming = r7fp_base.unwrap() + imm;
                        slot_read(
                            incoming,
                            Some("r7fp-load"),
                            &mut max_stack_arg,
                            &mut stack_sources,
                            &mut read_before_write,
                            &mut spill_loaded,
                            &mut stack_loaded,
                            &mut just_loaded,
                        );
                    }
                }
            } else if let Some((breg, off2)) = bracket_reg_imm(op_str) {
                if let Some(fb) = frame_base.get(&breg).copied() {
                    let incoming = fb + off2;
                    slot_read(
                        incoming,
                        Some("V2-base-load"),
                        &mut max_stack_arg,
                        &mut stack_sources,
                        &mut read_before_write,
                        &mut spill_loaded,
                        &mut stack_loaded,
                        &mut just_loaded,
                    );
                }
            }
        } else if matches!(mnemonic, "add" | "sub") && op_str.contains(", sp, #") {
            let dest_name = reg_token(op_str).map(|(n, _)| n);
            if !matches!(dest_name, Some("sp" | "r13")) {
                if let Some(imm) = parse_imm(op_str) {
                    let incoming = (if mnemonic == "add" { imm } else { -imm }) - sp_delta;
                    if let Some(slot) = spill_slots.get(&incoming).copied() {
                        read_before_write.insert(slot);
                        marshal_shape = true;
                        spill_addrtake_slots.insert(slot);
                    } else if (0..256).contains(&incoming) && incoming % 4 == 0 {
                        if !matches!(dest_name, Some("sp" | "r13" | "fp" | "r11" | "r7")) {
                            max_stack_arg = max_stack_arg.max(incoming / 4);
                            stack_sources.insert("V1-add-sp".into());
                        }
                    }
                }
            }
        } else if matches!(mnemonic, "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda" | "ldmdb" | "pop") {
            let base = if mnemonic == "pop" {
                "sp".to_string()
            } else {
                op_str
                    .split('{')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches(',')
                    .trim()
                    .trim_end_matches('!')
                    .to_string()
            };
            if base == "sp" || base == "r13" {
                let mut regs = parse_reg_list(op_str);
                regs.sort_unstable();
                for (i, r) in regs.iter().enumerate() {
                    let slot = 4 * i as i64 - sp_delta_before;
                    if let Some(s) = spill_slots.get(&slot).copied() {
                        read_before_write.insert(s);
                        spill_loaded.insert(*r, s);
                        just_loaded.insert(*r);
                    }
                }
            }
            if mnemonic != "pop" && op_str.contains('!') {
                if let Some(wb) = reg_num(&base) {
                    frame_base.remove(&wb);
                }
            }
        }
        // Atomic access through a parameter, and conditional
        // branches on a parameter compare (census).
        if matches!(mnemonic, "ldrex" | "strex" | "swp" | "swpb") {
            if let Some(base) = bracket_base(op_str) {
                let mut positions: Vec<i64> = Vec::new();
                if !written_before.contains(&base) && base <= 3 {
                    positions.push(base as i64);
                }
                if let Some(v) = stack_loaded.get(&base) {
                    positions.push(4 + *v);
                }
                if let Some(v) = spill_loaded.get(&base) {
                    positions.push(*v as i64);
                }
                if let Some(v) = copy_of.get(&base) {
                    positions.push(*v as i64);
                }
                for pos in positions {
                    arg_atomic.insert(format!("{pos}:{mnemonic}"));
                }
            }
        }
        if matches!(mnemonic, "cmp" | "cmn" | "tst" | "teq") {
            last_cmp_pos = None;
            if let Some((name, _)) = reg_token(op_str) {
                if let Some(r) = reg_num(name) {
                    if !written_before.contains(&r) && r <= 3 {
                        last_cmp_pos = Some(r as i64);
                    } else if let Some(v) = copy_of.get(&r) {
                        last_cmp_pos = Some(*v as i64);
                    } else if let Some(v) = spill_loaded.get(&r) {
                        last_cmp_pos = Some(*v as i64);
                    } else if let Some(v) = stack_loaded.get(&r) {
                        last_cmp_pos = Some(4 + *v);
                    }
                }
            }
        } else if raw_mnemonic.starts_with('b')
            && raw_mnemonic.len() > 1
            && !matches!(mnemonic, "bl" | "blx" | "bx")
        {
            if let Some(pos) = last_cmp_pos {
                let cond = &raw_mnemonic[1..];
                if matches!(
                    cond,
                    "eq" | "ne" | "cs" | "hs" | "cc" | "lo" | "mi" | "pl" | "vs"
                        | "vc" | "hi" | "ls" | "ge" | "lt" | "gt" | "le"
                ) {
                    arg_branch_cond.insert(format!("{pos}:{cond}"));
                }
            }
            last_cmp_pos = None;
        } else if mnemonic != "cmp" {
            // Keep the compare alive across predicated
            // instructions only; anything else ends it.
            if !raw_mnemonic.ends_with("eq") && !raw_mnemonic.ends_with("ne") {
                last_cmp_pos = None;
            }
        }
        // Outgoing stack stores.
        if mnemonic == "str" && op_str.contains("[sp") && !op_str.contains("]!") {
            if let Some((src, simm)) = str_sp_store(op_str) {
                let (sk, sd): (&str, Option<i64>) = if let Some(v) = stack_loaded.get(&src) {
                    ("stack", Some(*v))
                } else if let Some(v) = spill_loaded.get(&src) {
                    ("spill", Some(*v as i64))
                } else if src <= 3 && !written.contains(&src) {
                    ("arg", Some(src as i64))
                } else if known_const.contains_key(&src) {
                    ("const", None)
                } else if written_all.contains(&src) {
                    ("other", None)
                } else {
                    ("unexplained", None)
                };
                stack_stores_raw.push((simm, sp_delta_before, sk.into(), sd));
            }
        }
        let all_dests = all_dest_regs(mnemonic, op_str);
        for r in dests.union(&all_dests) {
            if !const_set.contains(r) {
                known_const.remove(r);
            }
        }
        for r in dests.union(&all_dests) {
            if !origin_set.contains(r) {
                reg_origin.insert(
                    *r,
                    if const_set.contains(r) { "const" } else { "other" }.into(),
                );
            }
            if !slot_set.contains(r) {
                reg_iat_slot.remove(r);
            }
        }
        written.extend(dests.iter().copied());
        written_all.extend(all_dests.iter().copied());
        // R2b base-register dereference.
        if matches!(
            mnemonic,
            "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "str" | "strb" | "strh" | "ldrd" | "strd"
        ) {
            if let Some(base) = bracket_base(op_str) {
                // Field-layout census: offset/width/direction
                // of this access through a parameter.
                {
                    let mut positions: Vec<i64> = Vec::new();
                    if !written_before.contains(&base) && base <= 3 {
                        positions.push(base as i64);
                    }
                    if let Some(v) = stack_loaded.get(&base) {
                        positions.push(4 + *v);
                    }
                    if let Some(v) = spill_loaded.get(&base) {
                        positions.push(*v as i64);
                    }
                    if let Some(v) = copy_of.get(&base) {
                        positions.push(*v as i64);
                    }
                    // Existing detail keeps the original
                    // attribution only (record-only); channel X
                    // additionally uses writeback-surviving origin.
                    let detail_positions = positions.clone();
                    if let Some(vs) = x_origin.get(&base) {
                        positions.extend(vs.iter().copied());
                    }
                    positions.sort_unstable();
                    positions.dedup();
                    if !positions.is_empty() {
                        if let Some((kind, width, rw, aux)) =
                            x_deref_class(mnemonic, op_str)
                        {
                            for pos in &positions {
                                arg_deref_x_detail
                                    .insert(format!("{pos}:{kind}:{width}:{rw}:{aux}"));
                            }
                            x_origin.insert(base, positions.clone());
                        }
                    }
                    let positions = detail_positions;
                    if !positions.is_empty() && !two_reg_bracket(op_str) {
                        let offset = bracket_offset(op_str).unwrap_or(0);
                        let width = match mnemonic {
                            "ldrb" | "strb" | "ldrsb" => 1,
                            "ldrh" | "strh" | "ldrsh" => 2,
                            "ldrd" | "strd" => 8,
                            _ => 4,
                        };
                        let rw = if mnemonic.starts_with("str") { "w" } else { "r" };
                        for pos in positions {
                            arg_deref_detail
                                .insert(format!("{pos}:{offset}:{width}:{rw}"));
                        }
                    }
                }
                // Derived-base detail (cycle 219, record only).
                {
                    let entries = derived_origin_entries(
                        base,
                        &written_before,
                        &derived_origin,
                        &stack_loaded,
                        &spill_loaded,
                        &copy_of,
                    );
                    if !entries.is_empty() {
                        let width = match mnemonic {
                            "ldrb" | "strb" | "ldrsb" => 1,
                            "ldrh" | "strh" | "ldrsh" => 2,
                            "ldrd" | "strd" => 8,
                            _ => 4,
                        };
                        let rw = if mnemonic.starts_with("str") { "w" } else { "r" };
                        let (kind, access_delta): (&str, DerivedDelta) =
                            match x_deref_class(mnemonic, op_str) {
                                Some(("indexed", _, _, aux)) => {
                                    let sign = if aux.contains("idx-") { -1 } else { 1 };
                                    let scale = aux
                                        .split("lsl")
                                        .nth(1)
                                        .and_then(|t| {
                                            t.trim_end_matches("wb")
                                                .parse::<u32>()
                                                .ok()
                                        })
                                        .map(|n| sign * (1i64 << n.min(30)));
                                    let scale = if aux.contains("lsr")
                                        || aux.contains("asr")
                                        || aux.contains("ror")
                                        || aux.contains("rrx")
                                    {
                                        None
                                    } else {
                                        Some(scale.unwrap_or(sign))
                                    };
                                    ("indexed", DerivedDelta::Var(scale))
                                }
                                Some(("postidx", _, _, _)) => {
                                    ("postidx", DerivedDelta::Known(0))
                                }
                                Some(("prewb", _, _, aux)) => (
                                    "prewb",
                                    DerivedDelta::Known(
                                        aux.parse::<i64>().unwrap_or(0),
                                    ),
                                ),
                                _ => (
                                    "plain",
                                    DerivedDelta::Known(
                                        bracket_offset(op_str).unwrap_or(0),
                                    ),
                                ),
                            };
                        for (pos, delta, derived) in entries {
                            let total = match (&delta, &access_delta) {
                                (DerivedDelta::Known(a), DerivedDelta::Known(b)) => {
                                    DerivedDelta::Known(a + b)
                                }
                                (DerivedDelta::Known(0), DerivedDelta::Var(s)) => {
                                    DerivedDelta::Var(*s)
                                }
                                (DerivedDelta::Var(s), DerivedDelta::Known(0)) => {
                                    DerivedDelta::Var(*s)
                                }
                                _ => DerivedDelta::Var(None),
                            };
                            let is_var =
                                matches!(total, DerivedDelta::Var(_));
                            let record = if kind == "plain" {
                                derived
                                    && (is_var
                                        || total != DerivedDelta::Known(0))
                            } else {
                                derived || is_var
                            };
                            if record {
                                arg_deref_derived_detail.insert(format!(
                                    "{pos}:{}:{width}:{rw}:{kind}",
                                    format_derived_delta(&total)
                                ));
                            }
                        }
                    }
                }
                // Loop-shape detail (cycle 224, P80 record
                // only): same attribution as derived detail,
                // every access, classified by innermost
                // back-edge interval.
                {
                    let entries = derived_origin_entries(
                        base,
                        &written_before,
                        &derived_origin,
                        &stack_loaded,
                        &spill_loaded,
                        &copy_of,
                    );
                    let width = match mnemonic {
                        "ldrb" | "strb" | "ldrsb" => 1,
                        "ldrh" | "strh" | "ldrsh" => 2,
                        "ldrd" | "strd" => 8,
                        _ => 4,
                    };
                    let rw = if mnemonic.starts_with("str") {
                        "w"
                    } else {
                        "r"
                    };
                    for (pos, _delta, _derived) in entries {
                        arg_deref_loop_detail.insert(format!(
                            "{pos}:{width}:{rw}:{}",
                            loop_shapes[idx]
                        ));
                    }
                }
                if !written_before.contains(&base) && base <= 3 {
                    arg_deref.insert(base);
                }
                if let Some(v) = stack_loaded.get(&base) {
                    stack_ptr.insert(*v);
                }
                if let Some(v) = spill_loaded.get(&base) {
                    arg_deref.insert(*v);
                }
                if let Some(v) = copy_of.get(&base).copied() {
                    arg_deref.insert(v);
                    if two_reg_bracket(op_str) && copy_sub.contains(&base) {
                        arg_deref_subidx.insert(v);
                    }
                }
            }
        } else if matches!(
            mnemonic,
            "stm" | "stmfd" | "stmia" | "stmdb" | "stmib" | "stmda" | "ldm" | "ldmia" | "ldmfd"
                | "ldmib" | "ldmda" | "ldmdb"
        ) {
            if let Some((name, _)) = reg_token(op_str) {
                if let Some(base) = reg_num(name) {
                    // Channel-X block detail, same attribution
                    // rules as arg_deref_detail (cycle 217).
                    {
                        let mut positions: Vec<i64> = Vec::new();
                        if !written_before.contains(&base) && base <= 3 {
                            positions.push(base as i64);
                        }
                        if let Some(v) = stack_loaded.get(&base) {
                            positions.push(4 + *v);
                        }
                        if let Some(v) = spill_loaded.get(&base) {
                            positions.push(*v as i64);
                        }
                        if let Some(v) = copy_of.get(&base) {
                            positions.push(*v as i64);
                        }
                        if let Some(vs) = x_origin.get(&base) {
                            positions.extend(vs.iter().copied());
                        }
                        positions.sort_unstable();
                        positions.dedup();
                        if !positions.is_empty() {
                            if let Some((kind, width, rw, aux)) =
                                x_deref_class(mnemonic, op_str)
                            {
                                for pos in &positions {
                                    arg_deref_x_detail.insert(format!(
                                        "{pos}:{kind}:{width}:{rw}:{aux}"
                                    ));
                                }
                                x_origin.insert(base, positions.clone());
                            }
                        }
                    }
                    // Derived-base block detail (cycle 219).
                    {
                        let entries = derived_origin_entries(
                            base,
                            &written_before,
                            &derived_origin,
                            &stack_loaded,
                            &spill_loaded,
                            &copy_of,
                        );
                        let n = parse_reg_list(op_str).len() as i64;
                        if n > 0 {
                            let start_off = match mnemonic {
                                "stmib" | "ldmib" => 4,
                                "stmda" | "ldmda" => -4 * (n - 1),
                                "stmdb" | "stmfd" | "ldmdb" => -4 * n,
                                _ => 0,
                            };
                            let rw = if mnemonic.starts_with("stm") {
                                "w"
                            } else {
                                "r"
                            };
                            for (pos, delta, derived) in entries {
                                if !derived {
                                    continue;
                                }
                                let total = match delta {
                                    DerivedDelta::Known(v) => {
                                        DerivedDelta::Known(v + start_off)
                                    }
                                    DerivedDelta::Var(s) if start_off == 0 => {
                                        DerivedDelta::Var(s)
                                    }
                                    DerivedDelta::Var(_) => {
                                        DerivedDelta::Var(None)
                                    }
                                };
                                arg_deref_derived_detail.insert(format!(
                                    "{pos}:{}:{}:{rw}:block",
                                    format_derived_delta(&total),
                                    4 * n
                                ));
                            }
                        }
                    }
                    // Loop-shape block detail (cycle 224).
                    {
                        let entries = derived_origin_entries(
                            base,
                            &written_before,
                            &derived_origin,
                            &stack_loaded,
                            &spill_loaded,
                            &copy_of,
                        );
                        let n = parse_reg_list(op_str).len() as i64;
                        if n > 0 {
                            let rw = if mnemonic.starts_with("stm") {
                                "w"
                            } else {
                                "r"
                            };
                            for (pos, _delta, _derived) in entries {
                                arg_deref_loop_detail.insert(format!(
                                    "{pos}:{}:{rw}:{}",
                                    4 * n,
                                    loop_shapes[idx]
                                ));
                            }
                        }
                    }
                    if !written_before.contains(&base) && base <= 3 {
                        arg_deref.insert(base);
                    }
                    if let Some(v) = stack_loaded.get(&base) {
                        stack_ptr.insert(*v);
                    }
                    if let Some(v) = spill_loaded.get(&base) {
                        arg_deref.insert(*v);
                    }
                    if let Some(v) = copy_of.get(&base).copied() {
                        arg_deref.insert(v);
                    }
                }
            }
        }
        // Scalar use of a parameter: shifts, logical ops,
        // multiplies and compares against a nonzero constant
        // operate on the value itself (coordinates, flags,
        // double halves in soft-float helpers), where a pointer
        // or handle is dereferenced, stored or compared to NULL.
        // Add/subtract are excluded: pointer arithmetic is
        // common.  Origins mirror the arg_deref tracking above.
        // Flag-setting S forms (ands/subs/...) normalize to the
        // base op for scalar-use classification; the S itself
        // is the zero-test witness handled below.
        let dp_mnemonic = match mnemonic {
            "ands" => "and",
            "orrs" => "orr",
            "eors" => "eor",
            "bics" => "bic",
            "movs" => "mov",
            "subs" => "sub",
            "adds" => "add",
            "lsls" => "lsl",
            "lsrs" => "lsr",
            "asrs" => "asr",
            other => other,
        };
        let imm = parse_imm(op_str);
        let scalar_kind: Option<&str> = match dp_mnemonic {
            "and" if imm == Some(1) => Some("bool-norm"),
            "and" => Some("mask"),
            "orr" | "eor" | "bic" => Some("logic"),
            "lsl" | "lsr" | "asr" | "ror" => Some("shift"),
            "mul" | "mla" | "umull" | "smull" | "umlal" | "smlal" => {
                Some("mul")
            }
            "clz" | "rev" | "rev16" | "sxtb" | "sxth" | "uxtb" | "uxth" => {
                Some("extend")
            }
            "cmp" | "teq" if imm == Some(1) => Some("bool-norm"),
            "cmp" | "cmn" | "tst" | "teq"
                if imm.map(|v| v != 0).unwrap_or(false) =>
            {
                Some("cmp-nonzero")
            }
            _ => None,
        };
        if let Some(kind) = scalar_kind {
            for r in &reads {
                let mut positions: Vec<i64> = Vec::new();
                if !written_before.contains(r) && *r <= 3 {
                    positions.push(*r as i64);
                }
                if let Some(v) = stack_loaded.get(r) {
                    positions.push(4 + *v);
                }
                if let Some(v) = spill_loaded.get(r) {
                    positions.push(*v as i64);
                }
                if let Some(v) = copy_of.get(r) {
                    positions.push(*v as i64);
                }
                for pos in positions {
                    arg_arith.insert(pos);
                    arg_arith_detail.insert(format!("{pos}:{kind}"));
                }
            }
        }
        // Callback use: the body calls through a register
        // holding the parameter (blx/bx reg).  Zero test: the
        // body compares the parameter against 0 and branches,
        // the boolean-parameter pattern (a flags/count
        // parameter is masked or compared against other
        // constants, which arg_arith records instead).
        let origin_positions = |r: &u8, out: &mut BTreeSet<i64>| {
            if !written_before.contains(r) && *r <= 3 {
                out.insert(*r as i64);
            }
            if let Some(v) = stack_loaded.get(r) {
                out.insert(4 + *v);
            }
            if let Some(v) = spill_loaded.get(r) {
                out.insert(*v as i64);
            }
            if let Some(v) = copy_of.get(r) {
                out.insert(*v as i64);
            }
        };
        if matches!(mnemonic, "blx" | "bx") {
            if let Some(r) = reg_num(op_str.trim()) {
                if r != 14 {
                    origin_positions(&r, &mut arg_call);
                }
            }
        }
        if matches!(mnemonic, "cmp" | "cmn" | "tst")
            && parse_imm(op_str) == Some(0)
        {
            for r in &reads {
                origin_positions(r, &mut arg_test0);
            }
        }
        // Extended zero tests, same semantics: teq #0, and the
        // flag-setting forms subs rd, rs, #0 / movs rd, rs,
        // whose Z flag is exactly "parameter == 0".  The
        // source register is the last read for subs (dest is
        // also listed) and the reg-reg source for movs.
        if mnemonic == "teq" && parse_imm(op_str) == Some(0) {
            for r in &reads {
                origin_positions(r, &mut arg_test0_ext);
            }
        }
        if mnemonic == "subs" && parse_imm(op_str) == Some(0) {
            // read_regs excludes the destination, so reads is
            // the source register set.
            for r in &reads {
                origin_positions(r, &mut arg_test0_ext);
            }
        }
        if mnemonic == "movs" {
            if let Some((_dst, src)) = reg_reg_exact(op_str) {
                origin_positions(&src, &mut arg_test0_ext);
            }
        }
        if matches!(mnemonic, "asr" | "sxtb" | "sxth" | "smull" | "smlal") {
            for r in &reads {
                origin_positions(r, &mut arg_signed);
            }
        }
        if matches!(mnemonic, "lsr" | "uxtb" | "uxth" | "umull" | "umlal") {
            for r in &reads {
                origin_positions(r, &mut arg_unsigned);
            }
        }
        let mut copy_set: HashSet<u8> = HashSet::new();
        if matches!(mnemonic, "mov" | "movs") {
            if let Some((dst_r, src_r)) = reg_reg_exact(op_str) {
                if let Some(v) = stack_loaded.get(&src_r).copied() {
                    stack_loaded.insert(dst_r, v);
                    just_loaded.insert(dst_r);
                }
                if let Some(v) = spill_loaded.get(&src_r).copied() {
                    spill_loaded.insert(dst_r, v);
                    just_loaded.insert(dst_r);
                }
                if let Some(v) = frame_base.get(&src_r).copied() {
                    frame_base.insert(dst_r, v);
                    frame_base_set.insert(dst_r);
                }
                if src_r <= 3 && !written_before.contains(&src_r) {
                    copy_of.insert(dst_r, src_r);
                    copy_set.insert(dst_r);
                } else if let Some(v) = copy_of.get(&src_r).copied() {
                    copy_of.insert(dst_r, v);
                    copy_set.insert(dst_r);
                    if copy_sub.contains(&src_r) {
                        copy_sub.insert(dst_r);
                    }
                }
            }
        }
        if matches!(mnemonic, "add" | "sub") {
            if let Some((dst_r, src_r)) = reg_reg_hash(op_str) {
                {
                    if mnemonic == "sub" {
                        let imm = effective_imm(op_str);
                        if imm.map(|v| v.abs() >= 0x1000).unwrap_or(true) {
                            // rebasing: no copy evidence
                        } else if src_r <= 3 && !written_before.contains(&src_r) {
                            copy_of.insert(dst_r, src_r);
                            copy_set.insert(dst_r);
                            copy_sub.insert(dst_r);
                        } else if let Some(v) = copy_of.get(&src_r).copied() {
                            copy_of.insert(dst_r, v);
                            copy_set.insert(dst_r);
                            copy_sub.insert(dst_r);
                        } else if let Some(v) = spill_loaded.get(&src_r).copied() {
                            copy_of.insert(dst_r, v);
                            copy_set.insert(dst_r);
                            copy_sub.insert(dst_r);
                        }
                    } else if src_r <= 3 && !written_before.contains(&src_r) {
                        copy_of.insert(dst_r, src_r);
                        copy_set.insert(dst_r);
                    } else if let Some(v) = copy_of.get(&src_r).copied() {
                        copy_of.insert(dst_r, v);
                        copy_set.insert(dst_r);
                        if copy_sub.contains(&src_r) {
                            copy_sub.insert(dst_r);
                        }
                    } else if let Some(v) = spill_loaded.get(&src_r).copied() {
                        copy_of.insert(dst_r, v);
                        copy_set.insert(dst_r);
                    }
                }
            }
        }
        // Channel-X origin maintenance: writeback bases keep
        // their origin; mov/add/sub derivations inherit it;
        // any other write clears it.
        {
            let wb_base: Option<u8> = match x_deref_class(mnemonic, op_str) {
                Some(("postidx" | "prewb", _, _, _)) => bracket_base(op_str),
                Some(("block", _, _, aux)) if aux.ends_with("wb") => {
                    reg_token(op_str).and_then(|(n, _)| reg_num(n))
                }
                _ => None,
            };
            let derived: Option<(u8, Vec<i64>)> =
                if matches!(mnemonic, "mov" | "movs") {
                    reg_reg_exact(op_str).and_then(|(d, src)| {
                        x_origin.get(&src).map(|v| (d, v.clone()))
                    })
                } else if matches!(mnemonic, "add" | "sub") {
                    reg_reg_hash(op_str).and_then(|(d, src)| {
                        x_origin.get(&src).map(|v| (d, v.clone()))
                    })
                } else {
                    None
                };
            for r in &all_dests {
                if Some(*r) == wb_base {
                    continue;
                }
                if let Some((d, v)) = &derived {
                    if *r == *d {
                        x_origin.insert(*r, v.clone());
                        continue;
                    }
                }
                x_origin.remove(r);
            }
        }
        // Derived-origin maintenance (cycle 219, record only):
        // mov copy, add/sub derivation, writeback advance and
        // spill/store-load propagation inherit origin; any
        // other write clears it.  Existing maps are untouched.
        {
            let origin_of = |reg: u8| {
                derived_origin_entries(
                    reg,
                    &written_before,
                    &derived_origin,
                    &stack_loaded,
                    &spill_loaded,
                    &copy_of,
                )
            };
            let mut assign: HashMap<u8, Vec<DerivedEntry>> = HashMap::new();
            // Slot stores (read pre-state origin).
            if matches!(mnemonic, "str" | "strd")
                && !op_str.contains("],")
            {
                if let Some(coord) = derived_slot_coord(
                    op_str,
                    sp_delta_before,
                    fp_base,
                    r7fp_base,
                    &frame_base,
                ) {
                    if let Some(src) =
                        reg_token(op_str).and_then(|(n, _)| reg_num(n))
                    {
                        let entries = origin_of(src);
                        if entries.is_empty() {
                            derived_slots.remove(&coord);
                        } else {
                            derived_slots.insert(coord, entries);
                        }
                    }
                }
            } else if matches!(mnemonic, "strb" | "strh") {
                if let Some(coord) = derived_slot_coord(
                    op_str,
                    sp_delta_before,
                    fp_base,
                    r7fp_base,
                    &frame_base,
                ) {
                    derived_slots.remove(&coord);
                }
            }
            if matches!(
                mnemonic,
                "push" | "stm" | "stmfd" | "stmia" | "stmdb" | "stmib" | "stmda"
            ) {
                let base = if mnemonic == "push" {
                    Some(13)
                } else {
                    reg_token(op_str).and_then(|(n, _)| reg_num(n))
                };
                if base == Some(13)
                    && (mnemonic == "push" || op_str.contains('!'))
                {
                    let mut regs = parse_reg_list(op_str);
                    regs.sort_unstable();
                    let n = regs.len() as i64;
                    let base_off = match mnemonic {
                        "stmia" | "stm" => 0,
                        "stmib" => 4,
                        "stmda" => -4 * (n - 1),
                        _ => -4 * n,
                    };
                    for (i, r) in regs.iter().enumerate() {
                        let coord =
                            -sp_delta_before + base_off + 4 * i as i64;
                        let entries = origin_of(*r);
                        if entries.is_empty() {
                            derived_slots.remove(&coord);
                        } else {
                            derived_slots.insert(coord, entries);
                        }
                    }
                }
            }
            // Mov copy.
            if matches!(mnemonic, "mov" | "movs") {
                if let Some((d, src)) = reg_reg_exact(op_str) {
                    let entries = origin_of(src);
                    if !entries.is_empty() {
                        assign.insert(d, entries);
                    }
                }
            }
            // Add/sub derivation.
            if matches!(mnemonic, "add" | "sub" | "adds" | "subs") {
                let is_add = matches!(mnemonic, "add" | "adds");
                let tokens: Vec<&str> =
                    op_str.split(',').map(|t| t.trim()).collect();
                let dst = tokens.first().and_then(|t| reg_num(t));
                if let Some(dst) = dst {
                    let imm_form: Option<(u8, i64)> =
                        if tokens.len() >= 2 && tokens[1].starts_with('#') {
                            parse_imm(op_str).map(|imm| (dst, imm))
                        } else if let Some((d, src)) = reg_reg_hash(op_str) {
                            effective_imm(op_str).map(|imm| {
                                let _ = d;
                                (src, imm)
                            })
                        } else {
                            None
                        };
                    if let Some((src, imm)) = imm_form {
                        let entries = origin_of(src);
                        if !entries.is_empty() {
                            if !is_add && imm.abs() >= 0x1000 {
                                // Rebasing suspect: excluded from
                                // derivation, counted separately.
                                for (pos, _, _) in &entries {
                                    arg_deref_derived_rebase
                                        .insert(format!("{pos}:{imm}"));
                                }
                            } else {
                                let delta = if is_add { imm } else { -imm };
                                assign.insert(
                                    dst,
                                    derived_add_imm(&entries, delta),
                                );
                            }
                        }
                    } else if tokens.len() >= 2 {
                        // Register form: rd, rn, rm{, shift} or
                        // two-operand rd, rm.
                        let (base_reg, index_reg) = if tokens.len() == 2 {
                            (dst, reg_num(tokens[1]))
                        } else {
                            (
                                reg_num(tokens[1]).unwrap_or(255),
                                reg_num(tokens[2].trim_start_matches('-')),
                            )
                        };
                        if let Some(index_reg) = index_reg {
                            let shift_toks = if tokens.len() > 3 {
                                &tokens[3..]
                            } else {
                                &tokens[0..0]
                            };
                            let mut scale: Option<i64> = Some(1);
                            for t in shift_toks {
                                if let Some(rest) = t.strip_prefix("lsl") {
                                    let n = rest
                                        .trim()
                                        .trim_start_matches('#')
                                        .parse::<u32>()
                                        .unwrap_or(0);
                                    scale = Some(1i64 << n.min(30));
                                } else if t.starts_with("lsr")
                                    || t.starts_with("asr")
                                    || t.starts_with("ror")
                                    || *t == "rrx"
                                {
                                    scale = None;
                                }
                            }
                            let base_entries = if base_reg <= 15 {
                                origin_of(base_reg)
                            } else {
                                Vec::new()
                            };
                            let index_entries = if index_reg != base_reg {
                                origin_of(index_reg)
                            } else {
                                Vec::new()
                            };
                            let index_const =
                                known_const.get(&index_reg).copied();
                            if is_add {
                                if let (Some(c), Some(s)) =
                                    (index_const, scale)
                                {
                                    if !base_entries.is_empty() {
                                        assign.insert(
                                            dst,
                                            derived_add_imm(
                                                &base_entries,
                                                c * s,
                                            ),
                                        );
                                    }
                                } else {
                                    // Base register is the pointer
                                    // candidate (existing copy_of
                                    // convention); the index
                                    // register's own origin is used
                                    // only when the base has none
                                    // (commutative form), so a
                                    // scalar index argument is not
                                    // misattributed as the pointer.
                                    let entries = if !base_entries.is_empty()
                                    {
                                        derived_add_var(&base_entries, scale)
                                    } else {
                                        derived_add_var(
                                            &index_entries,
                                            scale,
                                        )
                                    };
                                    let entries =
                                        merge_derived_entries(entries);
                                    if !entries.is_empty() {
                                        assign.insert(dst, entries);
                                    }
                                }
                            } else if let (Some(c), Some(s)) =
                                (index_const, scale)
                            {
                                if !base_entries.is_empty() {
                                    assign.insert(
                                        dst,
                                        derived_add_imm(
                                            &base_entries,
                                            -c * s,
                                        ),
                                    );
                                }
                            } else if !base_entries.is_empty() {
                                // Base is the pointer candidate
                                // even when the index register
                                // also has argument origin
                                // (scalar index argument).
                                assign.insert(
                                    dst,
                                    derived_add_var(
                                        &base_entries,
                                        scale.map(|s| -s),
                                    ),
                                );
                            }
                        }
                    }
                }
            }
            // Writeback advance.
            {
                let wb: Option<(u8, DerivedDelta)> =
                    match x_deref_class(mnemonic, op_str) {
                        Some(("postidx", _, _, aux)) => {
                            bracket_base(op_str).map(|base| {
                                let adv = match aux.parse::<i64>() {
                                    Ok(imm) => DerivedDelta::Known(imm),
                                    Err(_) => {
                                        let sign = if aux.contains("idx-") {
                                            -1
                                        } else {
                                            1
                                        };
                                        let scale = aux
                                            .split("lsl")
                                            .nth(1)
                                            .and_then(|t| {
                                                t.parse::<u32>().ok()
                                            })
                                            .map(|n| {
                                                sign * (1i64 << n.min(30))
                                            });
                                        DerivedDelta::Var(
                                            if aux.contains("lsr")
                                                || aux.contains("asr")
                                                || aux.contains("ror")
                                                || aux.contains("rrx")
                                            {
                                                None
                                            } else {
                                                Some(scale.unwrap_or(sign))
                                            },
                                        )
                                    }
                                };
                                (base, adv)
                            })
                        }
                        Some(("prewb", _, _, aux)) => {
                            bracket_base(op_str).map(|base| {
                                (
                                    base,
                                    DerivedDelta::Known(
                                        aux.parse::<i64>().unwrap_or(0),
                                    ),
                                )
                            })
                        }
                        Some(("indexed", _, _, aux))
                            if aux.ends_with("wb") =>
                        {
                            bracket_base(op_str)
                                .map(|base| (base, DerivedDelta::Var(None)))
                        }
                        Some(("block", width, _, aux))
                            if aux.ends_with("wb") =>
                        {
                            reg_token(op_str)
                                .and_then(|(n, _)| reg_num(n))
                                .map(|base| {
                                    let sign = match mnemonic {
                                        "stmdb" | "stmfd" | "stmda"
                                        | "ldmdb" | "ldmda" => -1,
                                        _ => 1,
                                    };
                                    (base, DerivedDelta::Known(sign * width))
                                })
                        }
                        _ => None,
                    };
                if let Some((base, adv)) = wb {
                    let load_dest_wins = all_dests.contains(&base)
                        && matches!(
                            mnemonic,
                            "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh"
                                | "ldrd" | "ldm" | "ldmia" | "ldmfd"
                                | "ldmib" | "ldmda" | "ldmdb" | "pop"
                        );
                    if !load_dest_wins {
                        let entries = origin_of(base);
                        if !entries.is_empty() {
                            let advanced: Vec<DerivedEntry> = entries
                                .iter()
                                .map(|(pos, delta, _)| {
                                    let d = match (delta, &adv) {
                                        (
                                            DerivedDelta::Known(a),
                                            DerivedDelta::Known(b),
                                        ) => DerivedDelta::Known(a + b),
                                        (
                                            DerivedDelta::Known(0),
                                            DerivedDelta::Var(s),
                                        ) => DerivedDelta::Var(*s),
                                        (
                                            DerivedDelta::Var(s),
                                            DerivedDelta::Known(0),
                                        ) => DerivedDelta::Var(*s),
                                        _ => DerivedDelta::Var(None),
                                    };
                                    (*pos, d, true)
                                })
                                .collect();
                            assign.insert(base, advanced);
                        }
                    }
                }
            }
            // Slot load / spill-stack synthesis.
            let synth = |reg: u8| -> Vec<DerivedEntry> {
                let mut entries = Vec::new();
                if let Some(v) = spill_loaded.get(&reg) {
                    entries.push((*v as i64, DerivedDelta::Known(0), false));
                }
                if let Some(v) = stack_loaded.get(&reg) {
                    entries
                        .push((4 + *v, DerivedDelta::Known(0), false));
                }
                merge_derived_entries(entries)
            };
            if mnemonic == "ldr" {
                if let Some(d) =
                    dest_reg(mnemonic, op_str).and_then(reg_num)
                {
                    let slot_entries = derived_slot_coord(
                        op_str,
                        sp_delta_before,
                        fp_base,
                        r7fp_base,
                        &frame_base,
                    )
                    .and_then(|coord| derived_slots.get(&coord).cloned());
                    if let Some(entries) = slot_entries {
                        assign.insert(d, entries);
                    } else if just_loaded.contains(&d) {
                        let entries = synth(d);
                        if !entries.is_empty() {
                            assign.insert(d, entries);
                        }
                    }
                }
            } else if matches!(
                mnemonic,
                "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda"
                    | "ldmdb"
            ) {
                let base = if mnemonic == "pop" {
                    Some(13)
                } else {
                    reg_token(op_str).and_then(|(n, _)| reg_num(n))
                };
                if base == Some(13) {
                    let mut regs = parse_reg_list(op_str);
                    regs.sort_unstable();
                    for (i, r) in regs.iter().enumerate() {
                        let coord = 4 * i as i64 - sp_delta_before;
                        if let Some(entries) =
                            derived_slots.get(&coord).cloned()
                        {
                            assign.insert(*r, entries);
                        } else if just_loaded.contains(r) {
                            let entries = synth(*r);
                            if !entries.is_empty() {
                                assign.insert(*r, entries);
                            }
                        }
                    }
                }
            } else {
                for r in &just_loaded {
                    if !assign.contains_key(r) {
                        let entries = synth(*r);
                        if !entries.is_empty() {
                            assign.insert(*r, entries);
                        }
                    }
                }
            }
            // Apply: assigned registers keep origin, other
            // written registers clear it.
            let no_dest = matches!(
                mnemonic,
                "str" | "strb" | "strh" | "strd" | "stm" | "stmfd"
                    | "stmia" | "stmdb" | "stmib" | "stmda" | "push"
                    | "cmp" | "cmn" | "tst" | "teq" | "b" | "bl" | "bx"
                    | "blx"
            );
            if !no_dest {
                for r in &all_dests {
                    if !assign.contains_key(r) {
                        derived_origin.remove(r);
                    }
                }
            }
            for (r, entries) in assign {
                if entries.is_empty() {
                    derived_origin.remove(&r);
                } else {
                    derived_origin.insert(r, entries);
                }
            }
        }
        for r in &all_dests {
            if !just_loaded.contains(r) {
                stack_loaded.remove(r);
                spill_loaded.remove(r);
            }
            if !copy_set.contains(r) {
                copy_of.remove(r);
                copy_sub.remove(r);
            }
            if !frame_base_set.contains(r) {
                frame_base.remove(r);
            }
            if !synth_ptr_set.contains(r) {
                synth_ptr_regs.remove(r);
                synth_ptr_base.remove(r);
            }
        }
        // Return-value tracking.
        if dests.contains(&0) {
            r0_written_any = true;
            if copy_of.get(&0) == Some(&0)
                || spill_loaded.get(&0) == Some(&0)
                || (mnemonic == "mov"
                    && op_str
                        .split(',')
                        .nth(1)
                        .map(|t| reg_num(t.trim()) == Some(0))
                        .unwrap_or(false))
            {
                // r0 restored/copied back from incoming arg0.
                r0_last_kind = "arg0";
            } else if mnemonic == "mov" && op_str.contains('#') {
                let imm = parse_imm(op_str);
                r0_last_kind = if matches!(imm, Some(0 | 1)) {
                    if raw_mnemonic == "mov" { "const01" } else { "bool-condmov" }
                } else {
                    "const-other"
                };
            } else if mnemonic == "and" && parse_imm(op_str) == Some(1) {
                r0_last_kind = "bool-and1";
            } else if matches!(mnemonic, "ldr" | "ldrb" | "ldrh") && op_str.contains('[') {
                r0_last_kind = "field-load";
            } else if mnemonic == "mov"
                && op_str
                    .split(',')
                    .nth(1)
                    .map(|t| reg_num(t.trim()).is_some())
                    .unwrap_or(false)
            {
                r0_last_kind = "arg-copy";
            } else if mnemonic == "adr" {
                r0_last_kind = "ptr";
            } else if mnemonic == "add" && (op_str.contains(", sp") || op_str.contains(", pc")) {
                r0_last_kind = "ptr";
            } else {
                r0_last_kind = "other";
            }
        }
        // Calls.
        let mut is_call = false;
        if matches!(mnemonic, "bl" | "blx") {
            is_call = true;
        } else if mnemonic == "bx" && op_str.trim() != "lr" {
            let prev_is_mov_lr_pc = prev_raw_mnemonic
                .as_deref()
                .map(|m| base_mnemonic(m) == "mov")
                .unwrap_or(false)
                && prev_op_str.as_deref().map(|s| s.trim() == "lr, pc").unwrap_or(false);
            if prev_is_mov_lr_pc {
                is_call = true;
            } else {
                saw_tailcall = true;
                for r in 0..=3u8 {
                    if !written.contains(&r) {
                        live_at_call.insert(r);
                    }
                }
                break 'outer;
            }
        }
        if is_call {
            let live_here: Vec<u8> = (0..=3u8).filter(|r| !written.contains(r)).collect();
            for r in &live_here {
                live_at_call.insert(*r);
            }
            let is_indirect =
                mnemonic == "bx" || (mnemonic == "blx" && parse_imm(op_str).is_none());
            let mut edge_record: Option<String> = None;
            if is_indirect {
                for r in &live_here {
                    indirect_call_live.insert(*r);
                }
                let tgt_reg = reg_num(op_str.trim().split(',').next().unwrap_or("").trim());
                let tgt_const = tgt_reg
                    .and_then(|r| known_const.get(&r).copied())
                    .map(|v| v & 0xFFFFFFFF);
                let tgt_out = tgt_const
                    .map(|v| {
                        v >= 0x10000
                            && !(pe.image_base as i64 <= v && v < image_end_va(pe))
                    })
                    .unwrap_or(false);
                indirect_call_targets.push((tgt_reg, tgt_const, tgt_out));
                let tgt_origin = match tgt_reg {
                    None => "other".to_string(),
                    Some(r) => {
                        if let Some(o) = reg_origin.get(&r) {
                            o.clone()
                        } else if !written.contains(&r) {
                            "incoming".into()
                        } else {
                            "other".into()
                        }
                    }
                };
                edge_record = Some(format!(
                    "indirect:{}:{}:{}:{}",
                    tgt_origin,
                    tgt_reg
                        .and_then(|r| reg_iat_slot.get(&r).copied())
                        .unwrap_or(-1),
                    tgt_reg.map(|r| r as i64).unwrap_or(-1),
                    tgt_const.unwrap_or(-1)
                ));
                indirect_call_target_origins.push(tgt_origin);
            }
            let mut tgt_here: Option<i64> = None;
            if matches!(mnemonic, "bl" | "blx") {
                let tgt_imm = parse_imm(op_str);
                match tgt_imm {
                    Some(t) if pe.image_base as i64 <= t && t < image_end_va(pe) => {
                        tgt_here = Some(t);
                        call_targets.push(t);
                    }
                    _ => {
                        unresolved_calls += 1;
                    }
                }
            } else if mnemonic == "bx" {
                unresolved_calls += 1;
            }
            call_live.push((tgt_here, live_here));
            call_const_regs.push((
                tgt_here,
                (0..=3u8).filter(|r| known_const.contains_key(r)).collect(),
            ));
            call_synth_addr_regs.push((
                tgt_here,
                (0..=3u8).filter(|r| synth_ptr_regs.contains(r)).collect(),
            ));
            let mut origin_here: Vec<Option<u8>> = Vec::new();
            for r in 0..=3u8 {
                if let Some(v) = copy_of.get(&r) {
                    origin_here.push(Some(*v));
                } else if let Some(v) = spill_loaded.get(&r) {
                    origin_here.push(Some(*v));
                } else if !written.contains(&r) {
                    origin_here.push(Some(r));
                } else {
                    origin_here.push(None);
                }
            }
            // Origin-null reason census + extended identity
            // (cycle 232, P85 record-only): classify each
            // r0-r3 entry against the parallel identity maps
            // the existing origin does not consult, and record
            // the unified identity entries.  Reads only; no
            // existing map or decision is modified.  Identity
            // is suppressed for call-clobbered registers whose
            // stack/spill/x maps the existing call handling
            // leaves stale.
            {
                let mut reasons: Vec<String> = Vec::new();
                let mut exts: Vec<String> = Vec::new();
                for r in 0..=3u8 {
                    let ident_live = !ext_clobbered.contains(&r);
                    if let Some(pos) = origin_here[r as usize] {
                        reasons.push(format!("origin:{pos}"));
                    } else {
                        let mut flags: Vec<String> = Vec::new();
                        if ident_live {
                            if let Some(v) = stack_loaded.get(&r) {
                                flags.push(format!("stack:{}", 4 + *v));
                            }
                            if let Some(es) = derived_origin.get(&r) {
                                for (pos, delta, _derived) in es {
                                    let d = match delta {
                                        DerivedDelta::Known(n) => {
                                            n.to_string()
                                        }
                                        DerivedDelta::Var(_) => {
                                            "var".to_string()
                                        }
                                    };
                                    flags.push(
                                        format!("derived:{pos}:{d}"),
                                    );
                                }
                            }
                            if let Some(vs) = x_origin.get(&r) {
                                for pos in vs {
                                    flags.push(format!("x:{pos}"));
                                }
                            }
                        }
                        if known_const.contains_key(&r) {
                            flags.push("const".into());
                        }
                        if synth_ptr_regs.contains(&r) {
                            flags.push("synth".into());
                        }
                        if frame_base.contains_key(&r) {
                            flags.push("frame".into());
                        }
                        if let Some(kind) = reg_origin.get(&r) {
                            flags.push(format!("regorig:{kind}"));
                        }
                        if flags.is_empty() {
                            flags.push("unknown".into());
                        }
                        reasons.push(flags.join("+"));
                    }
                    let mut es = if ident_live {
                        derived_origin_entries(
                            r,
                            &written,
                            &derived_origin,
                            &stack_loaded,
                            &spill_loaded,
                            &copy_of,
                        )
                    } else {
                        Vec::new()
                    };
                    if ident_live {
                        if let Some(vs) = x_origin.get(&r) {
                            for pos in vs {
                                if !es.iter().any(|e| e.0 == *pos) {
                                    es.push((
                                        *pos,
                                        DerivedDelta::Var(None),
                                        true,
                                    ));
                                }
                            }
                        }
                    }
                    es.sort_by_key(|e| e.0);
                    if es.is_empty() {
                        exts.push("-".into());
                    } else {
                        exts.push(
                            es.iter()
                                .map(|(pos, delta, _)| {
                                    let d = match delta {
                                        DerivedDelta::Known(n) => {
                                            n.to_string()
                                        }
                                        DerivedDelta::Var(_) => {
                                            "var".to_string()
                                        }
                                    };
                                    format!("{pos}:{d}")
                                })
                                .collect::<Vec<_>>()
                                .join("+"),
                        );
                    }
                }
                call_arg_origin_reason.push(reasons.join(","));
                call_arg_origin_ext.push(exts.join(","));
            }
            call_arg_origin.push((tgt_here, origin_here));
            call_edge_record.push(edge_record.unwrap_or_else(|| {
                if tgt_here.is_some() {
                    "direct".into()
                } else {
                    "direct-unresolved".into()
                }
            }));
            let mut bases_here: Vec<(u8, i64)> = Vec::new();
            let mut synth_sorted: Vec<u8> = synth_ptr_regs.iter().copied().collect();
            synth_sorted.sort_unstable();
            for r in synth_sorted {
                if let Some(b) = synth_ptr_base.get(&r).copied() {
                    let num = b + sp_delta;
                    if num < 0 || num % 4 != 0 {
                        continue;
                    }
                    bases_here.push((r, num / 4));
                }
            }
            call_synth_addr_bases.push((tgt_here, bases_here));
            let mut stores_here: Vec<(i64, String, Option<i64>)> = Vec::new();
            for (simm, sdelta, sk, sd) in &stack_stores_raw {
                let off = simm - sdelta + sp_delta;
                if off >= 0 && off % 4 == 0 {
                    stores_here.push((off / 4, sk.clone(), *sd));
                }
            }
            call_stack_stores.push((tgt_here, stores_here));
            written.extend(0..=3u8);
            for r in 0..=3u8 {
                known_const.remove(&r);
                frame_base.remove(&r);
                copy_of.remove(&r);
                copy_sub.remove(&r);
                synth_ptr_regs.remove(&r);
                synth_ptr_base.remove(&r);
                reg_iat_slot.remove(&r);
                derived_origin.remove(&r);
            }
            r0_last_kind = "call-result";
            r0_written_any = true;
        }
        // Returns.
        let mut is_return = false;
        if mnemonic == "bx" && op_str.trim() == "lr" {
            is_return = true;
        } else if matches!(mnemonic, "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda" | "ldmdb")
            && parse_reg_list(op_str).contains(&15)
        {
            is_return = true;
        } else if mnemonic == "mov" && op_str.trim() == "pc, lr" {
            is_return = true;
        }
        if is_return {
            oc.saw_return = true;
            return_kinds.push(r0_last_kind);
            return_kinds_detail.push(r0_last_kind.to_string());
            if matches!(
                raw_mnemonic,
                "bx" | "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmib" | "ldmda" | "ldmdb" | "mov"
            ) {
                if let Some(snap) = &resume_snap {
                    let resume = cond_targets.iter().any(|t| {
                        pe.image_base as i64 + rva < *t
                            && *t < pe.image_base as i64 + end_rva
                            && insn_vas.contains(t)
                    });
                    if resume {
                        r0_last_kind = snap.r0_kind;
                        sp_delta = snap.sp_delta;
                        written = snap.written.clone();
                        known_const = snap.known_const.clone();
                        spill_loaded = snap.spill_loaded.clone();
                        stack_loaded = snap.stack_loaded.clone();
                        written_all = snap.written_all.clone();
                        copy_of = snap.copy_of.clone();
                        synth_ptr_regs = snap.synth_ptr_regs.clone();
                        synth_ptr_base = snap.synth_ptr_base.clone();
                        copy_sub = snap.copy_sub.clone();
                        derived_origin = snap.derived_origin.clone();
                        derived_slots = snap.derived_slots.clone();
                        ext_clobbered = snap.ext_clobbered.clone();
                        prev_raw_mnemonic = Some(raw_mnemonic.to_string());
                        prev_op_str = Some(op_str.to_string());
                        continue 'outer;
                    }
                }
                break 'outer;
            }
            prev_raw_mnemonic = Some(raw_mnemonic.to_string());
            prev_op_str = Some(op_str.to_string());
            continue 'outer;
        }
        if raw_mnemonic == "b" && rva_off > 0 {
            let tgt = branch_target(pe, rva, op_str);
            let inside = tgt
                .map(|t| {
                    pe.image_base as i64 + start <= t && t < pe.image_base as i64 + end_rva
                })
                .unwrap_or(false);
            if !inside {
                tail_b_target_va = tgt;
                tail_b_setup_const =
                    (0..=3u8).filter(|r| known_const.contains_key(r)).collect();
                tail_b_setup_written =
                    (0..=3u8).filter(|r| written.contains(r)).collect();
                break 'outer;
            }
        }
        // Extended-identity clobber tracking (cycle 232):
        // a call clobbers r0-r3; any other write to a
        // register re-establishes its identity state.
        if is_call {
            ext_clobbered.extend(0..=3u8);
        } else {
            for r in &all_dests {
                ext_clobbered.remove(r);
            }
        }
        prev_raw_mnemonic = Some(raw_mnemonic.to_string());
        prev_op_str = Some(op_str.to_string());
    }

    oc.frame_bytes = sp_delta;
    oc.arg_deref = arg_deref.into_iter().collect();
    oc.arg_deref_subidx = arg_deref_subidx.into_iter().collect();
    oc.arg_deref_detail = arg_deref_detail.into_iter().collect();
    oc.arg_deref_x_detail = arg_deref_x_detail.into_iter().collect();
    oc.arg_deref_derived_detail =
        arg_deref_derived_detail.into_iter().collect();
    oc.arg_deref_derived_rebase =
        arg_deref_derived_rebase.into_iter().collect();
    oc.arg_deref_loop_detail =
        arg_deref_loop_detail.into_iter().collect();
    oc.return_kinds_detail = return_kinds_detail;
    oc.arg_atomic = arg_atomic.into_iter().collect();
    oc.arg_branch_cond = arg_branch_cond.into_iter().collect();
    oc.stack_ptr = stack_ptr.into_iter().collect();
    oc.arg_arith = arg_arith.into_iter().collect();
    oc.arg_call = arg_call.into_iter().collect();
    oc.arg_test0 = arg_test0.into_iter().collect();
    oc.arg_arith_detail = arg_arith_detail.into_iter().collect();
    oc.arg_test0_ext = arg_test0_ext.into_iter().collect();
    oc.arg_signed = arg_signed.into_iter().collect();
    oc.arg_unsigned = arg_unsigned.into_iter().collect();
    oc.stack_sources = stack_sources.into_iter().collect();
    if let Some(m) = read_before_write.iter().max() {
        oc.argc_reg = Some(*m as i64 + 1);
    }
    oc.argc_stack = if max_stack_arg >= 0 { max_stack_arg + 1 } else { 0 };
    if oc.argc_reg.is_some() || oc.argc_stack != 0 {
        oc.argc = Some(apcs_total_argc(oc.argc_reg, oc.argc_stack));
    }
    oc.rbw_regs = read_before_write.iter().copied().collect();
    oc.live_at_call = live_at_call.into_iter().collect();
    oc.indirect_call_live = indirect_call_live.into_iter().collect();
    oc.indirect_call_targets = indirect_call_targets;
    oc.indirect_call_target_origins = indirect_call_target_origins;
    oc.call_live = call_live;
    oc.call_const_regs = call_const_regs;
    oc.call_synth_addr_regs = call_synth_addr_regs;
    oc.call_arg_origin = call_arg_origin;
    oc.call_edge_record = call_edge_record;
    oc.call_arg_origin_reason = call_arg_origin_reason;
    oc.call_arg_origin_ext = call_arg_origin_ext;
    oc.call_synth_addr_bases = call_synth_addr_bases;
    oc.call_stack_stores = call_stack_stores;
    oc.tail_b_target_va = tail_b_target_va;
    oc.tail_b_setup_const = tail_b_setup_const;
    oc.tail_b_setup_written = tail_b_setup_written;
    call_targets.sort_unstable();
    call_targets.dedup();
    oc.call_targets = call_targets;
    oc.unresolved_calls = unresolved_calls;
    oc.marshal_shape = marshal_shape;
    oc.spill_addrtake_slots = spill_addrtake_slots.into_iter().collect();
    oc.saw_tailcall = saw_tailcall;
    oc.n_insns = scanned;
    oc.sealed_zero = read_before_write.is_empty()
        && max_stack_arg < 0
        && !oc.is_thunk
        && !oc.is_tailcall_alias
        && oc.live_at_call.is_empty()
        && !saw_tailcall
        && oc.saw_return;
    oc.is_stub = !oc.is_thunk
        && !oc.is_tailcall_alias
        && read_before_write.is_empty()
        && max_stack_arg < 0
        && oc.saw_return
        && oc.n_insns <= 8;
    oc.wrapper_shape = if oc.is_thunk {
        "thunk".into()
    } else if oc.is_tailcall_alias {
        "tailcall-alias".into()
    } else if oc.is_stub {
        "stub".into()
    } else {
        "none".into()
    };
    oc.returns_value = r0_written_any;
    if !return_kinds.is_empty() {
        oc.returns_boolish = return_kinds
            .iter()
            .all(|k| matches!(*k, "const01" | "bool-condmov"));
        oc.returns_ptr = return_kinds.iter().all(|k| *k == "ptr");
        oc.returns_arg0 = return_kinds.iter().all(|k| *k == "arg0");
    }
}

/// `mov rD, (sp|r13|fp|r11|r7)` exact -> (dst, base reg num).
fn mov_frame_base(op: &str) -> Option<(u8, u8)> {
    let (a, rest) = reg_token(op)?;
    if !a.starts_with('r') {
        return None;
    }
    let rest = rest.trim_start().strip_prefix(',')?;
    let (b, rest) = reg_token(rest)?;
    if !rest.trim().is_empty() {
        return None;
    }
    let base = match b {
        "sp" | "r13" => 13,
        "fp" | "r11" => 11,
        "r7" => 7,
        _ => return None,
    };
    Some((reg_num(a)?, base))
}

/// `add rD, (sp|r13|fp|r11|r7), #` -> (dst, base reg num).
fn add_frame_base(op: &str) -> Option<(u8, u8)> {
    let (a, rest) = reg_token(op)?;
    if !a.starts_with('r') {
        return None;
    }
    let rest = rest.trim_start().strip_prefix(',')?;
    let (b, rest) = reg_token(rest)?;
    let base = match b {
        "sp" | "r13" => 13,
        "fp" | "r11" => 11,
        "r7" => 7,
        _ => return None,
    };
    let rest = rest.trim_start().strip_prefix(',')?.trim_start();
    if !rest.starts_with('#') {
        return None;
    }
    Some((reg_num(a)?, base))
}

/// `add rD, (sp|r13), #` -> dst.
fn add_sp_dest(op: &str) -> Option<u8> {
    let (dst, base) = add_frame_base(op)?;
    if base == 13 {
        Some(dst)
    } else {
        None
    }
}

/// `mov rD, (sp|r13)` exact -> dst.
fn mov_sp_dest(op: &str) -> Option<u8> {
    let (dst, base) = mov_frame_base(op)?;
    if base == 13 {
        Some(dst)
    } else {
        None
    }
}

#[cfg(test)]
mod indirect_edge_tests {
    use super::*;
    use crate::pe::Section;

    fn pe() -> PEFile {
        PEFile {
            machine: 0x1c0,
            characteristics: 0,
            timestamp: 0,
            image_base: 0x10000,
            entry_rva: 0,
            subsystem: 0,
            subsystem_major: 0,
            subsystem_minor: 0,
            image_major: 0,
            image_minor: 0,
            sections: vec![Section {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x4000,
                raw_size: 0x4000,
                raw_offset: 0,
                characteristics: 0,
            }],
            exports: Vec::new(),
            export_base: 1,
            export_dll_name: String::new(),
            imports: Vec::new(),
            has_resources: false,
            has_debug: false,
            data_directories: Vec::new(),
        }
    }

    fn scan(words: &[u32], literal_at: usize, literal: u32) -> OwnCode {
        let mut data = vec![0u8; 0x4000];
        for (i, w) in words.iter().enumerate() {
            data[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        data[literal_at..literal_at + 4]
            .copy_from_slice(&literal.to_le_bytes());
        scan_function_owncode(&pe(), &data, 0x1000, 0x1000 + 4 * words.len() as u32, false)
    }

    #[test]
    fn iat_slot_indirect_edge_recorded() {
        // ldr r3,[pc,#12]; ldr r3,[r3]; blx r3; bx lr
        // literal at data offset 0x14 holds slot VA 0x12000.
        let oc = scan(
            &[0xE59F300C, 0xE5933000, 0xE12FFF33, 0xE12FFF1E],
            0x14,
            0x12000,
        );
        assert_eq!(oc.call_edge_record.len(), oc.call_arg_origin.len());
        assert_eq!(
            oc.call_edge_record,
            vec!["indirect:pc_literal_deref:73728:3:-1".to_string()]
        );
    }

    #[test]
    fn iat_slot_survives_mov_copy() {
        // ldr r3,[pc,#16]; ldr r3,[r3]; mov r2,r3; blx r2; bx lr
        let oc = scan(
            &[0xE59F3010, 0xE5933000, 0xE1A02003, 0xE12FFF32, 0xE12FFF1E],
            0x18,
            0x12004,
        );
        assert_eq!(
            oc.call_edge_record,
            vec!["indirect:pc_literal_deref:73732:2:-1".to_string()]
        );
    }

    #[test]
    fn iat_slot_cleared_by_overwrite() {
        // ldr r3,[pc,#16]; ldr r3,[r3]; mov r3,#0; blx r3; bx lr
        let oc = scan(
            &[0xE59F3010, 0xE5933000, 0xE3A03000, 0xE12FFF33, 0xE12FFF1E],
            0x18,
            0x12000,
        );
        assert_eq!(oc.call_edge_record.len(), 1);
        assert!(
            oc.call_edge_record[0].contains(":-1:3:"),
            "{:?}",
            oc.call_edge_record
        );
    }

    #[test]
    fn x_detail_indexed_postidx_prewb_block() {
        // ldr r1,[r0,r2,lsl #2]; strb r1,[r0],#1;
        // ldr r1,[r0,#4]!; ldmia r0!,{r1,r2}; bx lr
        // r0 is arg0 base throughout (writeback writes r0, so
        // later accesses attribute via written_before exclusion:
        // only accesses before the first writeback count).
        let oc = scan(
            &[0xE7901102, 0xE4C01001, 0xE5901004, 0xE8B00006, 0xE12FFF1E],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_x_detail.contains(&"0:indexed:4:r:idx+lsl2".to_string()),
            "{:?}",
            oc.arg_deref_x_detail
        );
        assert!(
            oc.arg_deref_x_detail.contains(&"0:postidx:1:w:1".to_string()),
            "{:?}",
            oc.arg_deref_x_detail
        );
    }

    #[test]
    fn x_detail_block_and_prewb_attribution() {
        // ldmia r1!,{r2,r3} (arg1 block read, width 8);
        // str r2,[r0,#8]! (arg0 prewb write); bx lr
        let oc = scan(&[0xE8B1000C, 0xE5A02008, 0xE12FFF1E], 0x40, 0);
        assert!(
            oc.arg_deref_x_detail.contains(&"1:block:8:r:iawb".to_string()),
            "{:?}",
            oc.arg_deref_x_detail
        );
        assert!(
            oc.arg_deref_x_detail.contains(&"0:prewb:4:w:8".to_string()),
            "{:?}",
            oc.arg_deref_x_detail
        );
        // Plain [rn,#imm] is not channel X.
        let oc2 = scan(&[0xE5901004, 0xE12FFF1E], 0x40, 0);
        assert!(oc2.arg_deref_x_detail.is_empty(), "{:?}", oc2.arg_deref_x_detail);
        assert_eq!(oc2.arg_deref_detail, vec!["0:4:4:r".to_string()]);
    }

    #[test]
    fn x_detail_writeback_base_origin_survives() {
        // strb r1,[r0],#1; ldr r1,[r0,r2]; bx lr
        // The post-index writeback writes r0, but it is still
        // arg0 advanced: the indexed access must attribute.
        let oc = scan(&[0xE4C01001, 0xE7901002, 0xE12FFF1E], 0x40, 0);
        assert!(
            oc.arg_deref_x_detail.contains(&"0:postidx:1:w:1".to_string()),
            "{:?}",
            oc.arg_deref_x_detail
        );
        assert!(
            oc.arg_deref_x_detail.contains(&"0:indexed:4:r:idx+".to_string()),
            "{:?}",
            oc.arg_deref_x_detail
        );
        // Overwrite clears origin: strb r1,[r0],#1; mov r0,#0;
        // ldr r1,[r0,r2]; bx lr -> no indexed attribution.
        let oc2 = scan(
            &[0xE4C01001, 0xE3A00000, 0xE7901002, 0xE12FFF1E],
            0x40,
            0,
        );
        assert!(
            !oc2.arg_deref_x_detail.iter().any(|d| d.contains("indexed")),
            "{:?}",
            oc2.arg_deref_x_detail
        );
    }

    #[test]
    fn derived_imm_and_reg_attribution() {
        // add r4,r0,#8; str r1,[r4]; bx lr
        let oc = scan(&[0xE2804008, 0xE5841000, 0xE12FFF1E], 0x40, 0);
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:8:4:w:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // add r4,r0,r2,lsl #2; ldr r1,[r4]; bx lr
        let oc = scan(&[0xE0804102, 0xE5941000, 0xE12FFF1E], 0x40, 0);
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:var4:4:r:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // sub r4,r0,r2; ldr r1,[r4]; bx lr
        let oc = scan(&[0xE0404002, 0xE5941000, 0xE12FFF1E], 0x40, 0);
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:var-1:4:r:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // Cumulative: add r4,r0,#4; add r4,r4,#4; ldr r1,[r4,#-4]
        let oc = scan(
            &[0xE2804004, 0xE2844004, 0xE5141004, 0xE12FFF1E],
            0x40,
            0,
        );
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:4:4:r:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // Net-zero plain is not recorded: add r4,r0,#4;
        // ldr r1,[r4,#-4]; bx lr
        let oc = scan(&[0xE2804004, 0xE5141004, 0xE12FFF1E], 0x40, 0);
        assert!(
            oc.arg_deref_derived_detail.is_empty(),
            "{:?}",
            oc.arg_deref_derived_detail
        );
    }

    #[test]
    fn derived_stack_spill_writeback_propagation() {
        // sub sp,sp,#16; ldr r4,[sp,#16] (stack arg pos4);
        // add r4,r4,#4; ldr r1,[r4]; add sp,sp,#16; bx lr
        let oc = scan(
            &[
                0xE24DD010, 0xE59D4010, 0xE2844004, 0xE5941000, 0xE28DD010,
                0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["4:4:4:r:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // Store-load: sub sp,sp,#4; str r0,[sp]; ldr r4,[sp];
        // add r4,r4,#8; str r1,[r4]; add sp,sp,#4; bx lr
        let oc = scan(
            &[
                0xE24DD004, 0xE58D0000, 0xE59D4000, 0xE2844008, 0xE5841000,
                0xE28DD004, 0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:8:4:w:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // Derived flag survives store-load: add r4,r0,#8;
        // sub sp,sp,#4; str r4,[sp]; ldr r5,[sp]; ldr r1,[r5];
        // add sp,sp,#4; bx lr
        let oc = scan(
            &[
                0xE2804008, 0xE24DD004, 0xE58D4000, 0xE59D5000, 0xE5951000,
                0xE28DD004, 0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:8:4:r:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // Writeback advance: strb r1,[r0],#1; ldr r1,[r0]; bx lr
        let oc = scan(&[0xE4C01001, 0xE5901000, 0xE12FFF1E], 0x40, 0);
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:1:4:r:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
    }

    #[test]
    fn derived_join_clear_and_nonattribution() {
        // Join widening: mov r4,r0; cmp r1,#0; beq +0 (to ldr);
        // add r4,r4,#4; ldr r1,[r4]; bx lr
        let oc = scan(
            &[
                0xE1A04000, 0xE3510000, 0x0A000000, 0xE2844004, 0xE5941000,
                0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:var:4:r:plain".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // Overwrite clears: add r4,r0,#8; mov r4,#0; ldr r1,[r4]
        let oc = scan(
            &[0xE2804008, 0xE3A04000, 0xE5941000, 0xE12FFF1E],
            0x40,
            0,
        );
        assert!(oc.arg_deref_derived_detail.is_empty());
        // Plain direct / copy-only accesses are not derived.
        let oc = scan(&[0xE5901004, 0xE12FFF1E], 0x40, 0);
        assert!(oc.arg_deref_derived_detail.is_empty());
        let oc = scan(&[0xE1A04000, 0xE5941004, 0xE12FFF1E], 0x40, 0);
        assert!(oc.arg_deref_derived_detail.is_empty());
        // Large sub is rebasing: sub r4,r0,#4096; ldr r1,[r4]
        let oc = scan(&[0xE2404A01, 0xE5941000, 0xE12FFF1E], 0x40, 0);
        assert!(oc.arg_deref_derived_detail.is_empty());
        assert_eq!(
            oc.arg_deref_derived_rebase,
            vec!["0:4096".to_string()],
            "{:?}",
            oc.arg_deref_derived_rebase
        );
        // Call clobbers r0-r3 origin: add r0,r0,#8; bl +0;
        // ldr r1,[r0]; bx lr
        let oc = scan(
            &[0xE2800008, 0xEB000000, 0xE5901000, 0xE12FFF1E],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_derived_detail.is_empty(),
            "{:?}",
            oc.arg_deref_derived_detail
        );
        // Indexed through derived base: add r4,r0,#4;
        // ldr r1,[r4,r2]; bx lr (known offset + index widens
        // the scale away: delta is var, not var1)
        let oc = scan(&[0xE2804004, 0xE7941002, 0xE12FFF1E], 0x40, 0);
        assert_eq!(
            oc.arg_deref_derived_detail,
            vec!["0:var:4:r:indexed".to_string()],
            "{:?}",
            oc.arg_deref_derived_detail
        );
    }

    #[test]
    fn loop_shape_term_read_and_write() {
        // loop: ldrb r1,[r0],#1; cmp r1,#0; bne loop; bx lr
        let oc = scan(
            &[0xE4D01001, 0xE3510000, 0x1AFFFFFC, 0xE12FFF1E],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"0:1:r:term".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        // Copy form: loop: ldrb r2,[r1],#1; strb r2,[r0],#1;
        // cmp r2,#0; bne loop; bx lr
        let oc = scan(
            &[
                0xE4D12001, 0xE4C02001, 0xE3520000, 0x1AFFFFFB,
                0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"0:1:w:term".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"1:1:r:term".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
    }

    #[test]
    fn loop_shape_count_fixed_single_loop() {
        // Count: mov r2,#0; loop: strb r3,[r0],#1;
        // add r2,r2,#1; cmp r2,r1; blt loop; bx lr
        // (immediate start but register bound: count, not fixed)
        let oc = scan(
            &[
                0xE3A02000, 0xE4C03001, 0xE2822001, 0xE1520001,
                0xBAFFFFFB, 0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"0:1:w:count".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        assert!(
            !oc.arg_deref_loop_detail
                .iter()
                .any(|d| d.ends_with(":fixed")),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        // Fixed: mov r2,#16; loop: strb r3,[r0],#1;
        // subs r2,r2,#1; bne loop; bx lr
        let oc = scan(
            &[
                0xE3A02010, 0xE4C03001, 0xE2522001, 0x1AFFFFFC,
                0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"0:1:w:fixed".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        // Single: strb r1,[r0]; bx lr
        let oc = scan(&[0xE5C01000, 0xE12FFF1E], 0x40, 0);
        assert_eq!(
            oc.arg_deref_loop_detail,
            vec!["0:1:w:single".to_string()],
            "{:?}",
            oc.arg_deref_loop_detail
        );
        // Unclassified loop: loop: strb r1,[r0],#1; b loop; bx lr
        let oc = scan(
            &[0xE4C01001, 0xEAFFFFFD, 0xE12FFF1E],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"0:1:w:loop".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
    }

    #[test]
    fn loop_shape_nonattribution_and_nesting() {
        // Overwrite clears origin: mov r0,#0; strb r1,[r0]; bx lr
        let oc = scan(&[0xE3A00000, 0xE5C01000, 0xE12FFF1E], 0x40, 0);
        assert!(
            oc.arg_deref_loop_detail.is_empty(),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        // Call clobbers r0-r3: bl +0; strb r1,[r0]; bx lr
        let oc = scan(&[0xEB000000, 0xE5C01000, 0xE12FFF1E], 0x40, 0);
        assert!(
            oc.arg_deref_loop_detail.is_empty(),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        // Nested: outer term loop over arg1, inner count loop
        // writing arg0; the write takes the innermost shape.
        // outer: ldrb r2,[r1],#1; mov r4,#0;
        // inner: strb r2,[r0],#1; add r4,r4,#1; cmp r4,r3;
        // blt inner; cmp r2,#0; bne outer; bx lr
        let oc = scan(
            &[
                0xE4D12001, 0xE3A04000, 0xE4C02001, 0xE2844001,
                0xE1540003, 0xBAFFFFFB, 0xE3520000, 0x1AFFFFF7,
                0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"0:1:w:count".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        assert!(
            oc.arg_deref_loop_detail
                .contains(&"1:1:r:term".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
        assert!(
            !oc.arg_deref_loop_detail
                .contains(&"0:1:w:term".to_string()),
            "{:?}",
            oc.arg_deref_loop_detail
        );
    }

    #[test]
    fn origin_reason_derived_and_const() {
        // ldr r1,[r0],#4; mov r2,#0; bl +0; bx lr
        // r0 is arg0 advanced by writeback: existing origin
        // keeps Some(0) with the delta lost (same for a plain
        // add r0,r0,#8 copy-evidence form), ext preserves
        // delta 4.  r1 is a field load, r2 a constant, r3 an
        // unwritten origin.
        let oc = scan(
            &[0xE4901004, 0xE3A02000, 0xEB000000, 0xE12FFF1E],
            0x40,
            0,
        );
        assert_eq!(oc.call_arg_origin.len(), 1);
        assert_eq!(oc.call_arg_origin[0].1[0], Some(0));
        let reason = &oc.call_arg_origin_reason[0];
        let entries: Vec<&str> = reason.split(',').collect();
        assert_eq!(entries[0], "origin:0", "{reason}");
        let ext: Vec<&str> =
            oc.call_arg_origin_ext[0].split(',').collect();
        assert_eq!(ext[0], "0:4", "{ext:?}");
        assert!(!entries[1].contains("derived"), "{reason}");
        assert!(entries[2].contains("const"), "{reason}");
        assert_eq!(entries[3], "origin:3");
    }

    #[test]
    fn origin_reason_overwrite_and_field_load_not_attributed() {
        // add r0,r0,#8; mov r0,#0; bl +0; bx lr: the
        // constant overwrite must clear derived identity.
        let oc = scan(
            &[0xE2800008, 0xE3A00000, 0xEB000000, 0xE12FFF1E],
            0x40,
            0,
        );
        let entries: Vec<&str> =
            oc.call_arg_origin_reason[0].split(',').collect();
        assert!(!entries[0].contains("derived"), "{entries:?}");
        assert!(entries[0].contains("const"), "{entries:?}");
        // ldr r0,[r1]; bl +0; bx lr: field load is not
        // arg identity.
        let oc = scan(&[0xE5910000, 0xEB000000, 0xE12FFF1E], 0x40, 0);
        let entries: Vec<&str> =
            oc.call_arg_origin_reason[0].split(',').collect();
        assert!(!entries[0].contains("derived"), "{entries:?}");
        assert!(!entries[0].contains("stack"), "{entries:?}");
        assert!(!entries[0].contains("x:"), "{entries:?}");
    }

    #[test]
    fn origin_ext_derived_delta_and_stack() {
        // add r0,r0,#8; bl +0; bx lr: existing origin keeps
        // Some(0) (copy evidence) but ext preserves delta 8.
        let oc = scan(&[0xE2800008, 0xEB000000, 0xE12FFF1E], 0x40, 0);
        assert_eq!(oc.call_arg_origin[0].1[0], Some(0));
        let entries: Vec<&str> =
            oc.call_arg_origin_ext[0].split(',').collect();
        assert_eq!(entries[0], "0:8", "{entries:?}");
        // push {lr}; ldr r0,[sp,#4]; bl +0; bx lr: stack
        // argument pos4 identity, existing origin null.
        let oc = scan(
            &[0xE92D4000, 0xE59D0004, 0xEB000000, 0xE12FFF1E],
            0x40,
            0,
        );
        assert_eq!(oc.call_arg_origin[0].1[0], None);
        let entries: Vec<&str> =
            oc.call_arg_origin_ext[0].split(',').collect();
        assert_eq!(entries[0], "4:0", "{entries:?}");
    }

    #[test]
    fn origin_ext_clobber_and_field_load_not_attributed() {
        // push {lr}; ldr r0,[sp,#4]; bl +0; bl +0; bx lr:
        // after the first call r0 is clobbered, so the stale
        // stack identity must not be claimed at the second.
        let oc = scan(
            &[
                0xE92D4000, 0xE59D0004, 0xEB000000, 0xEB000000,
                0xE12FFF1E,
            ],
            0x40,
            0,
        );
        assert_eq!(oc.call_arg_origin_ext.len(), 2);
        let second: Vec<&str> =
            oc.call_arg_origin_ext[1].split(',').collect();
        assert_eq!(second[0], "-", "{second:?}");
        // ldr r0,[r1]; bl +0; bx lr: field load, no identity.
        let oc = scan(&[0xE5910000, 0xEB000000, 0xE12FFF1E], 0x40, 0);
        let entries: Vec<&str> =
            oc.call_arg_origin_ext[0].split(',').collect();
        assert_eq!(entries[0], "-", "{entries:?}");
        // mov r0,#0; bl +0; bx lr: constant, no identity.
        let oc = scan(&[0xE3A00000, 0xEB000000, 0xE12FFF1E], 0x40, 0);
        let entries: Vec<&str> =
            oc.call_arg_origin_ext[0].split(',').collect();
        assert_eq!(entries[0], "-", "{entries:?}");
    }

    #[test]
    fn direct_edge_recorded() {
        // bl +0 (to next insn region, in image); bx lr
        let oc = scan(&[0xEB000000, 0xE12FFF1E], 0x40, 0);
        assert_eq!(oc.call_edge_record, vec!["direct".to_string()]);
    }
}
