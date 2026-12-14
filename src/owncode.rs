//! Own-code scan helpers: Rust port of the text-level helpers in
//! `extract/infer_common.py` (dest/read registers, immediate
//! parsing, body fingerprints, dispatcher-code detector).
//!
//! These operate on (mnemonic, op_str) text exactly like the
//! Python original, fed by our decoder + operand formatter, so the
//! scan port can translate the Python logic literally. Golden:
//! fingerprints over every .pdata body match Python.

use crate::arm::base_mnemonic;
use std::collections::{HashMap, HashSet};

pub fn reg_num(name: &str) -> Option<u8> {
    if let Some(rest) = name.strip_prefix('r') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return rest.parse().ok();
        }
    }
    match name {
        "lr" => Some(14),
        "pc" => Some(15),
        "sp" => Some(13),
        "ip" => Some(12),
        "fp" => Some(11),
        "sl" => Some(10),
        "sb" => Some(9),
        _ => None,
    }
}

pub fn parse_reg_list(op_str: &str) -> Vec<u8> {
    let start = match op_str.find('{') {
        Some(i) => i,
        None => return Vec::new(),
    };
    let end = match op_str[start..].find('}') {
        Some(i) => start + i,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for part in op_str[start + 1..end].split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            if let (Some(na), Some(nb)) = (reg_num(a.trim()), reg_num(b.trim())) {
                out.extend(na..=nb);
                continue;
            }
        }
        if let Some(n) = reg_num(part) {
            out.push(n);
        }
    }
    out
}

const NO_DEST: &[&str] = &[
    "str", "strb", "strh", "stm", "stmfd", "stmia", "stmdb", "stmib", "stmda", "push",
    "cmp", "cmn", "tst", "teq", "b", "bl", "bx",
];
const BLOCK_LOAD: &[&str] = &["ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb", "pop"];
const MULTI_DEST: &[&str] = &["smull", "umull", "smlal", "umlal"];

fn first_operand_reg(op_str: &str) -> Option<&str> {
    // ^\s*(r\d+|lr|pc|sp|ip|fp|sl|sb)\s*(?:,|\])
    let s = op_str.trim_start();
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric()))
        .unwrap_or(s.len());
    let name = &s[..end];
    if reg_num(name).is_none() {
        return None;
    }
    let rest = s[end..].trim_start();
    if rest.starts_with(',') || rest.starts_with(']') {
        Some(name)
    } else {
        None
    }
}

pub fn dest_regs(mnemonic: &str, op_str: &str) -> HashSet<u8> {
    let mnemonic = base_mnemonic(mnemonic);
    if NO_DEST.contains(&mnemonic) {
        return HashSet::new();
    }
    if BLOCK_LOAD.contains(&mnemonic) {
        return parse_reg_list(op_str)
            .into_iter()
            .filter(|r| *r <= 3)
            .collect();
    }
    if MULTI_DEST.contains(&mnemonic) {
        return op_str
            .split(',')
            .take(2)
            .filter_map(|p| reg_num(p.trim()))
            .filter(|n| *n <= 3)
            .collect();
    }
    match first_operand_reg(op_str).and_then(reg_num) {
        Some(n) if n <= 3 => HashSet::from([n]),
        _ => HashSet::new(),
    }
}

pub fn dest_reg<'a>(mnemonic: &str, op_str: &'a str) -> Option<&'a str> {
    let mnemonic = base_mnemonic(mnemonic);
    if NO_DEST.contains(&mnemonic) {
        return None;
    }
    if let Some(name) = first_operand_reg(op_str) {
        return Some(name);
    }
    if BLOCK_LOAD.contains(&mnemonic) {
        if let Some(start) = op_str.find('{') {
            if let Some(end) = op_str[start..].find('}') {
                for r in op_str[start + 1..start + end].split(',') {
                    let r = r.trim();
                    if matches!(r, "r0" | "r1" | "r2" | "r3") {
                        // return the slice from op_str
                        let pos = op_str.find(r).unwrap();
                        return Some(&op_str[pos..pos + r.len()]);
                    }
                }
            }
        }
    }
    None
}

pub fn all_dest_regs(mnemonic: &str, op_str: &str) -> HashSet<u8> {
    let mnemonic = base_mnemonic(mnemonic);
    if NO_DEST.contains(&mnemonic) {
        return HashSet::new();
    }
    if BLOCK_LOAD.contains(&mnemonic) {
        return parse_reg_list(op_str).into_iter().collect();
    }
    if MULTI_DEST.contains(&mnemonic) {
        return op_str
            .split(',')
            .take(2)
            .filter_map(|p| reg_num(p.trim()))
            .collect();
    }
    match dest_reg(mnemonic, op_str).and_then(reg_num) {
        Some(n) => HashSet::from([n]),
        None => HashSet::new(),
    }
}

/// r0-r3 register mentions `\br([0-9]|1[0-5])\b` in text.
fn reg_mentions(text: &str) -> HashSet<u8> {
    let bytes = text.as_bytes();
    let mut out = HashSet::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 1;
            let mut val: u32 = 0;
            let mut digits = 0;
            while j < bytes.len() && bytes[j].is_ascii_digit() && digits < 2 {
                val = val * 10 + (bytes[j] - b'0') as u32;
                j += 1;
                digits += 1;
            }
            if digits > 0
                && val <= 15
                && (j >= bytes.len()
                    || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_'))
                && val <= 3
            {
                out.insert(val as u8);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

pub fn read_regs(mnemonic: &str, op_str: &str) -> HashSet<u8> {
    let mnemonic = base_mnemonic(mnemonic);
    if NO_DEST.contains(&mnemonic) || mnemonic == "blx" {
        return reg_mentions(op_str);
    }
    if BLOCK_LOAD.contains(&mnemonic) {
        let head = op_str.split('{').next().unwrap_or("");
        return reg_mentions(head);
    }
    let parts: Vec<&str> = op_str.split(',').collect();
    let src = if MULTI_DEST.contains(&mnemonic) {
        parts[2.min(parts.len())..].join(",")
    } else {
        parts[1.min(parts.len())..].join(",")
    };
    reg_mentions(&src)
}

/// All `#imm` values in operand text, in order.
pub fn parse_imms(op_str: &str) -> Vec<i64> {
    let bytes = op_str.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let start = i + 1;
            let mut j = start;
            if j < bytes.len() && bytes[j] == b'-' {
                j += 1;
            }
            let neg = j > start;
            let (val, end) = if op_str[j..].starts_with("0x") || op_str[j..].starts_with("0X") {
                let hex_start = j + 2;
                let mut k = hex_start;
                while k < bytes.len() && bytes[k].is_ascii_hexdigit() {
                    k += 1;
                }
                if k == hex_start {
                    (None, j)
                } else {
                    (
                        i64::from_str_radix(&op_str[hex_start..k], 16).ok(),
                        k,
                    )
                }
            } else {
                let mut k = j;
                while k < bytes.len() && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k == j {
                    (None, j)
                } else {
                    (op_str[j..k].parse::<i64>().ok(), k)
                }
            };
            if let Some(v) = val {
                out.push(if neg { -v } else { v });
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

pub fn parse_imm(op_str: &str) -> Option<i64> {
    parse_imms(op_str).into_iter().next()
}

pub fn effective_imm(op_str: &str) -> Option<i64> {
    let nums = parse_imms(op_str);
    let imm = *nums.first()?;
    if nums.len() >= 2 {
        let rot = (nums[1] % 32) as u32;
        if rot != 0 {
            let v = (imm as u32).rotate_right(rot);
            return Some(v as i64);
        }
    }
    Some(imm)
}

pub fn sp_offset(op_str: &str) -> Option<i64> {
    if let Some(imm) = parse_imm(op_str) {
        return Some(imm);
    }
    let t = op_str.trim_end();
    if t.ends_with("[sp]") || t.ends_with("[r13]") || t.ends_with("[fp]")
        || t.ends_with("[r11]")
    {
        return Some(0);
    }
    None
}

pub fn spill_arg_for(
    incoming: i64,
    spill_slots: &HashMap<i64, u8>,
    subword: bool,
) -> Option<u8> {
    if let Some(v) = spill_slots.get(&incoming) {
        return Some(*v);
    }
    if subword {
        for (start, arg) in spill_slots {
            if *start <= incoming && incoming < start + 4 {
                return Some(*arg);
            }
        }
    }
    None
}

pub fn apcs_total_argc(argc_reg: Option<i64>, argc_stack: i64) -> i64 {
    let mut reg = argc_reg.unwrap_or(0);
    if argc_stack != 0 {
        reg = reg.max(4);
    }
    reg + argc_stack
}

/// One decoded instruction as the Python scan sees it:
/// (offset, mnemonic, op_str, size).
pub type TextInsn = (u32, String, String, u8);

fn mask_imm_and_addr(op: &str) -> String {
    // _BODY_IMM then _BODY_DEC then _BODY_ADDR
    let mut out = String::with_capacity(op.len());
    let bytes = op.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            // #(-?0x[0-9a-fA-F]+) or #(-?\d+)
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'-' {
                j += 1;
            }
            if op[j..].starts_with("0x") {
                let mut k = j + 2;
                while k < bytes.len() && bytes[k].is_ascii_hexdigit() {
                    k += 1;
                }
                if k > j + 2 {
                    out.push_str("#IMM");
                    i = k;
                    continue;
                }
            }
            let mut k = j;
            while k < bytes.len() && bytes[k].is_ascii_digit() {
                k += 1;
            }
            if k > j {
                out.push_str("#IMM");
                i = k;
                continue;
            }
        }
        if op[i..].starts_with("0x") {
            let mut k = i + 2;
            while k < bytes.len() && bytes[k].is_ascii_hexdigit() {
                k += 1;
            }
            if k > i + 2 {
                out.push_str("ADDR");
                i = k;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn fingerprint(insns: &[TextInsn], fp2: bool) -> (Option<String>, usize) {
    let mut normed: Vec<String> = Vec::new();
    for (_o, m, s, _z) in insns {
        if m.starts_with('.') {
            continue;
        }
        let base = base_mnemonic(m);
        let op = if fp2 {
            if matches!(base, "b" | "bl" | "blx") {
                "ADDR".to_string()
            } else if matches!(base, "adr" | "movw" | "movt") || s.contains("[pc") {
                mask_bare_addr(&mask_imm_and_addr(s))
            } else {
                mask_bare_addr(&canon_imm(s))
            }
        } else {
            mask_imm_and_addr(s)
        };
        let op = collapse_ws(&op);
        if op.is_empty() {
            normed.push(base.to_string());
        } else {
            normed.push(format!("{base} {op}"));
        }
    }
    while matches!(
        normed.last().map(|s| s.as_str()),
        Some("and r0, r0, r0") | Some("movs r0, r0")
    ) {
        normed.pop();
    }
    if normed.is_empty() {
        return (None, 0);
    }
    let n = normed.len();
    (Some(crate::sha1::sha1_hex(normed.join("\n").as_bytes())), n)
}

fn mask_bare_addr(op: &str) -> String {
    // (?<!#)0x[0-9a-fA-F]+ -> ADDR
    let mut out = String::with_capacity(op.len());
    let bytes = op.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if op[i..].starts_with("0x") && (i == 0 || bytes[i - 1] != b'#') {
            let mut k = i + 2;
            while k < bytes.len() && bytes[k].is_ascii_hexdigit() {
                k += 1;
            }
            if k > i + 2 {
                out.push_str("ADDR");
                i = k;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn canon_imm(text: &str) -> String {
    // IMM_RE.sub: #imm -> #0x%x / #-0x%x
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let rest = &text[i..];
            let imms = parse_imms(rest);
            if let Some(v) = imms.first() {
                // find token end
                let mut j = i + 1;
                if j < bytes.len() && bytes[j] == b'-' {
                    j += 1;
                }
                if text[j..].starts_with("0x") {
                    j += 2;
                    while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                } else {
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                }
                if *v >= 0 {
                    out.push_str(&format!("#0x{v:x}"));
                } else {
                    out.push_str(&format!("#-0x{:x}", -v));
                }
                i = j;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

pub fn body_fingerprint(insns: &[TextInsn]) -> (Option<String>, usize) {
    fingerprint(insns, false)
}

pub fn body_fingerprint2(insns: &[TextInsn]) -> (Option<String>, usize) {
    fingerprint(insns, true)
}

const WRITE_OPS: &[&str] = &[
    "mov", "movs", "mvn", "mvns", "ldr", "ldrb", "ldrh", "ldrsh", "ldrsb", "add", "sub",
    "rsb", "adc", "sbc", "and", "orr", "eor", "bic", "mul", "lsl", "lsr", "asr", "ror",
    "movw", "movt",
];

fn writes_reg(base: &str, op: &str, reg: u8) -> bool {
    let op_s = op.trim();
    if WRITE_OPS.contains(&base) {
        // ^r([01])\b
        let b = op_s.as_bytes();
        return b.len() >= 2
            && b[0] == b'r'
            && (b[1] == b'0' || b[1] == b'1')
            && (b[1] - b'0') == reg
            && (b.len() == 2 || !(b[2].is_ascii_alphanumeric() || b[2] == b'_'));
    }
    if matches!(base, "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmdb" | "ldmib") {
        return reg_mentions(op_s).contains(&reg)
            || op_s.contains(&format!("r{reg}"));
    }
    false
}

fn dispatch_imm(op: &str) -> Option<(u8, i64)> {
    // ^r([01]),\s*#(-?0x[0-9a-fA-F]+|-?\d+)$
    let op = op.trim();
    let (reg_part, imm_part) = op.split_once(',')?;
    let reg = match reg_part.trim() {
        "r0" => 0,
        "r1" => 1,
        _ => return None,
    };
    let imm_part = imm_part.trim();
    if !imm_part.starts_with('#') {
        return None;
    }
    let v = parse_imm(imm_part)?;
    // whole imm_part must be the immediate token
    let token_len = imm_part.len();
    let _ = token_len;
    Some((reg, v))
}

pub fn dispatcher_code(insns: &[TextInsn]) -> Option<[i64; 2]> {
    let mut real: Vec<(&str, &str, &str)> = Vec::new();
    for (_o, m, s, _z) in insns {
        if m.starts_with('.') {
            continue;
        }
        real.push((base_mnemonic(m), m.as_str(), s.as_str()));
    }
    while matches!(
        real.last().map(|(b, _r, s)| format!("{b} {s}")).as_deref(),
        Some("and r0, r0, r0") | Some("movs r0, r0")
    ) {
        real.pop();
    }
    if real.is_empty() {
        return None;
    }
    let mut call_idx = None;
    for (i, (base, raw, op)) in real.iter().enumerate() {
        if matches!(*base, "b" | "bl" | "blx") {
            if !matches!(*raw, "b" | "bl" | "blx") {
                return None;
            }
            if matches!(*base, "bl" | "blx") {
                if !op.trim().starts_with('#') {
                    return None;
                }
                if call_idx.is_some() {
                    return None;
                }
                call_idx = Some(i);
            }
        } else if *base == "bx" && op.trim() != "lr" {
            return None;
        }
    }
    let call_idx = call_idx?;
    let head = &real[..call_idx];
    let mut code = [0i64; 2];
    for reg in 0..2u8 {
        let mut imm = None;
        for (base, _raw, op) in head {
            if matches!(*base, "mov" | "movs") {
                if let Some((r, v)) = dispatch_imm(op) {
                    if r == reg {
                        imm = Some(v);
                        continue;
                    }
                }
            }
            if writes_reg(base, op, reg) {
                imm = None;
            }
        }
        code[reg as usize] = imm?;
    }
    let first_imm_idx = head.iter().position(|(base, _raw, op)| {
        matches!(*base, "mov" | "movs") && dispatch_imm(op).is_some()
    })?;
    let mut saved = false;
    for (base, _raw, op) in &head[..first_imm_idx] {
        let op_s = op.trim();
        if matches!(*base, "mov" | "movs") {
            // ^r(4|..|12),\s*r([0-3])$
            if let Some((dst, src)) = op_s.split_once(',') {
                let dst = dst.trim();
                let src = src.trim();
                if matches!(
                    dst,
                    "r4" | "r5" | "r6" | "r7" | "r8" | "r9" | "r10" | "r11" | "r12"
                ) && matches!(src, "r0" | "r1" | "r2" | "r3")
                {
                    saved = true;
                    break;
                }
            }
        }
        if *base == "str" {
            // ^r([0-3]),\s*\[
            if let Some((src, rest)) = op_s.split_once(',') {
                if matches!(src.trim(), "r0" | "r1" | "r2" | "r3")
                    && rest.trim().starts_with('[')
                {
                    saved = true;
                    break;
                }
            }
        }
        if matches!(*base, "push" | "stm" | "stmdb" | "stmfd")
            && !reg_mentions(op_s).is_empty()
        {
            saved = true;
            break;
        }
    }
    if !saved {
        return None;
    }
    Some(code)
}
