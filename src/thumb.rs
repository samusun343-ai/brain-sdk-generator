//! Thumb-1 (16-bit) decoder, stage 1. Structured operands plus
//! capstone-style mnemonic. 32-bit Thumb-2 encodings (11101/11110/
//! 11111 prefixes) are reported as ".byte" pairs for now: this
//! image's .pdata has no trustworthy Thumb functions, and the
//! migration order puts ARM first; the prefix space is recognised
//! so a later stage can fill it without changing the API.

use crate::arm::{Class, Insn};

fn mk(addr: u32, hw: u16, mnemonic: &str, class: Class) -> Insn {
    Insn {
        addr,
        word: hw as u32,
        size: 2,
        cond: 14,
        mnemonic: mnemonic.to_string(),
        class,
        rd: None,
        rn: None,
        rm: None,
        rs: None,
        imm: None,
        branch_target: None,
        reglist: 0,
        shift_type: None,
        shift_imm: None,
        sets_flags: false,
        pre_index: false,
        writeback: false,
        up: false,
        byte: false,
        is_load: false,
    }
}

const DP_OPS: [&str; 16] = [
    "ands", "eors", "lsls", "lsrs", "asrs", "adcs", "sbcs", "rors", "tst", "rsbs", "cmp", "cmn",
    "orrs", "muls", "bics", "mvns",
];

/// Decode one Thumb halfword at `addr`.
pub fn decode_thumb(hw: u16, addr: u32) -> Insn {
    let w = hw as u32;
    let rd3 = (w & 0x7) as u8;
    let rn3 = ((w >> 3) & 0x7) as u8;
    match w >> 13 {
        0b000 => {
            if w >> 11 == 0b00011 {
                // add/sub register or immediate
                let sub = w & 0x200 != 0;
                let imm_form = w & 0x400 != 0;
                let mut ins = mk(addr, hw, if sub { "subs" } else { "adds" }, Class::DataProc);
                ins.rd = Some(rd3);
                ins.rn = Some(rn3);
                ins.sets_flags = true;
                if imm_form {
                    ins.imm = Some(((w >> 6) & 0x7) as i64);
                } else {
                    ins.rm = Some(((w >> 6) & 0x7) as u8);
                }
                ins
            } else {
                // shift by immediate: lsls/lsrs/asrs
                let name = ["lsls", "lsrs", "asrs"][(w >> 11) as usize & 0x3];
                let mut ins = mk(addr, hw, name, Class::DataProc);
                ins.rd = Some(rd3);
                ins.rm = Some(rn3);
                ins.shift_imm = Some(((w >> 6) & 0x1F) as u8);
                ins.sets_flags = true;
                if name == "lsls" && ins.shift_imm == Some(0) {
                    ins.mnemonic = "movs".into();
                }
                ins
            }
        }
        0b001 => {
            // movs/cmp/adds/subs immediate 8
            let name = ["movs", "cmp", "adds", "subs"][((w >> 11) & 0x3) as usize];
            let mut ins = mk(addr, hw, name, Class::DataProc);
            ins.rd = Some(((w >> 8) & 0x7) as u8);
            ins.rn = ins.rd;
            ins.imm = Some((w & 0xFF) as i64);
            ins.sets_flags = true;
            ins
        }
        0b010 => {
            if w >> 10 == 0b010000 {
                let name = DP_OPS[((w >> 6) & 0xF) as usize];
                let mut ins = mk(addr, hw, name, Class::DataProc);
                ins.rd = Some(rd3);
                ins.rm = Some(rn3);
                ins.sets_flags = true;
                ins
            } else if w >> 10 == 0b010001 {
                // hi-register ops / bx / blx
                match (w >> 8) & 0x3 {
                    0 => {
                        let mut ins = mk(addr, hw, "add", Class::DataProc);
                        ins.rd = Some(rd3 | (((w >> 7) & 1) as u8) << 3);
                        ins.rm = Some(((w >> 3) & 0xF) as u8);
                        ins
                    }
                    1 => {
                        let mut ins = mk(addr, hw, "cmp", Class::DataProc);
                        ins.rd = Some(rd3 | (((w >> 7) & 1) as u8) << 3);
                        ins.rm = Some(((w >> 3) & 0xF) as u8);
                        ins.sets_flags = true;
                        ins
                    }
                    2 => {
                        let mut ins = mk(addr, hw, "mov", Class::DataProc);
                        ins.rd = Some(rd3 | (((w >> 7) & 1) as u8) << 3);
                        ins.rm = Some(((w >> 3) & 0xF) as u8);
                        ins
                    }
                    _ => {
                        let link = w & 0x80 != 0;
                        let mut ins = mk(
                            addr,
                            hw,
                            if link { "blx" } else { "bx" },
                            Class::BranchExchange,
                        );
                        ins.rm = Some(((w >> 3) & 0xF) as u8);
                        ins
                    }
                }
            } else if w >> 11 == 0b01001 {
                // ldr literal
                let mut ins = mk(addr, hw, "ldr", Class::LoadStore);
                ins.rd = Some(((w >> 8) & 0x7) as u8);
                ins.rn = Some(15);
                ins.imm = Some(((w & 0xFF) * 4) as i64);
                ins.is_load = true;
                ins
            } else {
                // load/store register offset: 0101 op rm rn rd
                let name = [
                    "str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh",
                ][((w >> 9) & 0x7) as usize];
                let mut ins = mk(addr, hw, name, Class::LoadStore);
                ins.rd = Some(rd3);
                ins.rn = Some(rn3);
                ins.rm = Some(((w >> 6) & 0x7) as u8);
                ins.is_load = name.starts_with("ldr");
                ins.byte = name.contains('b');
                ins
            }
        }
        0b011 => {
            // load/store immediate offset
            let byte = w & 0x1000 != 0;
            let load = w & 0x0800 != 0;
            let name = match (load, byte) {
                (false, false) => "str",
                (true, false) => "ldr",
                (false, true) => "strb",
                (true, true) => "ldrb",
            };
            let mut ins = mk(addr, hw, name, Class::LoadStore);
            ins.rd = Some(rd3);
            ins.rn = Some(rn3);
            let off = ((w >> 6) & 0x1F) as i64;
            ins.imm = Some(if byte { off } else { off * 4 });
            ins.is_load = load;
            ins.byte = byte;
            ins
        }
        0b100 => {
            if w >> 12 == 0b1000 {
                // strh/ldrh immediate
                let load = w & 0x0800 != 0;
                let mut ins = mk(
                    addr,
                    hw,
                    if load { "ldrh" } else { "strh" },
                    Class::LoadStore,
                );
                ins.rd = Some(rd3);
                ins.rn = Some(rn3);
                ins.imm = Some((((w >> 6) & 0x1F) * 2) as i64);
                ins.is_load = load;
                ins
            } else {
                // sp-relative load/store
                let load = w & 0x0800 != 0;
                let mut ins = mk(addr, hw, if load { "ldr" } else { "str" }, Class::LoadStore);
                ins.rd = Some(((w >> 8) & 0x7) as u8);
                ins.rn = Some(13);
                ins.imm = Some(((w & 0xFF) * 4) as i64);
                ins.is_load = load;
                ins
            }
        }
        0b101 => {
            if w >> 12 == 0b1010 {
                // adr / add sp-relative
                let sp = w & 0x0800 != 0;
                let mut ins = mk(addr, hw, if sp { "add" } else { "adr" }, Class::DataProc);
                ins.rd = Some(((w >> 8) & 0x7) as u8);
                ins.rn = Some(if sp { 13 } else { 15 });
                ins.imm = Some(((w & 0xFF) * 4) as i64);
                ins
            } else if w >> 12 == 0b1011 {
                decode_misc_thumb(hw, addr)
            } else {
                mk(addr, hw, ".byte", Class::Unknown)
            }
        }
        0b110 => {
            if w >> 12 == 0b1100 {
                // stmia/ldmia
                let load = w & 0x0800 != 0;
                let mut ins = mk(
                    addr,
                    hw,
                    if load { "ldmia" } else { "stmia" },
                    Class::LoadStoreMulti,
                );
                ins.rn = Some(((w >> 8) & 0x7) as u8);
                ins.reglist = (w & 0xFF) as u16;
                ins.is_load = load;
                ins.writeback = true;
                ins
            } else {
                // conditional branch / svc
                let cond = ((w >> 8) & 0xF) as u8;
                if cond == 0xF {
                    let mut ins = mk(addr, hw, "svc", Class::Svc);
                    ins.imm = Some((w & 0xFF) as i64);
                    ins
                } else if cond == 0xE {
                    mk(addr, hw, ".byte", Class::Unknown)
                } else {
                    let off = (((w & 0xFF) as i32) << 24 >> 23) as i64;
                    let mut ins = mk(
                        addr,
                        hw,
                        &format!("b{}", crate::arm::COND_NAMES[cond as usize]),
                        Class::Branch,
                    );
                    ins.cond = cond;
                    ins.branch_target = Some(addr.wrapping_add(4).wrapping_add(off as u32));
                    ins.imm = Some(off);
                    ins
                }
            }
        }
        _ => {
            // 111: unconditional branch, bl prefix, thumb-2 prefixes
            match w >> 11 {
                0b11100 => {
                    let off = (((w & 0x7FF) as i32) << 21 >> 20) as i64;
                    let mut ins = mk(addr, hw, "b", Class::Branch);
                    ins.branch_target = Some(addr.wrapping_add(4).wrapping_add(off as u32));
                    ins.imm = Some(off);
                    ins
                }
                0b11110 | 0b11111 => {
                    // BL/BLX pair first/second half (capstone joins
                    // them; stage 1 reports the halves).
                    let mut ins = mk(addr, hw, "bl", Class::Branch);
                    ins.imm = Some((w & 0x7FF) as i64);
                    ins
                }
                _ => mk(addr, hw, ".byte", Class::Unknown),
            }
        }
    }
}

fn decode_misc_thumb(hw: u16, addr: u32) -> Insn {
    let w = hw as u32;
    if w & 0xFF00 == 0xB000 {
        // add/sub sp immediate
        let sub = w & 0x80 != 0;
        let mut ins = mk(addr, hw, if sub { "sub" } else { "add" }, Class::DataProc);
        ins.rd = Some(13);
        ins.rn = Some(13);
        ins.imm = Some(((w & 0x7F) * 4) as i64);
        return ins;
    }
    if w & 0xF600 == 0xB400 {
        // push/pop
        let pop = w & 0x0800 != 0;
        let mut ins = mk(
            addr,
            hw,
            if pop { "pop" } else { "push" },
            Class::LoadStoreMulti,
        );
        ins.rn = Some(13);
        ins.reglist = (w & 0xFF) as u16;
        if w & 0x100 != 0 {
            ins.reglist |= if pop { 1 << 15 } else { 1 << 14 };
        }
        ins.is_load = pop;
        return ins;
    }
    if w & 0xFF00 == 0xBE00 {
        let mut ins = mk(addr, hw, "bkpt", Class::Misc);
        ins.imm = Some((w & 0xFF) as i64);
        return ins;
    }
    if w & 0xFF00 == 0xBF00 {
        // hints / it
        let name = match w & 0xFF {
            0x00 => "nop",
            0x10 => "yield",
            0x20 => "wfe",
            0x30 => "wfi",
            0x40 => "sev",
            _ => "it",
        };
        return mk(addr, hw, name, Class::Misc);
    }
    // sign/zero extend, rev family: 1011 0010 xx
    if w & 0xFFC0 == 0xB200 {
        let name = ["sxth", "sxtb", "uxth", "uxtb"][((w >> 6) & 0x3) as usize];
        let mut ins = mk(addr, hw, name, Class::DataProc);
        ins.rd = Some((w & 0x7) as u8);
        ins.rm = Some(((w >> 3) & 0x7) as u8);
        return ins;
    }
    if w & 0xFFC0 == 0xBA00 {
        let name = ["rev", "rev16", "rbit", "revsh"][((w >> 6) & 0x3) as usize];
        let mut ins = mk(addr, hw, name, Class::DataProc);
        ins.rd = Some((w & 0x7) as u8);
        ins.rm = Some(((w >> 3) & 0x7) as u8);
        return ins;
    }
    if w & 0xFFE8 == 0xB660 {
        return mk(addr, hw, "cps", Class::Misc);
    }
    if w & 0xFFF7 == 0xB650 {
        return mk(addr, hw, "setend", Class::Misc);
    }
    mk(addr, hw, ".byte", Class::Unknown)
}

/// Decode a run of Thumb-state code (16-bit units).
pub fn disasm_thumb(code: &[u8], base_addr: u32) -> Vec<Insn> {
    let mut out = Vec::with_capacity(code.len() / 2);
    for (i, chunk) in code.chunks_exact(2).enumerate() {
        let hw = u16::from_le_bytes(chunk.try_into().unwrap());
        out.push(decode_thumb(hw, base_addr.wrapping_add((i * 2) as u32)));
    }
    out
}
