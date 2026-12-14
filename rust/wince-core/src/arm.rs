//! ARMv5TEJ / Thumb-1 instruction decoder (stage 1, pure Rust).
//!
//! Produces structured operands plus a capstone-compatible
//! lowercase mnemonic (condition suffix, `s` suffix, push/pop and
//! shift aliases), because the existing layers consume
//! (mnemonic, op_str) text. The mnemonic stream is golden-checked
//! against capstone over every .pdata function body of the input
//! image; undecodable words yield ".byte" (the skipdata
//! pseudo-instruction the Python engine already treats as data).
//!
//! This is a decoder, not a disassembler clone: operand *text*
//! formatting is added layer by layer as hot layers migrate to
//! structured operands.

/// Instruction class, coarse enough for the analysis layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    DataProc,
    Multiply,
    LoadStore,
    LoadStoreMulti,
    Branch,
    BranchExchange,
    Coproc,
    Svc,
    Misc,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    pub addr: u32,
    pub word: u32,
    pub size: u8,
    pub cond: u8,
    /// Capstone-style lowercase mnemonic, e.g. "moveq", "push".
    pub mnemonic: String,
    pub class: Class,
    pub rd: Option<u8>,
    pub rn: Option<u8>,
    pub rm: Option<u8>,
    pub rs: Option<u8>,
    /// Immediate operand (data-proc imm, load/store offset, svc).
    pub imm: Option<i64>,
    /// Absolute branch target VA for b/bl/blx-immediate.
    pub branch_target: Option<u32>,
    pub reglist: u16,
    /// Shift type 0=lsl 1=lsr 2=asr 3=ror, when a shifted operand
    /// is present; shift_imm is the encoded amount (0 has the
    /// encoding-specific meaning, e.g. lsr #32).
    pub shift_type: Option<u8>,
    pub shift_imm: Option<u8>,
    pub sets_flags: bool,
    /// Load/store addressing: pre-indexed, writeback, up, byte.
    pub pre_index: bool,
    pub writeback: bool,
    pub up: bool,
    pub byte: bool,
    pub is_load: bool,
}

impl Insn {
    fn new(addr: u32, word: u32) -> Self {
        Insn {
            addr,
            word,
            size: 4,
            cond: (word >> 28) as u8,
            mnemonic: ".byte".to_string(),
            class: Class::Unknown,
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
}

pub const COND_NAMES: [&str; 16] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "",
];

fn cond_suffix(cond: u8) -> &'static str {
    COND_NAMES[(cond & 0xF) as usize]
}

/// Strip a condition-code suffix the way infer_common._base_mnemonic
/// does (only for known base ops; note capstone uses hs/lo where
/// the Python set also lists cs/cc).
pub fn base_mnemonic(mnemonic: &str) -> &str {
    const COND_CODES: [&str; 17] = [
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le", "al",
    ];
    const BASE_OPS: &[&str] = &[
        "b", "bl", "blx", "bx", "mov", "mvn", "ldr", "str", "ldrb", "strb", "ldrh", "strh",
        "ldrsb", "ldrsh", "add", "sub", "adc", "sbc", "rsc", "rsb", "and", "orr", "eor", "bic",
        "cmp", "cmn", "tst", "teq", "mul", "mla", "umull", "smull", "lsl", "lsr", "asr", "ror",
        "adr", "ldm", "stm", "ldmia", "ldmfd", "ldmdb", "ldmib", "ldmda", "stmia", "stmfd",
        "stmdb", "stmib", "stmda", "push", "pop", "nop", "clz", "swp", "mcr", "mrc", "cdp",
        "smlal", "umlal", "smlabb", "qadd", "bkpt",
    ];
    if mnemonic.len() > 2 {
        let (base, suf) = mnemonic.split_at(mnemonic.len() - 2);
        if COND_CODES.contains(&suf) && BASE_OPS.contains(&base) {
            return base;
        }
    }
    mnemonic
}

fn reg(word: u32, shift: u32) -> u8 {
    ((word >> shift) & 0xF) as u8
}

const DP_OPS: [&str; 16] = [
    "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr",
    "mov", "bic", "mvn",
];

/// Decode one ARM-state word at `addr`.
pub fn decode_arm(word: u32, addr: u32) -> Insn {
    let mut ins = Insn::new(addr, word);
    let cond = ins.cond;
    let cs = cond_suffix(cond);

    if cond == 0xF {
        return decode_unconditional(word, addr, ins);
    }

    match (word >> 25) & 0x7 {
        0b000 => decode_000(word, &mut ins, cs),
        0b001 => decode_001(word, &mut ins, cs),
        0b010 => decode_load_store(word, &mut ins, cs, false),
        0b011 => {
            if word & 0x10 != 0 {
                decode_media(word, &mut ins, cs);
            } else {
                decode_load_store(word, &mut ins, cs, true);
            }
        }
        0b100 => decode_block(word, &mut ins, cs),
        0b101 => {
            let link = word & (1 << 24) != 0;
            let off = ((word & 0x00FF_FFFF) as i32) << 8 >> 6; // sign-extend, *4
            ins.class = Class::Branch;
            ins.mnemonic = format!("{}{}", if link { "bl" } else { "b" }, cs);
            ins.branch_target = Some(addr.wrapping_add(8).wrapping_add(off as u32));
            ins.imm = Some(off as i64);
        }
        0b110 => {
            if word & 0x0FE0_0000 == 0x0C40_0000 {
                let load = word & (1 << 20) != 0;
                ins.class = Class::Coproc;
                ins.mnemonic = format!("{}{}", if load { "mrrc" } else { "mcrr" }, cs);
                ins.rd = Some(reg(word, 12));
                ins.rn = Some(reg(word, 16));
                return ins;
            }
            // Coprocessor load/store: ldc/stc (+l, +2 handled in
            // unconditional space).
            let load = word & (1 << 20) != 0;
            let long = word & (1 << 22) != 0;
            ins.class = Class::Coproc;
            ins.is_load = load;
            ins.rn = Some(reg(word, 16));
            ins.rd = Some(reg(word, 12));
            ins.pre_index = word & (1 << 24) != 0;
            ins.up = word & (1 << 23) != 0;
            ins.writeback = word & (1 << 21) != 0;
            ins.imm = Some((word & 0xFF) as i64 * 4);
            ins.mnemonic = format!(
                "{}{}{}",
                if load { "ldc" } else { "stc" },
                if long { "l" } else { "" },
                cs
            );
        }
        _ => {
            // 0b111
            if word & 0x0F00_0000 == 0x0F00_0000 {
                ins.class = Class::Svc;
                ins.mnemonic = format!("svc{cs}");
                ins.imm = Some((word & 0x00FF_FFFF) as i64);
            } else if word & 0x10 != 0 {
                // mcr/mrc (bit4=1), mcrr/mrrc are 1100010x above.
                let load = word & (1 << 20) != 0;
                ins.class = Class::Coproc;
                ins.mnemonic = format!("{}{}", if load { "mrc" } else { "mcr" }, cs);
                ins.rd = Some(reg(word, 12));
                ins.rn = Some(reg(word, 16));
                ins.rm = Some(reg(word, 0));
            } else {
                ins.class = Class::Coproc;
                ins.mnemonic = format!("cdp{cs}");
                ins.rd = Some(reg(word, 12));
                ins.rn = Some(reg(word, 16));
                ins.rm = Some(reg(word, 0));
            }
        }
    }
    ins
}

fn decode_unconditional(word: u32, addr: u32, mut ins: Insn) -> Insn {
    // cond=1111 space.
    if word & 0x0E00_0000 == 0x0A00_0000 {
        // BLX immediate: H bit (24) adds 2.
        let h = ((word >> 24) & 1) as i32;
        let off = (((word & 0x00FF_FFFF) as i32) << 8 >> 6) + h * 2;
        ins.class = Class::Branch;
        ins.mnemonic = "blx".to_string();
        ins.branch_target = Some(addr.wrapping_add(8).wrapping_add(off as u32));
        ins.imm = Some(off as i64);
        return ins;
    }
    if word & 0x0F70_0000 == 0x0550_0000 {
        // PLD/PLI (and PLDW when R=0 in newer encodings; capstone
        // prints pld for the forms in this image).
        ins.class = Class::LoadStore;
        ins.mnemonic = "pld".to_string();
        ins.rn = Some(reg(word, 16));
        ins.imm = Some((word & 0xFFF) as i64);
        ins.up = word & (1 << 23) != 0;
        return ins;
    }
    if word & 0x0FF0_0000 == 0x0570_0000 || word & 0x0FF0_0000 == 0x05F0_0000 {
        ins.class = Class::Misc;
        ins.mnemonic = "dmb".to_string(); // dsb/isb share this space
        return ins;
    }
    if word & 0x0FE0_0000 == 0x0840_0000 {
        ins.class = Class::LoadStoreMulti;
        ins.mnemonic = if word & (1 << 20) != 0 { "rfe" } else { "srs" }.to_string();
        ins.rn = Some(reg(word, 16));
        return ins;
    }
    if word & 0x0FF1_0000 == 0x0100_0000 && word & 0xA0 == 0x80 {
        // CPS / SETEND.
        ins.class = Class::Misc;
        ins.mnemonic = if word & 0x0008_0000 != 0 {
            "setend".into()
        } else {
            "cps".into()
        };
        ins.imm = Some((word & 0x1F) as i64);
        return ins;
    }
    if word & 0x0E00_0000 == 0x0C00_0000 {
        // ldc2/stc2
        let load = word & (1 << 20) != 0;
        let long = word & (1 << 22) != 0;
        ins.class = Class::Coproc;
        ins.mnemonic = format!(
            "{}2{}",
            if load { "ldc" } else { "stc" },
            if long { "l" } else { "" }
        );
        ins.rn = Some(reg(word, 16));
        ins.rd = Some(reg(word, 12));
        return ins;
    }
    if word & 0x0F00_0010 == 0x0E00_0000 {
        ins.class = Class::Coproc;
        ins.mnemonic = "cdp2".into();
        return ins;
    }
    if word & 0x0F00_0010 == 0x0E00_0010 {
        let load = word & (1 << 20) != 0;
        ins.class = Class::Coproc;
        ins.mnemonic = if load { "mrc2" } else { "mcr2" }.into();
        ins.rd = Some(reg(word, 12));
        return ins;
    }
    ins
}

fn decode_000(word: u32, ins: &mut Insn, cs: &str) {
    let hi = (word >> 20) & 0xFF; // bits 27..20
    let lo4 = (word >> 4) & 0xF; // bits 7..4

    // BX / BLX register / BXJ: 00010010 .... .... .... 0001/0010/0011
    if word & 0x0FFF_FFF0 == 0x012F_FF10 {
        ins.class = Class::BranchExchange;
        ins.mnemonic = format!("bx{cs}");
        ins.rm = Some(reg(word, 0));
        return;
    }
    if word & 0x0FFF_FFF0 == 0x012F_FF30 {
        ins.class = Class::BranchExchange;
        ins.mnemonic = format!("blx{cs}");
        ins.rm = Some(reg(word, 0));
        return;
    }
    if word & 0x0FFF_FFF0 == 0x012F_FF20 {
        ins.class = Class::BranchExchange;
        ins.mnemonic = format!("bxj{cs}");
        ins.rm = Some(reg(word, 0));
        return;
    }
    // CLZ: 00010110 1111 Rd 1111 0001 Rm
    if word & 0x0FFF_0FF0 == 0x016F_0F10 {
        ins.class = Class::Misc;
        ins.mnemonic = format!("clz{cs}");
        ins.rd = Some(reg(word, 12));
        ins.rm = Some(reg(word, 0));
        return;
    }
    // BKPT: 00010010 .... .... .... 0111 ....
    if word & 0x0FF0_00F0 == 0x0120_0070 {
        ins.class = Class::Misc;
        ins.mnemonic = format!("bkpt{cs}");
        ins.imm = Some((((word >> 8) & 0xFFF) << 4 | (word & 0xF)) as i64);
        return;
    }
    // MRS: 00010 R 00 1111 Rd 0000 0000 0000
    if word & 0x0FB1_00F0 == 0x0101_0000 {
        ins.class = Class::Misc;
        ins.mnemonic = format!("mrs{cs}");
        ins.rd = Some(reg(word, 12));
        return;
    }
    // MSR register: 00010 R 10 mask 1111 00000000 Rm
    if word & 0x0FB0_FFF0 == 0x0120_F000 {
        ins.class = Class::Misc;
        ins.mnemonic = format!("msr{cs}");
        ins.rm = Some(reg(word, 0));
        return;
    }
    // Hint space: 00110010 0000 1111 .... .... (handled in 001),
    // here: saturating / DSP add-sub: 00010xx0 .... .... .... 0101 ....
    if lo4 == 0b0101 && matches!(hi, 0x10 | 0x12 | 0x14 | 0x16) {
        let name = match (hi >> 1) & 0x3 {
            0 => "qadd",
            1 => "qsub",
            2 => "qdadd",
            _ => "qdsub",
        };
        ins.class = Class::DataProc;
        ins.mnemonic = format!("{name}{cs}");
        ins.rd = Some(reg(word, 12));
        ins.rn = Some(reg(word, 0));
        ins.rm = Some(reg(word, 16));
        return;
    }

    if lo4 == 0b1001 {
        // Multiply / swap / exclusive family: bits 27..21 decide.
        match (word >> 21) & 0x7F {
            0 | 1 => {
                let acc = word & (1 << 21) != 0;
                let s = word & (1 << 20) != 0;
                ins.class = Class::Multiply;
                ins.sets_flags = s;
                ins.mnemonic = format!(
                    "{}{}{}",
                    if acc { "mla" } else { "mul" },
                    if s { "s" } else { "" },
                    cs
                );
                ins.rd = Some(reg(word, 16));
                ins.rm = Some(reg(word, 0));
                ins.rs = Some(reg(word, 8));
                ins.rn = Some(reg(word, 12));
                return;
            }
            2 | 3 => {
                // umaal (00000100) / mls (00000110); bit20 set is
                // undefined.
                if word & (1 << 20) != 0 {
                    return;
                }
                ins.class = Class::Multiply;
                ins.mnemonic = format!(
                    "{}{cs}",
                    if (word >> 21) & 0x7F == 2 {
                        "umaal"
                    } else {
                        "mls"
                    }
                );
                ins.rd = Some(reg(word, 16));
                ins.rm = Some(reg(word, 0));
                ins.rs = Some(reg(word, 8));
                ins.rn = Some(reg(word, 12));
                return;
            }
            4..=7 => {
                let name = match (word >> 21) & 0x3 {
                    0 => "umull",
                    1 => "umlal",
                    2 => "smull",
                    _ => "smlal",
                };
                let s = word & (1 << 20) != 0;
                ins.class = Class::Multiply;
                ins.sets_flags = s;
                ins.mnemonic = format!("{name}{}{cs}", if s { "s" } else { "" });
                ins.rd = Some(reg(word, 16));
                ins.rn = Some(reg(word, 12));
                ins.rm = Some(reg(word, 0));
                ins.rs = Some(reg(word, 8));
                return;
            }
            8 | 10 => {
                let byte = word & (1 << 22) != 0;
                ins.class = Class::LoadStore;
                ins.byte = byte;
                ins.mnemonic = format!("swp{}{cs}", if byte { "b" } else { "" });
                ins.rd = Some(reg(word, 12));
                ins.rn = Some(reg(word, 16));
                ins.rm = Some(reg(word, 0));
                return;
            }
            12..=15 => {
                if (word >> 8) & 0xF != 0xF {
                    return;
                }
                let name = match (word >> 20) & 0xF {
                    0x8 => "strex",
                    0x9 => "ldrex",
                    0xA => "strexd",
                    0xB => "ldrexd",
                    0xC => "strexb",
                    0xD => "ldrexb",
                    0xE => "strexh",
                    _ => "ldrexh",
                };
                ins.class = Class::LoadStore;
                ins.is_load = name.starts_with("ldr");
                ins.mnemonic = format!("{name}{cs}");
                ins.rd = Some(reg(word, 12));
                ins.rn = Some(reg(word, 16));
                ins.rm = Some(reg(word, 0));
                return;
            }
            _ => {}
        }
    }

    // Extra load/store: bits 7 and 4 set, bits 6..5 != 00.
    if word & 0x90 == 0x90 && (word >> 5) & 0x3 != 0 {
        let p = word & (1 << 24) != 0;
        let u = word & (1 << 23) != 0;
        let imm_off = word & (1 << 22) != 0;
        let w = word & (1 << 21) != 0;
        let l = word & (1 << 20) != 0;
        let sh = (word >> 5) & 0x3;
        let name = match (l, sh) {
            (false, 1) => "strh",
            (true, 1) => "ldrh",
            (false, 2) => "ldrd",
            (true, 2) => "ldrsb",
            (false, 3) => "strd",
            (true, 3) => "ldrsh",
            _ => unreachable!(),
        };
        // Post-indexed with W=1 is the T variant (unprivileged),
        // immediate-offset forms only, and not for ldrd/strd.
        let double = matches!(name, "ldrd" | "strd");
        if !p && w && double {
            return;
        }
        if double && reg(word, 12) == 15 {
            return;
        }
        if !p && w && !imm_off && name == "strh" && (word >> 8) & 0xF != 0 {
            return;
        }
        let t = !p && w;
        ins.class = Class::LoadStore;
        ins.is_load = l || sh >= 2;
        ins.pre_index = p;
        ins.writeback = w && p;
        ins.up = u;
        ins.rn = Some(reg(word, 16));
        ins.rd = Some(reg(word, 12));
        if imm_off {
            let off = (((word >> 8) & 0xF) << 4) | (word & 0xF);
            ins.imm = Some(if u { off as i64 } else { -(off as i64) });
        } else {
            ins.rm = Some(reg(word, 0));
        }
        ins.mnemonic = format!("{name}{}{cs}", if t { "t" } else { "" });
        return;
    }

    // Halfword / signed multiply: 00010xx0 .... .... .... 1xx0 ....
    if lo4 & 0x9 == 0x8 && matches!(hi, 0x10 | 0x12 | 0x13 | 0x14 | 0x16) {
        let x = (word >> 6) & 1 != 0;
        let y = (word >> 5) & 1 != 0;
        let xy = format!("{}{}", if y { "t" } else { "b" }, if x { "t" } else { "b" });
        let name = match (word >> 20) & 0x7 {
            0 => format!("smla{xy}"),
            2 => format!("smlaw{}", if y { "t" } else { "b" }),
            3 => format!("smulw{}", if y { "t" } else { "b" }),
            4 => format!("smlal{xy}"),
            _ => format!("smul{xy}"),
        };
        ins.class = Class::Multiply;
        ins.mnemonic = format!("{name}{cs}");
        ins.rd = Some(reg(word, 16));
        ins.rn = Some(reg(word, 12));
        ins.rs = Some(reg(word, 8));
        ins.rm = Some(reg(word, 0));
        return;
    }
    // SMLAxy long / dual: 01110xx0 ... 00x1 (media space, not here).

    // Data processing, register operand. Also covers the misc
    // encodings above that fell through; opcode bits 24..21 with
    // S=bit20. tst/teq/cmp/cmn with S=0 are MRS/MSR/hint space,
    // already handled; remaining S=0 test ops are undefined.
    decode_data_proc(word, ins, cs, false);
}

fn decode_001(word: u32, ins: &mut Insn, cs: &str) {
    // movw: 00110000 imm4 Rd imm12 ; movt: 00110100
    if word & 0x0FF0_0000 == 0x0300_0000 || word & 0x0FF0_0000 == 0x0340_0000 {
        let top = word & 0x0FF0_0000 == 0x0340_0000;
        ins.class = Class::DataProc;
        ins.mnemonic = format!("{}{cs}", if top { "movt" } else { "movw" });
        ins.rd = Some(reg(word, 12));
        ins.imm = Some(((((word >> 16) & 0xF) << 12) | (word & 0xFFF)) as i64);
        return;
    }
    // MSR immediate / hints: 00110 R 10 mask 1111 rotate imm8
    if word & 0x0FB0_F000 == 0x0320_F000 && (word >> 16) & 0xF != 0 {
        ins.class = Class::Misc;
        ins.mnemonic = format!("msr{cs}");
        ins.imm = Some(rotate_imm(word) as i64);
        return;
    }
    if word & 0x0FFF_F000 == 0x0320_F000 {
        // unreachable (subset of above), kept for clarity
    }
    // Undefined: 00110xx0 with Rd=1111 handled; other 00110 with
    // opcode tst..cmn and S=0 is undefined space.
    decode_data_proc(word, ins, cs, true);
}

fn rotate_imm(word: u32) -> u32 {
    let imm8 = word & 0xFF;
    let rot = ((word >> 8) & 0xF) * 2;
    imm8.rotate_right(rot)
}

fn decode_data_proc(word: u32, ins: &mut Insn, cs: &str, immediate: bool) {
    let opcode = ((word >> 21) & 0xF) as usize;
    let s = word & (1 << 20) != 0;
    let rn = reg(word, 16);
    let rd = reg(word, 12);
    let test_op = (8..=11).contains(&opcode);
    if test_op && !s {
        // MRS/MSR/hint/undefined space; not a data-proc insn.
        // Hint encodings: 00110010 0000 1111 0000 0000 xxxx (nop..)
        if immediate && word & 0x0FFF_FF00 == 0x0320_F000 {
            let hint = word & 0xFF;
            ins.class = Class::Misc;
            ins.mnemonic = match hint {
                0 => "nop".into(),
                1 => "yield".into(),
                2 => "wfe".into(),
                3 => "wfi".into(),
                4 => "sev".into(),
                _ => "hint".into(),
            };
            if hint > 4 {
                ins.imm = Some(hint as i64);
            }
            // Capstone prints hint mnemonics without cond suffix
            // for the AL forms; conditional hints keep the suffix
            // on nop only in newer capstone. Keep suffix except
            // when cond is AL (cs empty anyway).
            if !cs.is_empty() && ins.mnemonic == "nop" {
                ins.mnemonic = format!("nop{cs}");
            }
        }
        return;
    }
    ins.class = Class::DataProc;
    ins.sets_flags = s;
    ins.rd = Some(rd);
    ins.rn = Some(rn);

    if immediate {
        ins.imm = Some(rotate_imm(word) as i64);
    } else {
        ins.rm = Some(reg(word, 0));
        let shift_type = ((word >> 5) & 0x3) as u8;
        ins.shift_type = Some(shift_type);
        if word & 0x10 != 0 {
            ins.rs = Some(reg(word, 8));
            if word & 0x80 != 0 {
                // bit7+bit4 both set was extra load/store/multiply;
                // reaching here means undefined.
                ins.class = Class::Unknown;
                ins.mnemonic = ".byte".into();
                return;
            }
        } else {
            ins.shift_imm = Some(((word >> 7) & 0x1F) as u8);
        }
    }

    if (opcode == 13 || opcode == 15) && immediate && rn != 0 {
        ins.class = Class::Unknown;
        ins.mnemonic = ".byte".into();
        return;
    }
    // Shift aliases for MOV register: lsl/lsr/asr/ror/rrx.
    if opcode == 13 && !immediate && rn != 0
        && (ins.rs.is_some() || ins.shift_imm.unwrap_or(0) != 0
            || ins.shift_type.unwrap_or(0) != 0)
    {
        ins.class = Class::Unknown;
        ins.mnemonic = ".byte".into();
        return;
    }
    if opcode == 13 && !immediate {
        let shift_type = ins.shift_type.unwrap();
        let by_reg = ins.rs.is_some();
        let amt = ins.shift_imm.unwrap_or(0);
        let alias = if by_reg {
            Some(["lsl", "lsr", "asr", "ror"][shift_type as usize])
        } else if amt != 0 || shift_type != 0 {
            Some(match (shift_type, amt) {
                (3, 0) => "rrx",
                _ => ["lsl", "lsr", "asr", "ror"][shift_type as usize],
            })
        } else {
            None
        };
        if let Some(name) = alias {
            ins.mnemonic = format!("{name}{}{cs}", if s { "s" } else { "" });
            return;
        }
    }

    let name = DP_OPS[opcode];
    ins.mnemonic = format!("{name}{}{cs}", if s && !test_op { "s" } else { "" });
}

fn decode_load_store(word: u32, ins: &mut Insn, cs: &str, register_offset: bool) {
    let p = word & (1 << 24) != 0;
    let u = word & (1 << 23) != 0;
    let b = word & (1 << 22) != 0;
    let w = word & (1 << 21) != 0;
    let l = word & (1 << 20) != 0;
    ins.class = Class::LoadStore;
    ins.is_load = l;
    ins.pre_index = p;
    ins.writeback = w && p;
    ins.up = u;
    ins.byte = b;
    ins.rn = Some(reg(word, 16));
    ins.rd = Some(reg(word, 12));
    if register_offset {
        ins.rm = Some(reg(word, 0));
        ins.shift_type = Some(((word >> 5) & 0x3) as u8);
        ins.shift_imm = Some(((word >> 7) & 0x1F) as u8);
        if word & 0x10 != 0 {
            ins.class = Class::Unknown;
            ins.mnemonic = ".byte".into();
            return;
        }
    } else {
        let off = (word & 0xFFF) as i64;
        ins.imm = Some(if u { off } else { -off });
    }
    // pop {rd} alias: ldr rd, [sp], #4
    if l && !p && u && !b && !w && !register_offset && ins.rn == Some(13) && ins.imm == Some(4) {
        ins.class = Class::LoadStoreMulti;
        ins.reglist = 1u16 << ins.rd.unwrap();
        ins.mnemonic = format!("pop{cs}");
        return;
    }
    // Post-indexed with W=1: T variant (ldrt/strt/ldrbt/strbt).
    let t = !p && w;
    ins.mnemonic = format!(
        "{}{}{}{cs}",
        if l { "ldr" } else { "str" },
        if b { "b" } else { "" },
        if t { "t" } else { "" }
    );
}

fn decode_block(word: u32, ins: &mut Insn, cs: &str) {
    let p = word & (1 << 24) != 0;
    let u = word & (1 << 23) != 0;
    let s = word & (1 << 22) != 0;
    let w = word & (1 << 21) != 0;
    let l = word & (1 << 20) != 0;
    let rn = reg(word, 16);
    ins.class = Class::LoadStoreMulti;
    ins.is_load = l;
    ins.pre_index = p;
    ins.up = u;
    ins.writeback = w;
    ins.rn = Some(rn);
    ins.reglist = (word & 0xFFFF) as u16;
    let n_regs = ins.reglist.count_ones();
    // push = stmdb sp!, {..} with >= 2 registers (capstone alias);
    // pop = ldmia sp!, {..} likewise. Single-register forms keep
    // the stmdb/ldm names.
    if !l && p && !u && w && rn == 13 && n_regs >= 2 && !s {
        ins.mnemonic = format!("push{cs}");
        return;
    }
    if l && !p && u && w && rn == 13 && n_regs >= 2 && !s {
        ins.mnemonic = format!("pop{cs}");
        return;
    }
    // Capstone naming: ldm/stm for IA, suffix db/ib/da otherwise.
    let mode = match (p, u) {
        (false, true) => "",
        (true, false) => "db",
        (true, true) => "ib",
        (false, false) => "da",
    };
    ins.mnemonic = format!("{}{mode}{cs}", if l { "ldm" } else { "stm" });
}

fn decode_media(word: u32, ins: &mut Insn, cs: &str) {
    // 011xxxxx .... .... .... ...1.... : parallel add/sub, pack,
    // extend, saturate, bitfield, etc. (ARMv6+). Capstone names
    // for the forms reachable here; anything else stays .byte.
    let op1 = (word >> 20) & 0x1F; // bits 24..20
    let op2 = (word >> 5) & 0x7; // bits 7..5
    ins.rd = Some(reg(word, 12));
    ins.rn = Some(reg(word, 16));
    ins.rm = Some(reg(word, 0));

    // Extend: 01101000/01101110 etc with op2=111 and rotate field.
    // sxtb/sxth/sxtb16/uxtb/uxth/uxtb16 (+a forms when Rn != 1111)
    if op2 == 0b111 {
        let name = match op1 {
            0b01000 => Some(("sxth", "sxtah")),
            0b01010 => Some(("sxtb16", "sxtab16")),
            0b01011 => Some(("sxtb", "sxtab")),
            0b01100 => Some(("uxth", "uxtah")),
            0b01110 => Some(("uxtb16", "uxtab16")),
            0b01111 => Some(("uxtb", "uxtab")),
            _ => None,
        };
        if let Some((plain, acc)) = name {
            ins.class = Class::DataProc;
            ins.mnemonic = format!("{}{cs}", if ins.rn == Some(15) { plain } else { acc });
            ins.shift_type = Some(3);
            ins.shift_imm = Some((((word >> 10) & 0x3) * 8) as u8);
            return;
        }
        // rev/rev16/rbit/revsh: 01101011/01101111... with Rd/Rm
        // patterns 1111 in Rn field already covered above; the
        // byte-reverse forms:
        if word & 0x0FF0_0FF0 == 0x06B0_0F30 {
            ins.class = Class::DataProc;
            ins.mnemonic = format!("rev{cs}");
            return;
        }
        if word & 0x0FF0_0FF0 == 0x06F0_0FB0 {
            ins.class = Class::DataProc;
            ins.mnemonic = format!("revsh{cs}");
            return;
        }
    }
    // Parallel add/sub: 011 op1 Rn Rd 1111 ffff Rm where ffff
    // selects add16/asx/sax/sub16/add8/sub8 and op1 the signed/
    // saturating/halving/unsigned family.
    if (word >> 8) & 0xF == 0xF {
        let kind = match op1 {
            0b00001 => Some("s"),
            0b00101 => Some("q"),
            0b01001 => Some("sh"),
            0b10001 => Some("u"),
            0b10101 => Some("uq"),
            0b11001 => Some("uh"),
            _ => None,
        };
        let form = match (word >> 4) & 0xF {
            0b0001 => Some("add16"),
            0b0011 => Some("asx"),
            0b0101 => Some("sax"),
            0b0111 => Some("sub16"),
            0b1001 => Some("add8"),
            0b1111 => Some("sub8"),
            _ => None,
        };
        if let (Some(kind), Some(form)) = (kind, form) {
            ins.class = Class::DataProc;
            ins.mnemonic = format!("{kind}{form}{cs}");
            return;
        }
    }
    // Pack: pkhbt/pkhtb 01101000 Rn Rd shift 001 Rm (op2=001,
    // bit6 = tb)
    if op1 == 0b01000 && (op2 == 0b001 || op2 == 0b011) {
        ins.class = Class::DataProc;
        ins.mnemonic = format!("{}{cs}", if op2 == 0b001 { "pkhbt" } else { "pkhtb" });
        return;
    }
    // Saturate: ssat/usat 0110 10x0/1110, ssat16/usat16.
    if word & 0x0FE0_0F10 == 0x06A0_0010 || word & 0x0FE0_0F10 == 0x06E0_0010 {
        ins.class = Class::DataProc;
        ins.mnemonic = format!(
            "{}{cs}",
            if word & (1 << 22) != 0 {
                "usat"
            } else {
                "ssat"
            }
        );
        return;
    }
    if word & 0x0FF0_0FF0 == 0x06A0_0F30 || word & 0x0FF0_0FF0 == 0x06E0_0F30 {
        ins.class = Class::DataProc;
        ins.mnemonic = format!(
            "{}{cs}",
            if word & (1 << 22) != 0 {
                "usat16"
            } else {
                "ssat16"
            }
        );
        return;
    }
    // Bitfield: sbfx 01111010, ubfx 01111110, bfi 01111100,
    // bfc 01111100 with Rn=1111.
    match word & 0x0FE0_0070 {
        0x07A0_0050 => {
            ins.class = Class::DataProc;
            ins.mnemonic = format!("sbfx{cs}");
            return;
        }
        0x07E0_0050 => {
            ins.class = Class::DataProc;
            ins.mnemonic = format!("ubfx{cs}");
            return;
        }
        0x07C0_0010 => {
            ins.class = Class::DataProc;
            ins.mnemonic = format!("{}{cs}", if ins.rn == Some(15) { "bfc" } else { "bfi" });
            return;
        }
        _ => {}
    }
    // Dual multiply: 01110000 .... .... .... 00x1 .... (smlad etc),
    // umaal 01110100 ... 0110, mls handled in 000, usad8 01111000.
    if word & 0x0F80_00F0 == 0x0700_0010 {
        let name = match ((word >> 21) & 0x3, (word >> 5) & 0x3) {
            (0, _) => "smlad",
            (1, _) => "smlsd",
            (2, _) => "smlald",
            _ => "smlsld",
        };
        let x = if word & 0x20 != 0 { "x" } else { "" };
        ins.class = Class::Multiply;
        ins.mnemonic = format!("{name}{x}{cs}");
        ins.rs = Some(reg(word, 8));
        return;
    }
    if word & 0x0FF0_00F0 == 0x0740_0060 {
        ins.class = Class::Multiply;
        ins.mnemonic = format!("umaal{cs}");
        ins.rs = Some(reg(word, 8));
        return;
    }
    if word & 0x0FF0_00F0 == 0x0780_00F0 {
        ins.class = Class::Multiply;
        ins.mnemonic = format!("usad8{cs}");
        ins.rs = Some(reg(word, 8));
        return;
    }
    if word & 0x0FF0_00F0 == 0x0780_00F0 {
        unreachable!()
    }
    // SEL: 01101000 Rn Rd 1111 1011 Rm
    if word & 0x0FF0_0FF0 == 0x0680_0FB0 {
        ins.class = Class::DataProc;
        ins.mnemonic = format!("sel{cs}");
        return;
    }
    // Otherwise leave .byte (unknown): literal-pool words land here.
    ins.rd = None;
    ins.rn = None;
    ins.rm = None;
}

/// Decode a run of ARM-state code. Undecodable words become
/// ".byte" pseudo-instructions of size 4, matching skipdata.
pub fn disasm_arm(code: &[u8], base_addr: u32) -> Vec<Insn> {
    let mut out = Vec::with_capacity(code.len() / 4);
    for (i, chunk) in code.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(chunk.try_into().unwrap());
        out.push(decode_arm(word, base_addr.wrapping_add((i * 4) as u32)));
    }
    out
}
