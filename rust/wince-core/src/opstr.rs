//! Capstone-compatible ARM operand-text formatting.
//!
//! The inference layers consume (mnemonic, op_str) text and the
//! body fingerprints hash normalised operand text, so the Rust
//! port needs byte-identical operand strings for the instruction
//! forms that occur in real code. Golden-checked against capstone
//! over every distinct word in the .pdata bodies of the input
//! image.

use crate::arm::{Class, Insn};

pub fn reg_name(r: u8) -> &'static str {
    match r {
        0 => "r0",
        1 => "r1",
        2 => "r2",
        3 => "r3",
        4 => "r4",
        5 => "r5",
        6 => "r6",
        7 => "r7",
        8 => "r8",
        9 => "sb",
        10 => "sl",
        11 => "fp",
        12 => "ip",
        13 => "sp",
        14 => "lr",
        _ => "pc",
    }
}

/// Capstone immediate: decimal below 10, hex otherwise.
fn imm_str(v: i64) -> String {
    if (-10 < v && v < 10) {
        format!("#{v}")
    } else if v < 0 {
        format!("#-0x{:x}", -v)
    } else {
        format!("#0x{v:x}")
    }
}

fn shift_suffix(ins: &Insn) -> String {
    let ty = match ins.shift_type {
        Some(t) => t,
        None => return String::new(),
    };
    if let Some(rs) = ins.rs {
        // register shift (data-proc only)
        if ins.class == Class::DataProc {
            return format!(
                ", {} {}",
                ["lsl", "lsr", "asr", "ror"][ty as usize],
                reg_name(rs)
            );
        }
        return String::new();
    }
    let amt = ins.shift_imm.unwrap_or(0);
    if ty == 0 && amt == 0 {
        return String::new();
    }
    if ty == 3 && amt == 0 {
        return ", rrx".to_string();
    }
    let amt = if amt == 0 { 32 } else { amt };
    format!(", {} #{}", ["lsl", "lsr", "asr", "ror"][ty as usize], amt)
}

fn operand2(ins: &Insn) -> String {
    if let Some(imm) = ins.imm {
        // Non-canonical modified-immediate encodings print as
        // "#imm8, #rot" in capstone.
        let word = ins.word;
        if (word >> 25) & 0x7 == 0b001 {
            let imm8 = word & 0xFF;
            let rot = (word >> 8) & 0xF;
            if rot != 0 && (imm8 % 4 == 0 || (rot == 14 && imm8 <= 3)) {
                return format!("#{imm8}, #{}", rot * 2);
            }
        }
        return imm_str(imm);
    }
    let rm = reg_name(ins.rm.unwrap_or(0));
    format!("{rm}{}", shift_suffix(ins))
}

fn mem_operand(ins: &Insn) -> String {
    let rn = reg_name(ins.rn.unwrap_or(0));
    if ins.pre_index {
        if let Some(imm) = ins.imm {
            if imm == 0 {
                format!("[{rn}]{}", if ins.writeback { "!" } else { "" })
            } else {
                format!(
                    "[{rn}, {}]{}",
                    imm_str(imm),
                    if ins.writeback { "!" } else { "" }
                )
            }
        } else {
            let sign = if ins.up { "" } else { "-" };
            format!(
                "[{rn}, {sign}{}{}]{}",
                reg_name(ins.rm.unwrap_or(0)),
                shift_suffix(ins),
                if ins.writeback { "!" } else { "" }
            )
        }
    } else if let Some(imm) = ins.imm {
        if imm == 0 && !ins.up {
            format!("[{rn}], #-0")
        } else {
            format!("[{rn}], {}", imm_str(imm))
        }
    } else {
        let sign = if ins.up { "" } else { "-" };
        format!(
            "[{rn}], {sign}{}{}",
            reg_name(ins.rm.unwrap_or(0)),
            shift_suffix(ins)
        )
    }
}

fn reglist_str(list: u16) -> String {
    let regs: Vec<&str> = (0..16u8)
        .filter(|r| list & (1 << r) != 0)
        .map(reg_name)
        .collect();
    format!("{{{}}}", regs.join(", "))
}

fn base_of(mn: &str) -> &str {
    // Strip condition suffix, then the s suffix: movsmi -> mov,
    // umlalsmi -> umlal, lsls -> lsl.
    let mut m = mn;
    for cond in [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
    ] {
        if let Some(stripped) = m.strip_suffix(cond) {
            if stripped.len() >= 3 || matches!(stripped, "b" | "bl" | "bx") {
                m = stripped;
                break;
            }
        }
    }
    if let Some(stripped) = m.strip_suffix('s') {
        if matches!(
            stripped,
            "mov"
                | "mvn"
                | "and"
                | "eor"
                | "sub"
                | "rsb"
                | "add"
                | "adc"
                | "sbc"
                | "rsc"
                | "orr"
                | "bic"
                | "lsl"
                | "lsr"
                | "asr"
                | "ror"
                | "mul"
                | "mla"
                | "umull"
                | "umlal"
                | "smull"
                | "smlal"
        ) {
            return stripped;
        }
    }
    m
}

/// Format operands the way capstone's ARM printer does.
pub fn format_operands(ins: &Insn) -> String {
    let mn = ins.mnemonic.as_str();
    let word = ins.word;
    match ins.class {
        Class::Unknown => {
            let b = word.to_le_bytes();
            format!(
                ".byte 0x{:02x}, 0x{:02x}, 0x{:02x}, 0x{:02x}",
                b[0], b[1], b[2], b[3]
            )
            .trim_start_matches(".byte ")
            .to_string()
        }
        Class::Branch => match ins.branch_target {
            Some(t) => format!("#0x{t:x}"),
            None => imm_str(ins.imm.unwrap_or(0)),
        },
        Class::BranchExchange => reg_name(ins.rm.unwrap_or(0)).to_string(),
        Class::Svc => imm_str(ins.imm.unwrap_or(0)),
        Class::LoadStoreMulti => {
            if mn.starts_with("push") || mn.starts_with("pop") {
                reglist_str(ins.reglist)
            } else if mn.starts_with("rfe") || mn.starts_with("srs") {
                let mode = ["da", "ia", "db", "ib"]
                    [(((word >> 24) & 1) << 1 | ((word >> 23) & 1)) as usize];
                let _ = mode;
                format!(
                    "{}{}",
                    reg_name(ins.rn.unwrap_or(0)),
                    if ins.writeback { "!" } else { "" }
                )
            } else {
                format!(
                    "{}{}, {}{}",
                    reg_name(ins.rn.unwrap_or(0)),
                    if ins.writeback { "!" } else { "" },
                    reglist_str(ins.reglist),
                    if word & (1 << 22) != 0 { " ^" } else { "" }
                )
            }
        }
        Class::LoadStore => {
            if mn == "pld" || mn.starts_with("pld") && ins.rd.is_none() {
                let rn = reg_name(ins.rn.unwrap_or(0));
                return match ins.imm {
                    Some(0) | None => format!("[{rn}]"),
                    Some(v) => format!("[{rn}, {}]", imm_str(if ins.up { v } else { -v })),
                };
            }
            if mn.starts_with("push") || mn.starts_with("pop") {
                return reglist_str(ins.reglist);
            }
            if mn.starts_with("swp") {
                return format!(
                    "{}, {}, [{}]",
                    reg_name(ins.rd.unwrap_or(0)),
                    reg_name(ins.rm.unwrap_or(0)),
                    reg_name(ins.rn.unwrap_or(0))
                );
            }
            if mn.starts_with("ldrex") || mn.starts_with("strex") {
                if mn.starts_with("strex") {
                    return format!(
                        "{}, {}, [{}]",
                        reg_name(ins.rd.unwrap_or(0)),
                        reg_name(ins.rm.unwrap_or(0)),
                        reg_name(ins.rn.unwrap_or(0))
                    );
                }
                return format!(
                    "{}, [{}]",
                    reg_name(ins.rd.unwrap_or(0)),
                    reg_name(ins.rn.unwrap_or(0))
                );
            }
            let rd = ins.rd.unwrap_or(0);
            if mn.starts_with("ldrd") || mn.starts_with("strd") {
                format!(
                    "{}, {}, {}",
                    reg_name(rd),
                    reg_name(rd.wrapping_add(1) & 0xF),
                    mem_operand(ins)
                )
            } else {
                format!("{}, {}", reg_name(rd), mem_operand(ins))
            }
        }
        Class::Multiply => {
            let rd = reg_name(ins.rd.unwrap_or(0));
            let rn = reg_name(ins.rn.unwrap_or(0));
            let rm = reg_name(ins.rm.unwrap_or(0));
            let rs = reg_name(ins.rs.unwrap_or(0));
            let base = base_of(mn);
            if matches!(base, "umull" | "umlal" | "smull" | "smlal") || mn.starts_with("umaal") {
                format!("{rn}, {rd}, {rm}, {rs}")
            } else if base == "mul" || mn.starts_with("smul") && !mn.starts_with("smulw") {
                // mul / smulxy: rd, rm, rs
                if base == "mul" {
                    format!("{rd}, {rm}, {rs}")
                } else {
                    format!("{rd}, {rm}, {rs}")
                }
            } else {
                format!("{rd}, {rm}, {rs}, {rn}")
            }
        }
        Class::Coproc => coproc_operands(ins),
        Class::Misc => misc_operands(ins),
        Class::DataProc => data_proc_operands(ins),
    }
}

fn data_proc_operands(ins: &Insn) -> String {
    let mn = ins.mnemonic.as_str();
    let rd = reg_name(ins.rd.unwrap_or(0));
    // shift aliases: lsl/lsr/asr/ror/rrx rd, rm, #amt
    let base = base_of(mn);
    if matches!(base, "lsl" | "lsr" | "asr" | "ror") && ins.imm.is_none() {
        let rm = reg_name(ins.rm.unwrap_or(0));
        if let Some(rs) = ins.rs {
            return format!("{rd}, {rm}, {}", reg_name(rs));
        }
        let amt = ins.shift_imm.unwrap_or(0);
        let amt = if amt == 0 && base != "lsl" {
            32
        } else {
            amt as i64
        };
        return format!("{rd}, {rm}, {}", imm_str(amt));
    }
    if base == "rrx" {
        return format!("{rd}, {}", reg_name(ins.rm.unwrap_or(0)));
    }
    if mn.starts_with("movw") || mn.starts_with("movt") {
        return format!("{rd}, {}", imm_str(ins.imm.unwrap_or(0)));
    }
    // media / extend / saturate / bitfield forms
    if mn.starts_with("rev")
        || mn.starts_with("sxt")
        || mn.starts_with("uxt")
        || mn.starts_with("rbit")
    {
        let rm = reg_name(ins.rm.unwrap_or(0));
        if ins.rn.is_some()
            && ins.rn != Some(15)
            && (mn.contains("sxtab")
                || mn.contains("uxtab")
                || mn.contains("sxtah")
                || mn.contains("uxtah"))
        {
            let rot = ins.shift_imm.unwrap_or(0);
            if rot != 0 {
                return format!("{rd}, {}, {rm}, ror #{}", reg_name(ins.rn.unwrap()), rot);
            }
            return format!("{rd}, {}, {rm}", reg_name(ins.rn.unwrap()));
        }
        let rot = ins.shift_imm.unwrap_or(0);
        if rot != 0 {
            return format!("{rd}, {rm}, ror #{rot}");
        }
        return format!("{rd}, {rm}");
    }
    if mn.starts_with("sbfx") || mn.starts_with("ubfx") {
        let lsb = (ins.word >> 7) & 0x1F;
        let width = ((ins.word >> 16) & 0x1F) + 1;
        return format!(
            "{rd}, {}, {}, {}",
            reg_name((ins.word & 0xF) as u8),
            imm_str(lsb as i64),
            imm_str(width as i64)
        );
    }
    if mn.starts_with("bfi") {
        let lsb = (ins.word >> 7) & 0x1F;
        let msb = (ins.word >> 16) & 0x1F;
        return format!(
            "{rd}, {}, {}, {}",
            reg_name((ins.word & 0xF) as u8),
            imm_str(lsb as i64),
            imm_str((msb - lsb + 1) as i64)
        );
    }
    if mn.starts_with("bfc") {
        let lsb = (ins.word >> 7) & 0x1F;
        let msb = (ins.word >> 16) & 0x1F;
        return format!(
            "{rd}, {}, {}",
            imm_str(lsb as i64),
            imm_str((msb - lsb + 1) as i64)
        );
    }
    if mn.starts_with("usat") || mn.starts_with("ssat") {
        if mn.contains("sat16") {
            return format!(
                "{rd}, {}, {}",
                imm_str(((ins.word >> 16) & 0xF) as i64),
                reg_name(ins.rm.unwrap_or(0))
            );
        }
        let sat = (ins.word >> 16) & 0x1F;
        let sh = (ins.word >> 7) & 0x1F;
        let ty = (ins.word >> 6) & 1;
        if sh != 0 {
            return format!(
                "{rd}, {}, {}, {} #{}",
                imm_str(sat as i64),
                reg_name(ins.rm.unwrap_or(0)),
                if ty != 0 { "asr" } else { "lsl" },
                sh
            );
        }
        return format!(
            "{rd}, {}, {}",
            imm_str(sat as i64),
            reg_name(ins.rm.unwrap_or(0))
        );
    }
    if mn.starts_with("sel") || mn.starts_with("pkh") {
        if mn.starts_with("pkh") {
            let sh = (ins.word >> 7) & 0x1F;
            if sh != 0 {
                let ty = if mn.contains("pkhtb") { "asr" } else { "lsl" };
                return format!(
                    "{rd}, {}, {}, {ty} #{}",
                    reg_name(ins.rn.unwrap_or(0)),
                    reg_name(ins.rm.unwrap_or(0)),
                    sh
                );
            }
        }
        return format!(
            "{rd}, {}, {}",
            reg_name(ins.rn.unwrap_or(0)),
            reg_name(ins.rm.unwrap_or(0))
        );
    }
    // parallel add/sub and dual multiply: rd, rn, rm
    if ins.imm.is_none()
        && ins.rs.is_none()
        && ins.shift_type.is_none()
        && ins.rn.is_some()
        && !matches!(
            base,
            "and"
                | "eor"
                | "sub"
                | "rsb"
                | "add"
                | "adc"
                | "sbc"
                | "rsc"
                | "tst"
                | "teq"
                | "cmp"
                | "cmn"
                | "orr"
                | "mov"
                | "bic"
                | "mvn"
                | "qadd"
                | "qsub"
                | "qdadd"
                | "qdsub"
        )
    {
        return format!(
            "{rd}, {}, {}",
            reg_name(ins.rn.unwrap()),
            reg_name(ins.rm.unwrap_or(0))
        );
    }
    if matches!(base, "tst" | "teq" | "cmp" | "cmn") {
        return format!("{}, {}", reg_name(ins.rn.unwrap_or(0)), operand2(ins));
    }
    if matches!(base, "mov" | "mvn") {
        return format!("{rd}, {}", operand2(ins));
    }
    if matches!(base, "qadd" | "qsub" | "qdadd" | "qdsub") {
        // rd, rm, rn (capstone order)
        return format!(
            "{rd}, {}, {}",
            reg_name(ins.rn.unwrap_or(0)),
            reg_name(ins.rm.unwrap_or(0))
        );
    }
    format!("{rd}, {}, {}", reg_name(ins.rn.unwrap_or(0)), operand2(ins))
}

fn coproc_operands(ins: &Insn) -> String {
    let word = ins.word;
    let mn = ins.mnemonic.as_str();
    let cp = (word >> 8) & 0xF;
    if mn.starts_with("ldc") || mn.starts_with("stc") {
        let crd = (word >> 12) & 0xF;
        let rn = reg_name(ins.rn.unwrap_or(0));
        let p = word & (1 << 24) != 0;
        let u = word & (1 << 23) != 0;
        let w = word & (1 << 21) != 0;
        let imm = (word & 0xFF) as i64 * 4;
        if !p && !w {
            // option form
            return format!(
                "p{cp}, c{crd}, [{rn}], {{{}}}",
                if word & 0xFF == 0 {
                    "0".to_string()
                } else {
                    format!("0x{:x}", word & 0xFF)
                }
            );
        }
        let off = if u { imm } else { -imm };
        if imm == 0 {
            if w && p {
                return format!("p{cp}, c{crd}, [{rn}, #0]!");
            }
            return format!("p{cp}, c{crd}, [{rn}]");
        }
        if p {
            format!(
                "p{cp}, c{crd}, [{rn}, {}]{}",
                imm_str(off),
                if w { "!" } else { "" }
            )
        } else {
            format!("p{cp}, c{crd}, [{rn}], {}", imm_str(off))
        }
    } else if mn.starts_with("mcrr") || mn.starts_with("mrrc") {
        let opc = (word >> 4) & 0xF;
        format!(
            "p{cp}, {}, {}, {}, c{}",
            imm_str(opc as i64),
            reg_name(ins.rd.unwrap_or(0)),
            reg_name(ins.rn.unwrap_or(0)),
            word & 0xF
        )
    } else if mn.starts_with("mcr") || mn.starts_with("mrc") {
        let opc1 = (word >> 21) & 0x7;
        let opc2 = (word >> 5) & 0x7;
        format!(
            "p{cp}, {}, {}, c{}, c{}, {}",
            imm_str(opc1 as i64),
            reg_name(ins.rd.unwrap_or(0)),
            (word >> 16) & 0xF,
            word & 0xF,
            imm_str(opc2 as i64)
        )
    } else {
        // cdp
        let opc1 = (word >> 20) & 0xF;
        let opc2 = (word >> 5) & 0x7;
        format!(
            "p{cp}, {}, c{}, c{}, c{}, {}",
            imm_str(opc1 as i64),
            (word >> 12) & 0xF,
            (word >> 16) & 0xF,
            word & 0xF,
            imm_str(opc2 as i64)
        )
    }
}

fn misc_operands(ins: &Insn) -> String {
    let mn = ins.mnemonic.as_str();
    let word = ins.word;
    if mn.starts_with("clz") {
        return format!(
            "{}, {}",
            reg_name(ins.rd.unwrap_or(0)),
            reg_name(ins.rm.unwrap_or(0))
        );
    }
    if mn.starts_with("bkpt") {
        return imm_str(ins.imm.unwrap_or(0));
    }
    if mn.starts_with("mrs") {
        let r = word & (1 << 22) != 0;
        return format!(
            "{}, {}",
            reg_name(ins.rd.unwrap_or(0)),
            if r { "spsr" } else { "apsr" }
        );
    }
    if mn.starts_with("msr") {
        let r = word & (1 << 22) != 0;
        let mask = (word >> 16) & 0xF;
        let fields = if !r && mask == 0b1000 {
            "apsr_nzcvq".to_string()
        } else {
            let mut f = String::new();
            if mask & 8 != 0 {
                f.push('f');
            }
            if mask & 4 != 0 {
                f.push('s');
            }
            if mask & 2 != 0 {
                f.push('x');
            }
            if mask & 1 != 0 {
                f.push('c');
            }
            format!("{}_{}", if r { "spsr" } else { "cpsr" }, f)
        };
        if let Some(imm) = ins.imm {
            // capstone prints the rotated immediate and rotation
            let rot = ((word >> 8) & 0xF) * 2;
            if rot != 0 && (word & 0xFF) % 4 == 0 {
                return format!("{fields}, #{}, #{}", word & 0xFF, rot);
            }
            return format!("{fields}, {}", imm_str(imm));
        }
        return format!("{fields}, {}", reg_name(ins.rm.unwrap_or(0)));
    }
    if mn == "cps" || mn.starts_with("cps") {
        if mn == "cps" {
            return imm_str((word & 0x1F) as i64);
        }
        return String::new();
    }
    if mn.starts_with("setend") {
        return if word & (1 << 9) != 0 { "be" } else { "le" }.to_string();
    }
    if matches!(
        mn,
        "nop" | "yield" | "wfe" | "wfi" | "sev" | "dmb" | "dsb" | "isb"
    ) {
        if matches!(mn, "dmb" | "dsb" | "isb") {
            return match word & 0xF {
                0xF => "sy".to_string(),
                0xE => "st".to_string(),
                0xB => "ish".to_string(),
                0xA => "ishst".to_string(),
                0x7 => "nsh".to_string(),
                0x6 => "nshst".to_string(),
                0x3 => "osh".to_string(),
                0x2 => "oshst".to_string(),
                v => imm_str(v as i64),
            };
        }
        return String::new();
    }
    if mn == "hint" {
        return imm_str(ins.imm.unwrap_or(0));
    }
    String::new()
}
