//! Interface/stream provenance census (cycle 33, S4 / P08+P28+P34).
//!
//! Measurement harness only: linear abstract interpretation over
//! every pdata function in the image, tracking register origins
//! (argument / constant / load-from / call-return / stack address)
//! so that (1) indirect dispatch calls expose their vtable base
//! provenance and slot offset, (2) direct calls to a watchlist of
//! interface/device entry points expose argument setup (string
//! literals decoded from the image, struct stores before the
//! call), and (3) stream IOControl export bodies expose their
//! dispatch-code comparisons and per-argument buffer use.
//!
//! No contract value, slot table, or IOCTL meaning is consulted
//! here: names only select the candidate denominator (watchlist /
//! IOControl verb morphology), exactly as in reg_labels. Label
//! grading happens in the cycle analysis. Linear scan only: no
//! CFG merge, conditional instructions are applied and marked,
//! Thumb bodies are counted and skipped. Reproducible from
//! emmc.img only via `wince-analyzer s4-census <emmc.img>`
//! (development subcommand).

use crate::arm::base_mnemonic;
use crate::callsites::import_iat_map;
use crate::infer::obj;
use crate::model::Json;
use crate::trap::{disasm, Mod};
use std::collections::{HashMap, HashSet};

fn hex(v: u32) -> Json {
    Json::str(&format!("0x{v:x}"))
}

#[derive(Clone, Debug, PartialEq)]
enum Origin {
    Arg(u8),
    Entry(u8),
    Const(u32),
    /// entry_sp + x (x negative = local frame)
    StackAddr(i64),
    Load(Box<Origin>, i64),
    Arith(&'static str, Box<Origin>, i64),
    CallRet(String),
    Unknown(&'static str),
}

impl Origin {
    fn show(&self, depth: u32) -> String {
        if depth > 3 {
            return "...".into();
        }
        match self {
            Origin::Arg(n) => format!("arg{n}"),
            Origin::Entry(n) => format!("entry-r{n}"),
            Origin::Const(v) => format!("const:0x{v:x}"),
            Origin::StackAddr(x) => format!("stack{x:+}"),
            Origin::Load(b, off) => {
                if *off >= 0 {
                    format!("load[{}+{off:#x}]", b.show(depth + 1))
                } else {
                    format!("load[{}{off:#x}]", b.show(depth + 1))
                }
            }
            Origin::Arith(op, b, imm) => {
                if *imm >= 0 {
                    format!("({}{}{imm:#x})", b.show(depth + 1), op)
                } else {
                    format!("({}{}{:#x})", b.show(depth + 1), op, imm)
                }
            }
            Origin::CallRet(d) => format!("ret:{d}"),
            Origin::Unknown(w) => format!("unknown:{w}"),
        }
    }
    fn contains_arg(&self, n: u8) -> bool {
        match self {
            Origin::Arg(m) => *m == n,
            Origin::Load(b, _) | Origin::Arith(_, b, _) => {
                b.contains_arg(n)
            }
            _ => false,
        }
    }
    fn as_const(&self) -> Option<u32> {
        match self {
            Origin::Const(v) => Some(*v),
            _ => None,
        }
    }
}

const WATCH: [&str; 9] = [
    "AdvertiseInterface",
    "DmAdvertiseInterface",
    "FSDMGR_AdvertiseInterface",
    "ActivateDevice",
    "ActivateDeviceEx",
    "DeactivateDevice",
    "DeviceIoControl",
    "ForwardDeviceIoControl",
    "CreateFileW",
];
const WATCH_PREFIX: [&str; 4] = ["FSDMGR_", "FSINT_", "FSEXT_", "STOREMGR_"];

fn watched(name: &str) -> bool {
    WATCH.contains(&name)
        || WATCH_PREFIX.iter().any(|p| name.starts_with(p))
}

/// Decode a NUL-terminated wide or ASCII string at a VA in one
/// module. Returns (text, wide). Printable ASCII only; this is
/// for name/registry/device literals, not content analysis.
fn string_at(m: &Mod, va: u32) -> Option<(String, bool)> {
    let rva = va.wrapping_sub(m.base);
    let off = m.pe.rva_to_offset(rva)?;
    let data = &m.data;
    // Wide first: printable,0 pairs.
    let mut text = String::new();
    let mut i = off;
    while i + 1 < data.len() && text.len() < 260 {
        let (a, b) = (data[i], data[i + 1]);
        if a == 0 && b == 0 {
            break;
        }
        if !(0x20..0x7f).contains(&a) || b != 0 {
            text.clear();
            break;
        }
        text.push(a as char);
        i += 2;
    }
    if text.len() >= 2 && i + 1 < data.len() && data[i] == 0 && data[i + 1] == 0
    {
        return Some((text, true));
    }
    let mut text = String::new();
    let mut i = off;
    while i < data.len() && text.len() < 260 {
        let a = data[i];
        if a == 0 {
            break;
        }
        if !(0x20..0x7f).contains(&a) {
            return None;
        }
        text.push(a as char);
        i += 1;
    }
    if text.len() >= 2 && i < data.len() && data[i] == 0 {
        return Some((text, false));
    }
    None
}

struct Ctx<'a> {
    mods: &'a [Mod],
    /// VA (thumb bit cleared) -> (module, name, ordinal)
    export_va: HashMap<u32, (String, String, u32)>,
    /// module name lower -> module index
    mod_by_lower: HashMap<String, usize>,
}

impl<'a> Ctx<'a> {
    fn resolve_va(&self, va: u32) -> Option<(String, String)> {
        self.export_va
            .get(&(va & !1))
            .map(|(m, n, _)| (m.clone(), n.clone()))
    }
    fn resolve_import(
        &self,
        dll_lower: &str,
        name: &Option<String>,
        ordinal: Option<u32>,
    ) -> (String, String) {
        if let Some(n) = name {
            if !n.is_empty() {
                return (dll_lower.to_string(), n.clone());
            }
        }
        if let (Some(&mi), Some(ord)) =
            (self.mod_by_lower.get(dll_lower), ordinal)
        {
            for e in &self.mods[mi].pe.exports {
                if e.ordinal == ord {
                    if let Some(n) = &e.name {
                        return (self.mods[mi].name.clone(), n.clone());
                    }
                }
            }
        }
        (
            dll_lower.to_string(),
            format!("Ordinal_{}", ordinal.unwrap_or(0)),
        )
    }
}

struct Events {
    indirect: Vec<Json>,
    direct_watch: Vec<Json>,
    string_arg_calls: Vec<Json>,
    direct_internal: Vec<Json>,
    indirect_total: i64,
    // IOControl collect-mode accumulators
    cmp_codes: Vec<i64>,
    sub_cmp: Vec<Json>,
    jump_tables: Vec<Json>,
    derefs: Vec<Json>,
    len_cmps: Vec<Json>,
    forwards: Vec<Json>,
    arg_first_use: HashMap<u8, u32>,
}

impl Events {
    fn new() -> Events {
        Events {
            indirect: Vec::new(),
            direct_watch: Vec::new(),
            string_arg_calls: Vec::new(),
            direct_internal: Vec::new(),
            indirect_total: 0,
            cmp_codes: Vec::new(),
            sub_cmp: Vec::new(),
            jump_tables: Vec::new(),
            derefs: Vec::new(),
            len_cmps: Vec::new(),
            forwards: Vec::new(),
            arg_first_use: HashMap::new(),
        }
    }
}

fn args_json(
    m: &Mod,
    regs: &[Origin; 16],
    stack_args: &[(i64, Origin, u32)],
) -> (Json, Json, Json) {
    let args: Vec<Json> =
        (0..4).map(|i| Json::str(&regs[i].show(0))).collect();
    let strings: Vec<Json> = (0..4)
        .map(|i| match regs[i].as_const() {
            Some(v) => match string_at(m, v) {
                Some((t, wide)) => obj(vec![
                    ("text", Json::str(&t)),
                    ("wide", Json::Bool(wide)),
                ]),
                None => Json::Null,
            },
            None => Json::Null,
        })
        .collect();
    let stack: Vec<Json> = stack_args
        .iter()
        .map(|(off, o, va)| {
            obj(vec![
                ("off", Json::int(*off)),
                ("origin", Json::str(&o.show(0))),
                (
                    "string",
                    match o.as_const().and_then(|v| string_at(m, v)) {
                        Some((t, wide)) => obj(vec![
                            ("text", Json::str(&t)),
                            ("wide", Json::Bool(wide)),
                        ]),
                        None => Json::Null,
                    },
                ),
                ("site_va", hex(*va)),
            ])
        })
        .collect();
    (Json::Arr(args), Json::Arr(strings), Json::Arr(stack))
}

/// Scan one function. `collect` enables IOControl-body records.
#[allow(clippy::too_many_arguments)]
fn scan_function(
    ctx: &Ctx,
    m: &Mod,
    func_va: u32,
    end_va: u32,
    stub_map: &HashMap<u32, (String, String)>,
    iat_map: &crate::callsites::IatMap,
    collect: bool,
    ev: &mut Events,
) {
    let insns = disasm(m, func_va, end_va);
    let mut regs: [Origin; 16] = std::array::from_fn(|i| match i {
        0..=3 => Origin::Arg(i as u8),
        4..=11 => Origin::Entry(i as u8),
        13 => Origin::StackAddr(0),
        _ => Origin::Unknown("entry"),
    });
    let mut sp_delta: i64 = 0; // bytes below entry sp
    let mut stack_slots: HashMap<i64, Origin> = HashMap::new();
    let mut stack_args: Vec<(i64, Origin, u32)> = Vec::new();
    // All stores in function: (base origin, offset, value origin, va)
    let mut stores: Vec<(Origin, i64, Origin, u32)> = Vec::new();

    let note_arg_use = |ev: &mut Events, o: &Origin, va: u32| {
        if collect {
            for n in 0..8u8 {
                if o.contains_arg(n) {
                    ev.arg_first_use.entry(n).or_insert(va);
                }
            }
        }
    };

    for ins in &insns {
        let mn = base_mnemonic(&ins.mnemonic).to_string();
        let cond = ins.cond != 0xe;
        // Argument first-use tracking (read operands).
        if collect {
            for r in [ins.rn, ins.rm, ins.rs].into_iter().flatten() {
                if (r as usize) < 16 {
                    let o = regs[r as usize].clone();
                    note_arg_use(ev, &o, ins.addr);
                }
            }
            if mn.starts_with("str") {
                if let Some(rd) = ins.rd {
                    let o = regs[rd as usize].clone();
                    note_arg_use(ev, &o, ins.addr);
                }
            }
        }

        let is_call = mn == "bl"
            || (mn == "blx" && ins.branch_target.is_some());
        let indirect_kind: Option<&str> = if mn == "blx"
            && ins.branch_target.is_none()
        {
            Some("blx")
        } else if mn == "bx" && ins.rm != Some(14) {
            Some("bx")
        } else if mn.starts_with("ldr") && ins.rd == Some(15) {
            Some("ldr-pc")
        } else {
            None
        };

        if is_call || indirect_kind.is_some() {
            // Resolve target description.
            let mut target: Option<(String, String, &'static str)> = None;
            if let Some(tva) = ins.branch_target {
                if let Some((dm, dn)) = stub_map.get(&tva) {
                    target = Some((dm.clone(), dn.clone(), "import-stub"));
                } else if let Some((dm, dn)) = ctx.resolve_va(tva) {
                    target = Some((dm, dn, "export-va"));
                } else {
                    target = Some((
                        m.name.clone(),
                        format!("sub_{tva:x}"),
                        "internal",
                    ));
                }
            } else if let Some(kind) = indirect_kind {
                let torigin = if kind == "ldr-pc" {
                    match ins.rn {
                        Some(rn) if rn == 15 => ins
                            .imm
                            .and_then(|off| {
                                m.dw(ins.addr.wrapping_add(8).wrapping_add(
                                    off as u32,
                                ))
                            })
                            .map(Origin::Const)
                            .unwrap_or(Origin::Unknown("literal")),
                        Some(rn) => Origin::Load(
                            Box::new(regs[rn as usize].clone()),
                            ins.imm.unwrap_or(0),
                        ),
                        None => Origin::Unknown("no-base"),
                    }
                } else {
                    ins.rm
                        .map(|rm| regs[rm as usize].clone())
                        .unwrap_or(Origin::Unknown("no-reg"))
                };
                // Watch resolution through IAT / const VA.
                if let Origin::Load(b, off) = &torigin {
                    if let Some(v) = b.as_const() {
                        let rva = v.wrapping_add(*off as u32)
                            .wrapping_sub(m.base) as i64;
                        if let Some((dll, nm, ord)) = iat_map.get(&rva) {
                            let (dm, dn) =
                                ctx.resolve_import(dll, nm, *ord);
                            target = Some((dm, dn, "iat-load"));
                        }
                    }
                }
                if target.is_none() {
                    if let Some(v) = torigin.as_const() {
                        if let Some((dm, dn)) = ctx.resolve_va(v) {
                            target = Some((dm, dn, "const-va"));
                        }
                    }
                }
                ev.indirect_total += 1;
                let (base_show, offset) = match &torigin {
                    Origin::Load(b, off) => {
                        (Some(b.show(0)), Some(*off))
                    }
                    _ => (None, None),
                };
                let in_range = matches!(offset, Some(o) if (0..=0x60).contains(&o) && o % 4 == 0);
                if in_range || m.name.eq_ignore_ascii_case("fsdmgr.dll") {
                    let (args, _s, stack) =
                        args_json(m, &regs, &stack_args);
                    ev.indirect.push(obj(vec![
                        ("module", Json::str(&m.name)),
                        ("func_va", hex(func_va)),
                        ("call_va", hex(ins.addr)),
                        ("kind", Json::str(kind)),
                        ("cond", Json::Bool(cond)),
                        (
                            "target_reg",
                            if kind == "ldr-pc" {
                                Json::int(15)
                            } else {
                                ins.rm
                                    .map(|r| Json::int(r as i64))
                                    .unwrap_or(Json::Null)
                            },
                        ),
                        (
                            "target_origin",
                            Json::str(&torigin.show(0)),
                        ),
                        (
                            "base_origin",
                            base_show
                                .map(|s| Json::str(&s))
                                .unwrap_or(Json::Null),
                        ),
                        (
                            "offset",
                            offset.map(Json::int).unwrap_or(Json::Null),
                        ),
                        (
                            "resolved",
                            match &target {
                                Some((dm, dn, via)) => obj(vec![
                                    ("module", Json::str(dm)),
                                    ("name", Json::str(dn)),
                                    ("via", Json::str(via)),
                                ]),
                                None => Json::Null,
                            },
                        ),
                        ("args", args),
                        ("stack_args", stack),
                    ]));
                }
            }

            if let Some((dm, dn, via)) = &target {
                let (args, strings, stack) =
                    args_json(m, &regs, &stack_args);
                if watched(dn) {
                    // Stores into the struct argument (any arg whose
                    // origin matches a store base), for Advertise*.
                    let mut struct_stores: Vec<Json> = Vec::new();
                    if dn.contains("AdvertiseInterface") {
                        for (base, off, val, va) in &stores {
                            let hit = (0..4).any(|i| &regs[i] == base);
                            if hit {
                                struct_stores.push(obj(vec![
                                    ("off", Json::int(*off)),
                                    (
                                        "value_origin",
                                        Json::str(&val.show(0)),
                                    ),
                                    (
                                        "value_resolved",
                                        match val
                                            .as_const()
                                            .and_then(|v| {
                                                ctx.resolve_va(v)
                                            }) {
                                            Some((rm, rn)) => obj(vec![
                                                ("module", Json::str(&rm)),
                                                ("name", Json::str(&rn)),
                                            ]),
                                            None => Json::Null,
                                        },
                                    ),
                                    ("site_va", hex(*va)),
                                ]));
                            }
                        }
                    }
                    ev.direct_watch.push(obj(vec![
                        ("module", Json::str(&m.name)),
                        ("func_va", hex(func_va)),
                        ("call_va", hex(ins.addr)),
                        ("target_module", Json::str(dm)),
                        ("target_name", Json::str(dn)),
                        ("via", Json::str(via)),
                        ("cond", Json::Bool(cond)),
                        ("args", args.clone()),
                        ("arg_strings", strings.clone()),
                        ("stack_args", stack.clone()),
                        (
                            "struct_stores",
                            Json::Arr(struct_stores),
                        ),
                    ]));
                }
                // Name-resolution-shaped calls in the two loader
                // modules: internal callee, identifier string in
                // r1 or r2.
                if (m.name.eq_ignore_ascii_case("fsdmgr.dll")
                    || m.name.eq_ignore_ascii_case("devmgr.dll"))
                    && via == &"internal"
                {
                    for pos in [1usize, 2] {
                        if let Some(v) = regs[pos].as_const() {
                            if let Some((t, wide)) = string_at(m, v) {
                                if t.chars().all(|c| {
                                    c.is_ascii_alphanumeric() || c == '_'
                                }) && t.len() >= 3
                                {
                                    ev.string_arg_calls.push(obj(vec![
                                        ("module", Json::str(&m.name)),
                                        ("func_va", hex(func_va)),
                                        ("call_va", hex(ins.addr)),
                                        ("callee_va", Json::str(dn)),
                                        (
                                            "arg_pos",
                                            Json::int(pos as i64),
                                        ),
                                        ("arg1_string", Json::str(&t)),
                                        ("arg1_wide", Json::Bool(wide)),
                                        ("args", args.clone()),
                                        ("stack_args", stack.clone()),
                                    ]));
                                    break;
                                }
                            }
                        }
                    }
                }
                if (m.name.eq_ignore_ascii_case("fsdmgr.dll")
                    || m.name.eq_ignore_ascii_case("devmgr.dll"))
                    && via == &"internal"
                {
                    ev.direct_internal.push(obj(vec![
                        ("module", Json::str(&m.name)),
                        ("func_va", hex(func_va)),
                        ("call_va", hex(ins.addr)),
                        ("callee_va", Json::str(dn)),
                        ("args", args.clone()),
                        ("stack_args", stack.clone()),
                    ]));
                }
                if collect {
                    // Forwarding: which declared args reach this call.
                    let mut positions: Vec<Json> = Vec::new();
                    for i in 0..4 {
                        for n in 0..8u8 {
                            if regs[i].contains_arg(n) {
                                positions.push(obj(vec![
                                    ("pos", Json::int(i as i64)),
                                    ("arg", Json::int(n as i64)),
                                ]));
                            }
                        }
                    }
                    for (off, o, _va) in &stack_args {
                        if *off >= 0 && off % 4 == 0 {
                            for n in 0..8u8 {
                                if o.contains_arg(n) {
                                    positions.push(obj(vec![
                                        (
                                            "pos",
                                            Json::int(4 + off / 4),
                                        ),
                                        ("arg", Json::int(n as i64)),
                                    ]));
                                }
                            }
                        }
                    }
                    if positions.iter().any(|p| {
                        p.get("arg") != Some(&Json::int(0))
                    }) {
                        ev.forwards.push(obj(vec![
                            ("call_va", hex(ins.addr)),
                            (
                                "callee",
                                Json::str(&format!("{dm}!{dn}")),
                            ),
                            ("via", Json::str(via)),
                            ("positions", Json::Arr(positions)),
                        ]));
                    }
                }
            }
            // Clobber caller-saved.
            let desc = match &target {
                Some((dm, dn, _)) => format!("{dm}!{dn}"),
                None => "indirect".to_string(),
            };
            regs[0] = Origin::CallRet(desc);
            for r in [1usize, 2, 3, 12, 14] {
                regs[r] = Origin::Unknown("call-clobber");
            }
            stack_args.clear();
            continue;
        }

        // ---- non-call instructions ----
        match mn.as_str() {
            "push" | "stmdb" => {
                sp_delta += 4 * ins.reglist.count_ones() as i64;
            }
            "pop" | "ldmia" => {
                sp_delta -= 4 * ins.reglist.count_ones() as i64;
                for r in 0..16u8 {
                    if ins.reglist & (1 << r) != 0 && r != 15 {
                        regs[r as usize] = Origin::Unknown("pop");
                    }
                }
            }
            "cmp" | "cmn" | "tst" | "teq" => {
                if collect {
                    if let Some(rn) = ins.rn {
                        let o = regs[rn as usize].clone();
                        let imm = ins.imm.or_else(|| {
                            ins.rm
                                .and_then(|rm| regs[rm as usize].as_const())
                                .map(|v| v as i64)
                        });
                        if o == Origin::Arg(1) {
                            if let Some(v) = imm {
                                ev.cmp_codes.push(v);
                            }
                        } else if let Origin::Arith("-", b, k) = &o {
                            if **b == Origin::Arg(1) {
                                if let Some(v) = imm {
                                    ev.sub_cmp.push(obj(vec![
                                        ("sub", Json::int(-k)),
                                        ("cmp", Json::int(v)),
                                        ("site_va", hex(ins.addr)),
                                    ]));
                                }
                            }
                        }
                        for n in [3u8, 5] {
                            if o == Origin::Arg(n) {
                                if let Some(v) = imm {
                                    ev.len_cmps.push(obj(vec![
                                        ("arg", Json::int(n as i64)),
                                        ("cmp_imm", Json::int(v)),
                                        ("site_va", hex(ins.addr)),
                                    ]));
                                }
                            }
                        }
                    }
                }
            }
            _ if mn.starts_with("ldr") => {
                if let Some(rd) = ins.rd {
                    if rd == 15 {
                        continue; // handled as indirect above
                    }
                    let off = ins.imm.unwrap_or(0);
                    let val = match ins.rn {
                        Some(15) => m
                            .dw(ins
                                .addr
                                .wrapping_add(8)
                                .wrapping_add(off as u32))
                            .map(Origin::Const)
                            .unwrap_or(Origin::Unknown("literal")),
                        Some(13) => {
                            let x = off - sp_delta;
                            if x >= 0 && x % 4 == 0 && x / 4 < 12 {
                                Origin::Arg(4 + (x / 4) as u8)
                            } else if let Some(o) = stack_slots.get(&x) {
                                o.clone()
                            } else {
                                Origin::Unknown("stack-local")
                            }
                        }
                        Some(rn) => {
                            let base = regs[rn as usize].clone();
                            if collect {
                                for n in [2u8, 4, 6] {
                                    if base == Origin::Arg(n)
                                        || matches!(&base, Origin::Arith(_, b, _) if **b == Origin::Arg(n))
                                    {
                                        ev.derefs.push(obj(vec![
                                            ("arg", Json::int(n as i64)),
                                            ("off", Json::int(off)),
                                            ("access", Json::str("load")),
                                            (
                                                "width",
                                                Json::str(&mn),
                                            ),
                                            (
                                                "site_va",
                                                hex(ins.addr),
                                            ),
                                        ]));
                                    }
                                }
                            }
                            Origin::Load(Box::new(base), off)
                        }
                        None => Origin::Unknown("load"),
                    };
                    regs[rd as usize] = val;
                    if ins.writeback {
                        if let Some(rn) = ins.rn {
                            if rn != 13 && rn != 15 {
                                let b = regs[rn as usize].clone();
                                regs[rn as usize] = Origin::Arith(
                                    "+",
                                    Box::new(b),
                                    off,
                                );
                            }
                        }
                    }
                }
            }
            _ if mn.starts_with("str") => {
                if let (Some(rd), Some(rn)) = (ins.rd, ins.rn) {
                    let off = ins.imm.unwrap_or(0);
                    let val = regs[rd as usize].clone();
                    if rn == 13 {
                        let x = off - sp_delta;
                        stack_slots.insert(x, val.clone());
                        if off >= 0 {
                            stack_args.push((off, val.clone(), ins.addr));
                        }
                    } else {
                        let base = regs[rn as usize].clone();
                        if collect {
                            for n in [2u8, 4, 6] {
                                if base == Origin::Arg(n)
                                    || matches!(&base, Origin::Arith(_, b, _) if **b == Origin::Arg(n))
                                {
                                    ev.derefs.push(obj(vec![
                                        ("arg", Json::int(n as i64)),
                                        ("off", Json::int(off)),
                                        ("access", Json::str("store")),
                                        ("width", Json::str(&mn)),
                                        ("site_va", hex(ins.addr)),
                                        (
                                            "value_origin",
                                            Json::str(&val.show(0)),
                                        ),
                                    ]));
                                }
                            }
                        }
                        stores.push((base, off, val, ins.addr));
                    }
                    if ins.writeback && rn != 13 {
                        let b = regs[rn as usize].clone();
                        regs[rn as usize] =
                            Origin::Arith("+", Box::new(b), off);
                    }
                }
            }
            "mov" | "mvn" => {
                if let Some(rd) = ins.rd {
                    let val = if let Some(imm) = ins.imm {
                        if mn == "mvn" {
                            Origin::Const(!(imm as u32))
                        } else {
                            Origin::Const(imm as u32)
                        }
                    } else if let Some(rm) = ins.rm {
                        if ins.shift_imm.unwrap_or(0) == 0
                            && matches!(ins.shift_type, None | Some(0))
                        {
                            regs[rm as usize].clone()
                        } else {
                            Origin::Unknown("shifted-mov")
                        }
                    } else {
                        Origin::Unknown("mov")
                    };
                    regs[rd as usize] = val;
                }
            }
            "add" | "sub" | "orr" | "and" | "eor" | "bic" | "adc"
            | "sbc" | "rsb" => {
                if let Some(rd) = ins.rd {
                    // add rd, pc, #imm -> constant address
                    if ins.rn == Some(15) {
                        if let Some(imm) = ins.imm {
                            let base = ins.addr.wrapping_add(8);
                            let v = if mn == "sub" {
                                base.wrapping_sub(imm as u32)
                            } else {
                                base.wrapping_add(imm as u32)
                            };
                            regs[rd as usize] = Origin::Const(v);
                            continue;
                        }
                    }
                    if ins.rn == Some(13) && rd == 13 {
                        if let Some(imm) = ins.imm {
                            if mn == "sub" {
                                sp_delta += imm;
                            } else if mn == "add" {
                                sp_delta -= imm;
                            }
                        }
                        continue;
                    }
                    let lhs = ins
                        .rn
                        .map(|rn| regs[rn as usize].clone())
                        .unwrap_or(Origin::Unknown("arith"));
                    let val = if let Some(imm) = ins.imm {
                        if let Some(c) = lhs.as_const() {
                            let v = match mn.as_str() {
                                "add" | "adc" => {
                                    c.wrapping_add(imm as u32)
                                }
                                "sub" | "sbc" => {
                                    c.wrapping_sub(imm as u32)
                                }
                                "orr" => c | imm as u32,
                                "and" => c & imm as u32,
                                "eor" => c ^ imm as u32,
                                "bic" => c & !(imm as u32),
                                "rsb" => (imm as u32).wrapping_sub(c),
                                _ => c,
                            };
                            Origin::Const(v)
                        } else if ins.rn == Some(13) {
                            let x = if mn == "sub" {
                                -imm - sp_delta
                            } else {
                                imm - sp_delta
                            };
                            Origin::StackAddr(x)
                        } else {
                            let (op, k): (&'static str, i64) =
                                match mn.as_str() {
                                    "add" | "adc" => ("+", imm),
                                    "sub" | "sbc" => ("-", -imm),
                                    "orr" => ("|", imm),
                                    "and" => ("&", imm),
                                    "eor" => ("^", imm),
                                    "bic" => ("&~", imm),
                                    _ => ("?", imm),
                                };
                            Origin::Arith(op, Box::new(lhs), k)
                        }
                    } else if let Some(rm) = ins.rm {
                        // Jump-table add pc, pc, rm
                        if rd == 15 && collect {
                            let table_base = match &regs[rm as usize] {
                                Origin::Load(b, _) => b.as_const(),
                                _ => None,
                            };
                            let mut bytes: Vec<Json> = Vec::new();
                            if let Some(tb) = table_base {
                                for i in 0..40u32 {
                                    if let Some(w) =
                                        m.dw(tb.wrapping_add(i * 4))
                                    {
                                        for j in 0..4 {
                                            bytes.push(Json::int(
                                                ((w >> (8 * j)) & 0xff)
                                                    as i64,
                                            ));
                                        }
                                    }
                                }
                            }
                            ev.jump_tables.push(obj(vec![
                                ("site_va", hex(ins.addr)),
                                (
                                    "index_origin",
                                    Json::str(
                                        &regs[rm as usize].show(0),
                                    ),
                                ),
                                (
                                    "table_base",
                                    table_base
                                        .map(hex)
                                        .unwrap_or(Json::Null),
                                ),
                                ("table_bytes", Json::Arr(bytes)),
                            ]));
                        }
                        Origin::Unknown("arith-reg")
                    } else {
                        Origin::Unknown("arith")
                    };
                    if rd != 15 {
                        regs[rd as usize] = val;
                    }
                }
            }
            "lsl" | "lsr" | "asr" | "ror" => {
                if let Some(rd) = ins.rd {
                    regs[rd as usize] = Origin::Unknown("shift");
                }
            }
            _ => {
                if let Some(rd) = ins.rd {
                    if rd < 15
                        && !matches!(
                            mn.as_str(),
                            "cmp" | "cmn" | "tst" | "teq" | "b" | "bx"
                        )
                        && !mn.starts_with("str")
                    {
                        regs[rd as usize] = Origin::Unknown("other");
                    }
                }
            }
        }
    }
}

pub fn s4_census_json(modules: &[(String, Vec<u8>)]) -> Json {
    let mods: Vec<Mod> = modules
        .iter()
        .filter_map(|(name, data)| Mod::new(name.clone(), data.clone()))
        .collect();
    let mut export_va: HashMap<u32, (String, String, u32)> =
        HashMap::new();
    let mut mod_by_lower: HashMap<String, usize> = HashMap::new();
    for (i, m) in mods.iter().enumerate() {
        mod_by_lower.insert(m.name.to_lowercase(), i);
        for e in &m.pe.exports {
            if let Some(name) = &e.name {
                if e.forwarder.is_none() {
                    export_va
                        .entry(m.base.wrapping_add(e.rva & !1))
                        .or_insert_with(|| {
                            (m.name.clone(), name.clone(), e.ordinal)
                        });
                }
            }
        }
    }
    let ctx = Ctx {
        mods: &mods,
        export_va,
        mod_by_lower,
    };

    let mut ev = Events::new();
    let mut functions_scanned: i64 = 0;
    let mut functions_skipped_large: i64 = 0;
    let mut iocontrol_bodies: Vec<Json> = Vec::new();

    for m in &mods {
        let iat_map = import_iat_map(&m.pe, &m.data);
        // Import jump stubs: ldr ip,[pc,#x] ; ldr pc,[ip,#y]
        // (or ldr ip,[ip,#y] ; bx ip).
        let mut stub_map: HashMap<u32, (String, String)> = HashMap::new();
        for &st in &m.starts {
            let va = m.base.wrapping_add(st);
            let end = m.base.wrapping_add(m.func_end(st));
            if end.wrapping_sub(va) > 0x10000 || end <= va {
                continue;
            }
            let insns = disasm(m, va, end);
            for w in insns.windows(2) {
                let (a, b) = (&w[0], &w[1]);
                if base_mnemonic(&a.mnemonic) == "ldr"
                    && a.rd == Some(12)
                    && a.rn == Some(15)
                    && base_mnemonic(&b.mnemonic) == "ldr"
                    && b.rn == Some(12)
                    && (b.rd == Some(15) || b.rd == Some(12))
                {
                    if let Some(off) = a.imm {
                        if let Some(lit) = m.dw(
                            a.addr.wrapping_add(8).wrapping_add(off as u32),
                        ) {
                            let rva = lit
                                .wrapping_add(b.imm.unwrap_or(0) as u32)
                                .wrapping_sub(m.base)
                                as i64;
                            if let Some((dll, nm, ord)) =
                                iat_map.get(&rva)
                            {
                                stub_map.insert(
                                    a.addr,
                                    ctx.resolve_import(dll, nm, *ord),
                                );
                            }
                        }
                    }
                }
            }
        }

        for &st in &m.starts {
            let va = m.base.wrapping_add(st);
            let end = m.base.wrapping_add(m.func_end(st));
            if end.wrapping_sub(va) > 0x10000 || end <= va {
                functions_skipped_large += 1;
                continue;
            }
            functions_scanned += 1;
            scan_function(&ctx, m, va, end, &stub_map, &iat_map, false, &mut ev);
        }

        // IOControl export bodies (verb morphology selects the
        // denominator only).
        for e in &m.pe.exports {
            let name = match &e.name {
                Some(n)
                    if n == "IOControl" || n.ends_with("_IOControl") =>
                {
                    n.clone()
                }
                _ => continue,
            };
            let thumb = e.rva & 1 != 0;
            let va = m.base.wrapping_add(e.rva & !1);
            let end = m.base.wrapping_add(m.func_end(e.rva & !1));
            let mut bev = Events::new();
            if !thumb && e.forwarder.is_none() {
                scan_function(
                    &ctx, m, va, end, &stub_map, &iat_map, true, &mut bev,
                );
            }
            let mut codes: Vec<i64> = bev.cmp_codes.clone();
            codes.sort_unstable();
            codes.dedup();
            let mut first_use: Vec<(String, Json)> = bev
                .arg_first_use
                .iter()
                .map(|(n, va)| (format!("arg{n}"), hex(*va)))
                .collect();
            first_use.sort_by(|a, b| a.0.cmp(&b.0));
            iocontrol_bodies.push(obj(vec![
                ("module", Json::str(&m.name)),
                ("name", Json::str(&name)),
                ("ordinal", Json::int(e.ordinal as i64)),
                ("va", hex(va)),
                ("size", Json::int(end.wrapping_sub(va) as i64)),
                ("thumb", Json::Bool(thumb)),
                (
                    "forwarder",
                    e.forwarder
                        .as_ref()
                        .map(|f| Json::str(f))
                        .unwrap_or(Json::Null),
                ),
                (
                    "cmp_codes",
                    Json::Arr(
                        codes
                            .iter()
                            .map(|c| Json::str(&format!("0x{:x}", *c as u32)))
                            .collect(),
                    ),
                ),
                ("sub_cmp", Json::Arr(bev.sub_cmp)),
                ("jump_tables", Json::Arr(bev.jump_tables)),
                ("derefs", Json::Arr(bev.derefs)),
                ("len_cmps", Json::Arr(bev.len_cmps)),
                ("forwards", Json::Arr(bev.forwards)),
                ("arg_first_use", Json::Obj(first_use)),
            ]));
        }
    }

    let watch_names: HashSet<String> = ev
        .direct_watch
        .iter()
        .filter_map(|d| match d.get("target_name") {
            Some(Json::Str(s)) => Some(s.clone()),
            _ => None,
        })
        .collect();
    obj(vec![
        ("format", Json::str("s4-census/1")),
        (
            "summary",
            obj(vec![
                ("modules", Json::int(mods.len() as i64)),
                ("functions_scanned", Json::int(functions_scanned)),
                (
                    "functions_skipped_large",
                    Json::int(functions_skipped_large),
                ),
                ("indirect_total", Json::int(ev.indirect_total)),
                (
                    "indirect_recorded",
                    Json::int(ev.indirect.len() as i64),
                ),
                (
                    "direct_watch_calls",
                    Json::int(ev.direct_watch.len() as i64),
                ),
                (
                    "direct_watch_names",
                    Json::Arr(
                        {
                            let mut v: Vec<String> =
                                watch_names.into_iter().collect();
                            v.sort();
                            v
                        }
                        .iter()
                        .map(|s| Json::str(s))
                        .collect(),
                    ),
                ),
                (
                    "string_arg_calls",
                    Json::int(ev.string_arg_calls.len() as i64),
                ),
                (
                    "iocontrol_bodies",
                    Json::int(iocontrol_bodies.len() as i64),
                ),
            ]),
        ),
        ("indirect_calls", Json::Arr(ev.indirect)),
        ("direct_watch_calls", Json::Arr(ev.direct_watch)),
        ("string_arg_calls", Json::Arr(ev.string_arg_calls)),
        ("direct_internal_calls", Json::Arr(ev.direct_internal)),
        ("iocontrol_bodies", Json::Arr(iocontrol_bodies)),
    ])
}
