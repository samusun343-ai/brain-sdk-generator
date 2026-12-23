//! Stub -> implementation resolution. Port of
//! `extract/layers/stub_impl.py` (adoption logic identical;
//! golden-checked differentially against the Python layer on the
//! same results + modules).
//!
//! A stub export's own body carries no argument evidence: the count
//! lives in the implementation it forwards to. Routes (image bytes
//! only, no hardcoded names):
//!
//! 1. Census-held trap stubs: stub -> (bucket, slot) ->
//!    implementation + descriptor info entry, with the hold-reason
//!    revalidation rules from the Python original (info vs solid
//!    count, constant/thunk implementations, impure twins, shared
//!    traps, impure constant-synthesis stubs, kernel slot-stub twin
//!    adoption).
//! 2. Tiny direct-call wrappers (<= 8 instructions, one direct
//!    `bl`, no argument reads, no synthesised return): callee
//!    resolved as internal function, same-module export, or import
//!    thunk via the IAT.
//!
//! Adoption is conservative: a filed argc of 1+ must already equal
//! the derived count; a placeholder adopts it with a generic
//! prototype. Variadic families and dispute/split/conflict tags are
//! held. Tier moves low/none -> medium only; never a demotion.

use crate::dynreg::{derive_dynamic_registration, DynDoc};
use crate::model::{filed_argc, parse_prototype, Entry, Json, Results};
use crate::scan::{scan_function_owncode, OwnCode};
use crate::trap::{derive_from_mods, disasm, info_entry_sane, owner_mod, Derivation, Mod};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const RULE_TAG: &str = "stub-impl:impl-argc";

const VARIADIC_SUBSTRINGS: [&str; 4] = ["printf", "scanf", "snprintf", "wsprintf"];
const BLOCK_SUBSTRINGS: [&str; 8] = [
    "split",
    "dispute",
    "conflict",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "ghidra:disagree",
    "forwarder:",
];

fn blocked(entry: &Entry, name: &str) -> Option<&'static str> {
    let lower = name.to_lowercase();
    if VARIADIC_SUBSTRINGS.iter().any(|s| lower.contains(s)) {
        return Some("variadic family");
    }
    let evidence = entry.evidence();
    if evidence
        .iter()
        .any(|t| BLOCK_SUBSTRINGS.iter().any(|b| t.contains(b)))
    {
        return Some("blocked evidence tag");
    }
    None
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn obj_set(o: &mut Json, key: &str, value: Json) {
    if let Json::Obj(fields) = o {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => fields.push((key.to_string(), value)),
        }
    }
}

fn held_with(mut change: Json, reason: String) -> Json {
    obj_set(&mut change, "reason", Json::Str(reason));
    change
}

/// Apply a derived argc to one low/none entry, or return a hold
/// reason. Mutates the entry and the change record on adoption.
fn adopt_inner(
    entry: &mut Entry,
    name: &str,
    pred: i64,
    mechanism: &str,
    change: &mut Json,
    filed: i64,
) -> Option<String> {
    if filed >= 1 && filed != pred {
        return Some(format!("filed {filed} != derived {pred}"));
    }
    let old_proto = entry.prototype().map(|s| s.to_string());
    let old_tier = entry.confidence().map(|s| s.to_string());
    let new_proto = if filed == pred && pred >= 1 {
        old_proto.clone().unwrap_or_default()
    } else {
        // Placeholder (or a filed 0): generic form, generic DWORD
        // return unless the filed prototype carries one.
        let ret = if filed == 0
            && old_proto.as_deref().map(|p| !p.is_empty()).unwrap_or(false)
            && !old_proto.as_deref().unwrap_or("").starts_with("void *")
        {
            parse_prototype(old_proto.as_deref().unwrap_or("").trim_end_matches(';'))
                .0
                .unwrap_or_else(|| "DWORD".into())
        } else {
            "DWORD".into()
        };
        if pred == 0 {
            format!("{ret} {name}(void);")
        } else {
            let args: Vec<String> = (0..pred).map(|i| format!("DWORD a{i}")).collect();
            format!("{ret} {name}({});", args.join(", "))
        }
    };
    entry.set("prototype", Json::Str(new_proto.clone()));
    entry.set("sig_confidence", Json::str("medium"));
    if entry.source() == Some("unknown") {
        entry.set("sig_source", Json::str("inferred"));
    }
    let mut ev = entry.evidence();
    let tag = format!("{RULE_TAG}:{mechanism}");
    if !ev.contains(&tag) {
        ev.push(tag);
    }
    entry.set_evidence(ev);
    obj_set(
        change,
        "old_prototype",
        old_proto.map(Json::Str).unwrap_or(Json::Null),
    );
    obj_set(change, "new_prototype", Json::Str(new_proto));
    obj_set(
        change,
        "old_tier",
        old_tier.map(Json::Str).unwrap_or(Json::Null),
    );
    obj_set(change, "new_tier", Json::str("medium"));
    obj_set(change, "derived_argc", Json::int(pred));
    obj_set(change, "mechanism", Json::str(mechanism));
    None
}

fn adopt_or_hold(
    entry: &mut Entry,
    name: &str,
    pred: i64,
    mechanism: &str,
    change: &mut Json,
) -> Option<String> {
    match filed_argc(entry) {
        None => Some("unparseable prototype".into()),
        Some(filed) => adopt_inner(entry, name, pred, mechanism, change, filed as i64),
    }
}

// ---------------------------------------------------------------------------
// Body text helpers (capstone-shaped mnemonic + operand text)
// ---------------------------------------------------------------------------

pub struct TextInsn {
    pub addr: u32,
    pub mn: String,
    pub op: String,
}

pub fn text_disasm(mod_: &Mod, start_va: u32, end_va: u32) -> Vec<TextInsn> {
    disasm(mod_, start_va, end_va)
        .iter()
        .map(|ins| TextInsn {
            addr: ins.addr,
            mn: ins.mnemonic.clone(),
            op: crate::opstr::format_operands(ins),
        })
        .collect()
}

/// Instructions of an export body up to its return, or [].
fn body(mod_: &Mod, name: &str) -> Vec<TextInsn> {
    let exp = match mod_.exports.get(&Some(name.to_string())) {
        Some(e) if e.forwarder.is_none() => e,
        _ => return Vec::new(),
    };
    let rva = exp.rva & !1;
    let ins = text_disasm(
        mod_,
        mod_.base.wrapping_add(rva),
        mod_.base.wrapping_add(mod_.func_end(rva)),
    );
    let mut out = Vec::new();
    for i in ins {
        let stop = (i.mn == "bx" && i.op.trim() == "lr")
            || (i.mn == "mov" && i.op.trim() == "pc, lr")
            || (i.mn.starts_with("pop") && i.op.contains("pc"));
        out.push(i);
        if stop {
            break;
        }
    }
    out
}

/// Argument registers written with a constant/literal/global value
/// in a tiny body, or None when the body is not the strict
/// forwarding shape. `branch_reg` is the trap jump register.
fn synth_regs(body: &[TextInsn], branch_reg: Option<&str>) -> Option<BTreeSet<i64>> {
    let mut synth = BTreeSet::new();
    let mut literal_regs: HashSet<String> = HashSet::new();
    for i in body {
        let mn = i.mn.as_str();
        let op = i.op.trim();
        if mn == "bx" {
            break;
        }
        if matches!(mn, "str" | "push" | "stmfd" | "stmdb")
            && (op.contains("lr") || op.contains("sp"))
        {
            continue;
        }
        if mn == "mov" && op == "lr, pc" {
            continue;
        }
        // (mov|mvn) r[0-3], #...
        if matches!(mn, "mov" | "mvn") {
            if let Some(reg) = match_arg_reg_imm(op) {
                if Some(reg.as_str()) != branch_reg {
                    synth.insert(reg[1..].parse::<i64>().unwrap());
                }
                continue;
            }
        }
        // ldr* \w+, [pc, ...
        if mn.starts_with("ldr") {
            if let Some(reg) = match_ldr_pc(op) {
                literal_regs.insert(reg.clone());
                if is_arg_reg(&reg) && Some(reg.as_str()) != branch_reg {
                    synth.insert(reg[1..].parse::<i64>().unwrap());
                }
                continue;
            }
            // ldr* \w+, [\w+(, #0x..)?]
            if let Some((dst, base)) = match_ldr_reg(op) {
                if literal_regs.contains(&base) {
                    literal_regs.insert(dst.clone());
                    if is_arg_reg(&dst) && Some(dst.as_str()) != branch_reg {
                        synth.insert(dst[1..].parse::<i64>().unwrap());
                    }
                    continue;
                }
            }
        }
        return None;
    }
    Some(synth)
}

fn is_arg_reg(s: &str) -> bool {
    s.len() == 2 && s.starts_with('r') && matches!(s.as_bytes()[1], b'0'..=b'3')
}

/// `r[0-3],\s*#` at the start of op.
fn match_arg_reg_imm(op: &str) -> Option<String> {
    let reg = op.get(..2)?;
    if !is_arg_reg(reg) {
        return None;
    }
    let rest = op[2..].strip_prefix(',')?.trim_start();
    if rest.starts_with('#') {
        Some(reg.to_string())
    } else {
        None
    }
}

/// `(\w+),\s*\[pc,` at the start of op.
fn match_ldr_pc(op: &str) -> Option<String> {
    let (dst, rest) = op.split_once(',')?;
    let dst = dst.trim();
    if dst.is_empty() || !dst.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let rest = rest.trim_start();
    // [pc] with no #imm is offset 0 (cycle 98).
    if rest.starts_with("[pc,") || rest.starts_with("[pc]") {
        Some(dst.to_string())
    } else {
        None
    }
}

/// `(\w+),\s*\[(\w+)(, #0x[0-9a-fA-F]+)?\]$`
fn match_ldr_reg(op: &str) -> Option<(String, String)> {
    let (dst, rest) = op.split_once(',')?;
    let dst = dst.trim();
    if dst.is_empty() || !dst.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let inner = rest.trim().strip_prefix('[')?.strip_suffix(']')?;
    let parts: Vec<&str> = inner.split(',').map(|p| p.trim()).collect();
    let base = parts[0];
    if base.is_empty() || !base.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    match parts.len() {
        1 => Some((dst.to_string(), base.to_string())),
        2 => {
            let imm = parts[1].strip_prefix("#0x")?;
            if !imm.is_empty() && imm.chars().all(|c| c.is_ascii_hexdigit()) {
                Some((dst.to_string(), base.to_string()))
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Shared trap-layer helpers (trap_dispatch.py adoption half)
// ---------------------------------------------------------------------------

pub fn twin_of(name: &str) -> String {
    match name.strip_prefix("k.") {
        Some(rest) => rest.to_string(),
        None => format!("k.{name}"),
    }
}

/// (pure, reason). Pure = no calls, body ends at the first bx, and
/// writes only the branch register, lr, ip or sp.
pub fn stub_purity(mod_: &Mod, name: &str) -> (bool, String) {
    let exp = match mod_.exports.get(&Some(name.to_string())) {
        Some(e) => e,
        None => return (false, "no-export".into()),
    };
    let rva = exp.rva & !1;
    let end = mod_.func_end(rva);
    if mod_.pe.rva_to_offset(rva).is_none() {
        return (false, "no-off".into());
    }
    let insns = text_disasm(
        mod_,
        mod_.base.wrapping_add(rva),
        mod_.base.wrapping_add(end),
    );
    let mut branch_reg: Option<String> = None;
    let mut written: BTreeSet<String> = BTreeSet::new();
    let mut calls = 0;
    for ins in &insns {
        if ins.mn == "bx" {
            branch_reg = Some(ins.op.trim().to_string());
            break;
        }
        if ins.mn == "bl" || ins.mn == "blx" {
            calls += 1;
        }
        if matches!(
            ins.mn.as_str(),
            "mov" | "ldr" | "add" | "sub" | "and" | "orr" | "eor" | "mvn" | "rsb" | "lsl"
                | "lsr" | "asr" | "ror"
        ) {
            if let Some(reg) = leading_reg(&ins.op) {
                written.insert(reg);
            }
        }
    }
    if calls > 0 {
        return (false, format!("calls={calls}"));
    }
    let branch_reg = match branch_reg {
        Some(b) => b,
        None => return (false, "no-bx".into()),
    };
    let bad: Vec<&String> = written
        .iter()
        .filter(|w| is_arg_reg(w) && **w != branch_reg)
        .collect();
    if !bad.is_empty() {
        let desc = bad
            .iter()
            .map(|w| format!("'{w}'"))
            .collect::<Vec<_>>()
            .join(", ");
        return (false, format!("writes [{desc}]"));
    }
    (true, format!("branch={branch_reg}"))
}

/// `^(r\d+|lr|ip|sp|pc)\b`
fn leading_reg(op: &str) -> Option<String> {
    for reg in ["lr", "ip", "sp", "pc"] {
        if let Some(rest) = op.strip_prefix(reg) {
            if rest.is_empty() || !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            {
                return Some(reg.to_string());
            }
        }
    }
    if op.starts_with('r') {
        let digits: String = op[1..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            return Some(format!("r{digits}"));
        }
    }
    None
}

/// Owncode for the implementation function at va.
pub fn impl_owncode(mod_: &Mod, va: u32) -> OwnCode {
    let rva = va.wrapping_sub(mod_.base);
    let end = mod_.func_end(rva);
    scan_function_owncode(&mod_.pe, &mod_.data, rva, end, false)
}

/// True when the impl is a <=3-insn stub whose r0 comes only from
/// a mov-immediate (returns a constant).
pub fn is_const_stub(mod_: &Mod, va: u32, oc: &OwnCode) -> bool {
    if !oc.is_stub || oc.n_insns > 3 {
        return false;
    }
    if !oc.live_at_call.is_empty() {
        return false;
    }
    let rva = va.wrapping_sub(mod_.base);
    let end = mod_.func_end(rva);
    if mod_.pe.rva_to_offset(rva).is_none() {
        return false;
    }
    let insns = text_disasm(
        mod_,
        mod_.base.wrapping_add(rva),
        mod_.base.wrapping_add(end),
    );
    let mut saw_const = false;
    for ins in &insns {
        if ins.mn == "bx" {
            break;
        }
        if matches!(ins.mn.as_str(), "ldr" | "bl" | "blx") {
            return false;
        }
        if ins.mn == "mov" && ins.op.starts_with("r0, #") {
            saw_const = true;
        }
    }
    saw_const
}

/// Solid impl argc per the R26 criteria, or None.
pub fn solid_argc(oc: &OwnCode) -> Option<i64> {
    if oc.is_thunk {
        return None;
    }
    if oc.argc_stack != 0 {
        return None;
    }
    if let Some(floor) = oc.argc {
        if oc.live_at_call.iter().all(|&l| (l as i64) < floor) {
            return Some(floor);
        }
        return None;
    }
    if oc.live_at_call.is_empty() && oc.returns_value {
        return Some(0);
    }
    None
}

// ---------------------------------------------------------------------------
// Census-held trap stubs
// ---------------------------------------------------------------------------

pub struct CensusImpl {
    pub impl_va: Option<u32>,
    pub owner: Option<usize>,
    pub info: Option<i64>,
    pub info_sane: bool,
    pub mult: i64,
}

pub fn census_impl(
    drv: &Derivation,
    mods: &[Mod],
    mod_index: &HashMap<String, usize>,
    doc: &DynDoc,
    bucket: i64,
    u: i64,
    module: &str,
) -> Option<CensusImpl> {
    if let Some(desc) = drv.registered.get(&bucket) {
        if u >= desc.count as i64 {
            return None;
        }
        let om_b = mod_index.get(&desc.table_b_owner).copied();
        let om_i = mod_index.get(&desc.info_owner).copied();
        let impl_va = om_b.and_then(|i| {
            mods[i].dw(desc.table_b.wrapping_add((u as u32).wrapping_mul(4)))
        });
        let loader = drv.loader.as_ref()?;
        let esz = 1i64 << loader.entry_shift;
        let info_va = desc.info.wrapping_add((u * esz) as u32);
        let e0 = om_i.and_then(|i| mods[i].dw(info_va));
        let e1 = om_i.and_then(|i| mods[i].dw(info_va.wrapping_add(4)));
        let info = e0.map(|v| (v as i64) & loader.argc_mask);
        let mut mult = 0i64;
        if let (Some(impl_va), Some(i)) = (impl_va, om_b) {
            if impl_va != 0 {
                mult = (0..desc.count as u32)
                    .filter(|k| {
                        mods[i].dw(desc.table_b.wrapping_add(k.wrapping_mul(4)))
                            == Some(impl_va)
                    })
                    .count() as i64;
            }
        }
        return Some(CensusImpl {
            impl_va,
            owner: om_b,
            info,
            info_sane: info_entry_sane(e0.unwrap_or(0), e1.unwrap_or(0)),
            mult,
        });
    }
    let slot = doc.slots.get(&(bucket as u32))?;
    if u >= slot.count as i64 {
        return None;
    }
    let kernel = module.to_lowercase().starts_with("k.");
    let ent = &slot.entries[u as usize];
    let impl_va = if kernel { ent.impl_kernel } else { ent.impl_user };
    let info = (ent.info_e0 & 0xF) as i64;
    let mult = if impl_va != 0 {
        slot.entries
            .iter()
            .filter(|e| (if kernel { e.impl_kernel } else { e.impl_user }) == impl_va)
            .count() as i64
    } else {
        0
    };
    let owner = if impl_va != 0 {
        owner_mod(mods, impl_va).map(|m| {
            mods.iter()
                .position(|x| std::ptr::eq(x, m))
                .unwrap_or(usize::MAX)
        })
    } else {
        None
    };
    Some(CensusImpl {
        impl_va: Some(impl_va),
        owner,
        info: Some(info),
        info_sane: info_entry_sane(ent.info_e0, ent.info_e1),
        mult,
    })
}

fn apply_census(
    results: &mut Results,
    drv: &Derivation,
    mods: &[Mod],
    mod_index: &HashMap<String, usize>,
    doc: &DynDoc,
    changes: &mut Vec<Json>,
    held: &mut Vec<Json>,
    allow_twin: bool,
) {
    let mut names_per_trap: HashMap<(i64, i64), HashSet<Option<String>>> = HashMap::new();
    for r in &drv.rows {
        names_per_trap
            .entry((r.bucket, r.u))
            .or_default()
            .insert(r.name.clone());
    }
    let res_by_lower = results.by_lower();
    for row in &drv.rows {
        let (module, name) = (&row.module, &row.name);
        let name = match name {
            Some(n) => n.clone(),
            None => continue,
        };
        let rkey = match res_by_lower.get(&module.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        // Snapshot the entry facts the decision reads; adoption
        // mutates through entry_mut at the end.
        let (confidence, export_kind, is_forwarder, blocked_reason, filed) = {
            let entry = match results.entry(&rkey, &name) {
                Some(e) => e,
                None => continue,
            };
            (
                entry.confidence().map(|s| s.to_string()),
                entry.get_str("export_kind").map(|s| s.to_string()),
                entry.get("is_forwarder").map(|v| *v == Json::Bool(true)),
                blocked(entry, &name),
                filed_argc(entry).map(|v| v as i64),
            )
        };
        if export_kind.as_deref() == Some("data") {
            continue;
        }
        if !matches!(confidence.as_deref(), Some("low") | Some("none")) {
            continue;
        }
        if is_forwarder == Some(true) {
            continue;
        }
        let resolved = match census_impl(drv, mods, mod_index, doc, row.bucket, row.u, module)
        {
            Some(r) => r,
            None => continue,
        };
        let (impl_va, owner, info) = match (resolved.impl_va, resolved.owner, resolved.info) {
            (Some(i), Some(o), Some(info)) if i != 0 && resolved.info_sane => (i, o, info),
            _ => continue,
        };
        let m_idx = match mod_index.get(module) {
            Some(&i) if mods[i].exports.contains_key(&Some(name.clone())) => i,
            _ => continue,
        };
        let mut change = obj(vec![
            ("module", Json::str(module)),
            ("export", Json::str(&name)),
            ("bucket", Json::int(row.bucket)),
            ("u", Json::int(row.u)),
            ("impl", Json::Str(format!("{impl_va:#x}"))),
            ("info_argc", Json::int(info)),
        ]);
        if let Some(reason) = blocked_reason {
            held.push(held_with(change, reason.into()));
            continue;
        }
        let om = &mods[owner];
        let oc = impl_owncode(om, impl_va);
        let solid = solid_argc(&oc);
        let floor = oc.argc;
        let stack = oc.argc_stack;
        let (pure, _) = stub_purity(&mods[m_idx], &name);
        // Twin entry facts.  The census-twin-slot mechanism
        // and the shared-impl exception read the twin entry's
        // filed argc (cross-entry transfer, LOSO twin source);
        // under a twin mask they must not fire (cycle 77, X2).
        let (twin_usable, twin_filed) = if !allow_twin {
            (false, None)
        } else {
            let twin = res_by_lower
                .get(&twin_of(module).to_lowercase())
                .and_then(|k| results.entry(k, &name));
            (
                twin.map(|t| t.usable()).unwrap_or(false),
                twin.and_then(|t| filed_argc(t)).map(|v| v as i64),
            )
        };

        let mut pred: Option<i64> = None;
        let mut mechanism: Option<&str> = None;
        if pure {
            let base = if info > 0 { Some(info) } else { solid };
            match base {
                None => {
                    if row.via == "twin"
                        && twin_usable
                        && filed.map(|f| f >= 1).unwrap_or(false)
                        && twin_filed == filed
                    {
                        pred = filed;
                        mechanism = Some("census-twin-slot");
                    } else {
                        held.push(held_with(change, "no info/solid argc".into()));
                        continue;
                    }
                }
                Some(base) => {
                    let shared = names_per_trap
                        .get(&(row.bucket, row.u))
                        .map(|s| s.len() > 1)
                        .unwrap_or(false);
                    if shared && !(row.via == "self" && info > 0 && floor == Some(info)) {
                        if row.via == "twin"
                            && twin_usable
                            && filed.map(|f| f >= 1).unwrap_or(false)
                            && twin_filed == filed
                        {
                            pred = filed;
                            mechanism = Some("census-twin-slot");
                        } else {
                            held.push(held_with(change, "shared trap (generic)".into()));
                            continue;
                        }
                    }
                    if pred.is_none()
                        && resolved.mult > 1
                        && !((Some(info) == filed && twin_usable && twin_filed == filed)
                            || (info == 0 && solid == Some(0) && filed == Some(0)))
                    {
                        held.push(held_with(change, "impl shared in table".into()));
                        continue;
                    }
                    if pred.is_none() && floor.map(|f| f > base).unwrap_or(false) {
                        held.push(held_with(
                            change,
                            format!("impl floor {} > derived {base}", floor.unwrap()),
                        ));
                        continue;
                    }
                    if pred.is_none() && base <= 4 && stack != 0 {
                        held.push(held_with(
                            change,
                            format!("stack args for argc {base}"),
                        ));
                        continue;
                    }
                    if pred.is_none() && base > 4 && stack != 0 && stack != base - 4 {
                        held.push(held_with(
                            change,
                            format!("stack mismatch for argc {base}"),
                        ));
                        continue;
                    }
                    if pred.is_none() {
                        pred = Some(base);
                    }
                    if mechanism.is_none() {
                        mechanism = Some(if oc.is_thunk {
                            "census-thunk-impl"
                        } else if is_const_stub(om, impl_va, &oc) {
                            "census-const-impl"
                        } else if shared {
                            "census-shared-alias"
                        } else if solid.is_some() && Some(info) != solid {
                            "census-info-solid"
                        } else {
                            "census-held"
                        });
                    }
                }
            }
        } else {
            // Impure tiny stub: constant synthesis only.
            let body = body(&mods[m_idx], &name);
            let mut head_len = 0usize;
            for i in &body {
                head_len += 1;
                if i.mn == "bx" {
                    break;
                }
            }
            if head_len > 8 || info <= 0 {
                held.push(held_with(change, "impure stub shape".into()));
                continue;
            }
            let branch = body
                .iter()
                .find(|i| i.mn == "bx")
                .map(|i| i.op.trim().to_string());
            let synth = synth_regs(&body, branch.as_deref());
            let synth_ok = synth
                .as_ref()
                .map(|s| !s.is_empty() && s.iter().all(|r| *r >= 0 && *r < info))
                .unwrap_or(false);
            if !synth_ok {
                let desc = match &synth {
                    Some(s) => format!(
                        "[{}]",
                        s.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(", ")
                    ),
                    None => "None".into(),
                };
                held.push(held_with(
                    change,
                    format!("impure stub synthesis {desc}"),
                ));
                continue;
            }
            let synth = synth.unwrap();
            if floor.map(|f| f > info).unwrap_or(false) {
                held.push(held_with(
                    change,
                    format!("impl floor {} > info {info}", floor.unwrap()),
                ));
                continue;
            }
            pred = Some(info - synth.len() as i64);
            mechanism = Some("census-impure-synth");
            obj_set(
                &mut change,
                "synth_regs",
                Json::Arr(synth.iter().map(|v| Json::int(*v)).collect()),
            );
        }
        let (pred, mechanism) = (pred.unwrap(), mechanism.unwrap());
        let entry = results.entry_mut(&rkey, &name).unwrap();
        match adopt_or_hold(entry, &name, pred, mechanism, &mut change) {
            Some(reason) => held.push(held_with(change, reason)),
            None => changes.push(change),
        }
    }
}

// ---------------------------------------------------------------------------
// Tiny direct-call wrappers
// ---------------------------------------------------------------------------

type IatHit = (String, Option<String>, Option<u32>);

/// (module_lower, slot_va) -> (dll, name, ordinal).
fn iat_map(mods: &[Mod]) -> HashMap<(String, u32), IatHit> {
    let mut out = HashMap::new();
    for m in mods {
        if m.pe.data_directories.len() <= 1 {
            continue;
        }
        let imp_rva = m.pe.data_directories[1].0;
        if imp_rva == 0 {
            continue;
        }
        let off = match m.pe.rva_to_offset(imp_rva) {
            Some(o) => o,
            None => continue,
        };
        let mut idx = 0usize;
        loop {
            let d_off = off + 20 * idx;
            idx += 1;
            if d_off + 20 > m.data.len() {
                break;
            }
            let rd = |o: usize| u32::from_le_bytes(m.data[o..o + 4].try_into().unwrap());
            let (ilt_rva, dll_rva, iat_rva) = (rd(d_off), rd(d_off + 12), rd(d_off + 16));
            if ilt_rva == 0 && dll_rva == 0 {
                break;
            }
            let dll = match read_cstring_at_rva(m, dll_rva) {
                Some(d) => d,
                None => continue,
            };
            let thunk_off = match m.pe.rva_to_offset(if ilt_rva != 0 { ilt_rva } else { iat_rva })
            {
                Some(o) => o,
                None => continue,
            };
            let mut j = 0u32;
            loop {
                let t_off = thunk_off + 4 * j as usize;
                if t_off + 4 > m.data.len() {
                    break;
                }
                let thunk = rd(t_off);
                let slot_va = m
                    .base
                    .wrapping_add(if iat_rva != 0 { iat_rva } else { ilt_rva })
                    .wrapping_add(4 * j);
                j += 1;
                if thunk == 0 {
                    break;
                }
                if thunk & 0x8000_0000 != 0 {
                    out.insert(
                        (m.name.to_lowercase(), slot_va),
                        (dll.clone(), None, Some(thunk & 0xFFFF)),
                    );
                } else if let Some(hn) = m.pe.rva_to_offset(thunk & 0x7FFF_FFFF) {
                    let start = hn + 2;
                    let limit = (hn + 258).min(m.data.len());
                    if start < limit {
                        if let Some(rel) = m.data[start..limit].iter().position(|&b| b == 0) {
                            let name: String = m.data[start..start + rel]
                                .iter()
                                .map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' })
                                .collect();
                            out.insert(
                                (m.name.to_lowercase(), slot_va),
                                (dll.clone(), Some(name), None),
                            );
                        }
                    }
                }
            }
        }
    }
    out
}

fn read_cstring_at_rva(m: &Mod, rva: u32) -> Option<String> {
    let off = m.pe.rva_to_offset(rva)?;
    let slice = m.data.get(off..)?;
    let end = slice.iter().position(|&b| b == 0)?;
    Some(
        slice[..end]
            .iter()
            .map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' })
            .collect(),
    )
}

/// Import target of an IAT thunk at va, or None.
fn thunk_iat(
    mod_: &Mod,
    va: u32,
    iat: &HashMap<(String, u32), IatHit>,
) -> Option<IatHit> {
    let ins = text_disasm(
        mod_,
        va,
        mod_.base.wrapping_add(mod_.func_end(va.wrapping_sub(mod_.base))),
    );
    let mut vals: HashMap<String, Option<u32>> = HashMap::new();
    for i in ins.iter().take(6) {
        let (mn, op) = (i.mn.as_str(), i.op.trim());
        if mn == "bx" {
            break;
        }
        if mn.starts_with("ldr") && (op.contains("[pc,") || op.contains("[pc]")) {
            let dst = op.split(',').next().unwrap_or("").trim().to_string();
            // [pc] with no #imm is offset 0 (cycle 98).
            let imm = first_imm(op).or_else(|| op.contains("[pc]").then_some(0));
            if let Some(imm) = imm {
                vals.insert(
                    dst,
                    mod_.dw(i.addr.wrapping_add(8).wrapping_add(imm as u32)),
                );
            }
        } else if mn.starts_with("ldr") && op.contains('[') {
            let dst = op.split(',').next().unwrap_or("").trim().to_string();
            let inner = op.split_once('[').map(|(_, r)| r.trim_end_matches(']')).unwrap_or("");
            let parts: Vec<&str> = inner.split(',').map(|p| p.trim()).collect();
            let base = vals.get(parts[0]).copied().flatten();
            if let Some(base) = base {
                if parts.len() == 1 {
                    if let Some(hit) = iat.get(&(mod_.name.to_lowercase(), base)) {
                        return Some(hit.clone());
                    }
                    vals.insert(dst, mod_.dw(base));
                } else {
                    vals.insert(dst, None);
                }
            } else {
                vals.insert(dst, None);
            }
        } else if mn == "mov" && op.contains(',') {
            let (dst, src) = op.split_once(',').unwrap();
            let (dst, src) = (dst.trim().to_string(), src.trim());
            if let Some(v) = vals.get(src).copied() {
                vals.insert(dst, v);
            }
        }
    }
    None
}

/// First `#(-?0x[0-9a-fA-F]+|-?\d+)` in op text.
fn first_imm(op: &str) -> Option<i64> {
    let start = op.find('#')? + 1;
    let rest = &op[start..];
    let (sign, rest) = match rest.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1, rest),
    };
    if let Some(hex) = rest.strip_prefix("0x") {
        let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if digits.is_empty() {
            return None;
        }
        i64::from_str_radix(&digits, 16).ok().map(|v| sign * v)
    } else {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        digits.parse::<i64>().ok().map(|v| sign * v)
    }
}

fn pre_ok(x: &str) -> bool {
    // ^(str lr, \[sp, #-4\]!|push \{[^}]*\blr\b[^}]*\}|
    //   mov r[0-3], #|mvn r[0-3], #|ldr \w+, \[pc,|ldr r[0-3], \[\w+\])
    if x.starts_with("str lr, [sp, #-4]!") {
        return true;
    }
    if let Some(rest) = x.strip_prefix("push {") {
        if let Some(close) = rest.find('}') {
            let inside = &rest[..close];
            if inside
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|w| w == "lr")
            {
                return true;
            }
        }
    }
    for mn in ["mov ", "mvn "] {
        if let Some(rest) = x.strip_prefix(mn) {
            if match_arg_reg_imm(rest).is_some() {
                return true;
            }
        }
    }
    if let Some(rest) = x.strip_prefix("ldr ") {
        if match_ldr_pc(rest).is_some() {
            return true;
        }
        // ldr r[0-3], [\w+]
        if let Some((dst, base)) = match_ldr_reg(rest) {
            if is_arg_reg(&dst) && !base.is_empty() {
                // match_ldr_reg also allows an imm offset; the
                // regex does not.
                if !rest.contains('#') {
                    return true;
                }
            }
        }
    }
    false
}

fn post_ok(x: &str) -> bool {
    // ^(pop\w* \{[^}]*\}|bx lr|mov pc, lr|cmp r0, #|moveq r0, #|
    //   movne r0, #|lsl r0, r0,|asr r0, r0,|and r0, r0,|
    //   ldr r0, \[r0,|add r0, r0,|b #|beq #|bne #)
    if x.starts_with("pop") {
        let rest = &x[3..];
        let word_len = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .map(|c| c.len_utf8())
            .sum::<usize>();
        if rest[word_len..].starts_with(" {") && rest[word_len..].contains('}') {
            return true;
        }
    }
    const PREFIXES: [&str; 13] = [
        "bx lr",
        "mov pc, lr",
        "cmp r0, #",
        "moveq r0, #",
        "movne r0, #",
        "lsl r0, r0,",
        "asr r0, r0,",
        "and r0, r0,",
        "ldr r0, [r0,",
        "add r0, r0,",
        "b #",
        "beq #",
        "bne #",
    ];
    // [r0] with no #imm is offset 0 (cycle 98).
    PREFIXES.iter().any(|p| x.starts_with(p)) || x.starts_with("ldr r0, [r0]")
}

fn apply_bl_wrappers(
    results: &mut Results,
    mods: &[Mod],
    changes: &mut Vec<Json>,
    held: &mut Vec<Json>,
) {
    let iat = iat_map(mods);
    let mut ord_map: HashMap<(String, u32), String> = HashMap::new();
    let mut exp_by_va: HashMap<u32, (String, String)> = HashMap::new();
    for m in mods {
        for e in &m.pe.exports {
            if let Some(name) = &e.name {
                ord_map.insert((m.name.to_lowercase(), e.ordinal), name.clone());
                exp_by_va.insert(m.base.wrapping_add(e.rva & !1), (m.name.clone(), name.clone()));
            }
        }
    }
    // Python iterates m.exports dict (name -> export, ordinal-only
    // under None): ord_map/exp_by_va get the None name for
    // ordinal-only exports too. Replicate: last export per name
    // wins in the dict; iteration order is insertion order.
    let res_by_lower = results.by_lower();
    let entry_facts = |results: &Results, mod_name: &str, exp_name: &str| -> Option<(bool, Option<i64>)> {
        let k = res_by_lower.get(&mod_name.to_lowercase())?;
        let e = results.entry(k, exp_name)?;
        Some((e.usable(), filed_argc(e).map(|v| v as i64)))
    };

    let mut mod_names: Vec<String> = results.modules.iter().map(|(n, _)| n.clone()).collect();
    mod_names.sort();
    for mod_name in mod_names {
        let m_idx = match mods
            .iter()
            .position(|m| m.name.to_lowercase() == mod_name.to_lowercase())
        {
            Some(i) => i,
            None => continue,
        };
        let mut names: Vec<String> = results
            .modules
            .iter()
            .find(|(n, _)| n == &mod_name)
            .map(|(_, entries)| entries.iter().map(|(k, _)| k.clone()).collect())
            .unwrap_or_default();
        names.sort();
        for name in names {
            let (confidence, export_kind, is_forwarder, blocked_reason) = {
                let entry = match results.entry(&mod_name, &name) {
                    Some(e) => e,
                    None => continue,
                };
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.get("is_forwarder").map(|v| *v == Json::Bool(true)),
                    blocked(entry, &name),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("none")) {
                continue;
            }
            if export_kind.as_deref() == Some("data") || is_forwarder == Some(true) {
                continue;
            }
            if !mods[m_idx].exports.contains_key(&Some(name.clone())) {
                continue;
            }
            let body = body(&mods[m_idx], &name);
            if body.is_empty() || body.len() > 8 {
                continue;
            }
            let bls: Vec<usize> = body
                .iter()
                .enumerate()
                .filter(|(_, i)| i.mn == "bl" || i.mn == "blx")
                .map(|(i, _)| i)
                .collect();
            if bls.len() != 1 || body[bls[0]].mn != "bl" {
                continue;
            }
            let bl_idx = bls[0];
            let pre: Vec<String> = body[..bl_idx]
                .iter()
                .map(|i| format!("{} {}", i.mn, i.op))
                .collect();
            let post: Vec<String> = body[bl_idx + 1..]
                .iter()
                .map(|i| format!("{} {}", i.mn, i.op))
                .collect();
            if !pre.iter().all(|x| pre_ok(x)) {
                continue;
            }
            if !post.iter().all(|x| post_ok(x)) {
                continue;
            }
            if post
                .iter()
                .any(|x| x.starts_with("mov r0, #") || x.starts_with("mvn r0, #"))
            {
                continue; // synthesised return: unimplemented shape
            }
            let synth = match synth_regs(&body[..bl_idx], None) {
                Some(s) => s,
                None => continue,
            };
            let callee_va = match parse_branch_target(&body[bl_idx].op) {
                Some(v) => v,
                None => continue,
            };
            let om_idx = match owner_mod(mods, callee_va) {
                Some(m) => mods.iter().position(|x| std::ptr::eq(x, m)).unwrap(),
                None => continue,
            };
            let mut change = obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&name)),
                ("callee", Json::Str(format!("{callee_va:#x}"))),
                ("callee_owner", Json::str(&mods[om_idx].name)),
                (
                    "synth_regs",
                    Json::Arr(synth.iter().map(|v| Json::int(*v)).collect()),
                ),
            ]);
            if let Some(reason) = blocked_reason {
                held.push(held_with(change, reason.into()));
                continue;
            }
            let oc = impl_owncode(&mods[om_idx], callee_va);
            let mut base: Option<i64> = None;
            let mut mechanism: Option<&str> = None;
            let callee_exp = exp_by_va.get(&callee_va).cloned();
            if oc.is_thunk {
                let hit = match thunk_iat(&mods[om_idx], callee_va, &iat) {
                    Some(h) => h,
                    None => continue,
                };
                let (mut dll, tname, ordinal) = hit;
                let mut tname = tname;
                if tname.is_none() {
                    let ord = ordinal.unwrap_or(0);
                    tname = ord_map.get(&(dll.to_lowercase(), ord)).cloned();
                    if tname.is_none() {
                        tname = ord_map.get(&(format!("k.{}", dll.to_lowercase()), ord)).cloned();
                        if tname.is_some() {
                            dll = format!("k.{dll}");
                        }
                    }
                }
                let tname = match tname {
                    Some(t) if !t.is_empty() => t,
                    _ => continue,
                };
                let mut facts = entry_facts(results, &dll, &tname);
                if facts.is_none() {
                    facts = entry_facts(results, &format!("k.{dll}"), &tname);
                    if facts.is_some() {
                        dll = format!("k.{dll}");
                    }
                }
                match facts {
                    Some((true, filed)) => {
                        base = filed;
                        mechanism = Some("bl-iat");
                        obj_set(
                            &mut change,
                            "iat_target",
                            Json::Arr(vec![Json::str(&dll), Json::str(&tname)]),
                        );
                    }
                    _ => {
                        let mut h = held_with(change, "iat target not usable".into());
                        obj_set(
                            &mut h,
                            "iat_target",
                            Json::Arr(vec![Json::str(&dll), Json::str(&tname)]),
                        );
                        held.push(h);
                        continue;
                    }
                }
            } else if let Some((exp_mod, exp_name)) = &callee_exp {
                if exp_mod.to_lowercase() == mod_name.to_lowercase() {
                    let facts = entry_facts(results, &mod_name, exp_name);
                    let solid = solid_argc(&oc);
                    if let Some((true, filed)) = facts {
                        base = filed;
                        mechanism = Some("bl-export-callee");
                    } else if solid.is_some() {
                        base = solid;
                        mechanism = Some("bl-solid-callee");
                    }
                    obj_set(&mut change, "callee_export", Json::str(exp_name));
                } else {
                    let solid = solid_argc(&oc);
                    if solid.is_some() && matches!(oc.wrapper_shape.as_str(), "none" | "stub") {
                        base = solid;
                        mechanism = Some("bl-solid-callee");
                    }
                }
            } else {
                let solid = solid_argc(&oc);
                if solid.is_some() && matches!(oc.wrapper_shape.as_str(), "none" | "stub") {
                    base = solid;
                    mechanism = Some("bl-solid-callee");
                }
            }
            let (base, mechanism) = match (base, mechanism) {
                (Some(b), Some(m)) => (b, m),
                _ => continue,
            };
            let pred = base - synth.iter().filter(|s| **s < base).count() as i64;
            obj_set(&mut change, "callee_argc", Json::int(base));
            let entry = results.entry_mut(&mod_name, &name).unwrap();
            match adopt_or_hold(entry, &name, pred, mechanism, &mut change) {
                Some(reason) => held.push(held_with(change, reason)),
                None => changes.push(change),
            }
        }
    }
}

/// `int(op.strip().lstrip("#"), 0)` for a branch target operand.
fn parse_branch_target(op: &str) -> Option<u32> {
    let s = op.trim().trim_start_matches('#');
    if let Some(hex) = s.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Resolve stub implementations and adopt their argc.
/// Returns (changes, held, summary). Advisory: a derivation
/// failure abstains with empty changes, never an exception.
pub fn apply_stub_impl(
    results: &mut Results,
    mods: &[Mod],
) -> (Vec<Json>, Vec<Json>, Json) {
    apply_stub_impl_masked(results, mods, true)
}

/// As `apply_stub_impl`, with the twin-constituent mechanisms
/// (census-twin-slot, shared-impl twin exception) disabled
/// when the twin source is masked (crate::loso).
pub fn apply_stub_impl_masked(
    results: &mut Results,
    mods: &[Mod],
    allow_twin: bool,
) -> (Vec<Json>, Vec<Json>, Json) {
    let mut changes: Vec<Json> = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    let drv = derive_from_mods(mods);
    if !drv.applied {
        let reason = drv.reason.clone().unwrap_or_else(|| "derivation failed".into());
        return (
            Vec::new(),
            vec![obj(vec![("reason", Json::str(&reason))])],
            obj(vec![
                ("applied", Json::Bool(false)),
                (
                    "reason",
                    drv.reason.map(Json::Str).unwrap_or(Json::Null),
                ),
            ]),
        );
    }
    let mod_index: HashMap<String, usize> = {
        let mut map = HashMap::new();
        for (i, m) in mods.iter().enumerate() {
            map.insert(m.name.clone(), i);
        }
        map
    };
    let doc = derive_dynamic_registration(mods, &drv);
    apply_census(results, &drv, mods, &mod_index, &doc, &mut changes, &mut held, allow_twin);
    let census_changes = changes.len();
    apply_bl_wrappers(results, mods, &mut changes, &mut held);
    let mut by_mechanism: Vec<(String, Json)> = Vec::new();
    for c in &changes {
        if let Some(mech) = c.get("mechanism").and_then(|v| v.as_str()) {
            match by_mechanism.iter_mut().find(|(k, _)| k == mech) {
                Some((_, Json::Num(n))) => {
                    *n = (n.parse::<i64>().unwrap_or(0) + 1).to_string();
                }
                _ => by_mechanism.push((mech.to_string(), Json::int(1))),
            }
        }
    }
    let summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(changes.len() as i64)),
        ("census_changes", Json::int(census_changes as i64)),
        (
            "bl_changes",
            Json::int((changes.len() - census_changes) as i64),
        ),
        ("held", Json::int(held.len() as i64)),
        ("by_mechanism", Json::Obj(by_mechanism)),
        ("source", Json::str("internal-derivation")),
    ]);
    (changes, held, summary)
}
