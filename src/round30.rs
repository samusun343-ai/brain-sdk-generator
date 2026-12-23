//! Round 30: shared-trap wrapper argc + zeroarg-twin propagation.
//! Port of `extract/layers/round30_shared_trap.py` (adoption logic
//! identical; golden-checked differentially against the Python
//! layer on the same results + modules + zeroarg evidence).
//!
//! 1. Wrapper-forward argc: a (bucket, u) shared by 2-4 API names
//!    has one info entry and one impl, so earlier gates hold every
//!    row. The kernel-side twin is a helper-call wrapper
//!    (`mov r0, #bucket; mov r1, #u; mov r2, #0-or-(-1); mov r3,
//!    #marshalled-1; ...; bl helper`): forwarded caller arguments
//!    (distinct r0-r3 read before overwrite + caller stack slots)
//!    are exactly the API's arguments; r3+1 must equal the outgoing
//!    stack stores; the user stub copies max(0, filed-4) stack
//!    args. Fires only on tier-low rows whose filed argc equals the
//!    forwarded argc (tier-only promotion).
//! 2. Zeroarg-twin propagation: a QEMU-certified 0-arg export's
//!    same-name twin with argc > 0 is rewritten to (void) when the
//!    twin's own body backs it — same (bucket, u) trap with info 0
//!    or solid impl 0, or identical FP2 body fingerprint
//!    (>= 5 insns, neither a thunk).
//!
//! Advisory: derivation failure abstains with empty change lists.

use crate::dynreg::{derive_dynamic_registration, DynDoc};
use crate::model::{parse_prototype, Json, Results};
use crate::scan::scan_function_owncode;
use crate::stub_impl::{impl_owncode, solid_argc, text_disasm, twin_of, TextInsn};
use crate::trap::{derive_from_mods, info_entry_sane, owner_mod, Derivation, Mod};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const RULE_TAG_WRAPPER: &str = "round30:wrapper-forward-argc";
pub const RULE_TAG_ZEROARG_TWIN: &str = "round30:zeroarg-twin";
pub const ZEROARG_TAG: &str = "round24:qemu-zeroarg";
const MIN_IDENTICAL_INSNS: usize = 5;

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub struct Ctx {
    pub drv: Derivation,
    pub dyn_doc: DynDoc,
}

fn disasm_export(mod_: &Mod, name: &str) -> Option<Vec<TextInsn>> {
    let exp = mod_.exports.get(&Some(name.to_string()))?;
    let rva = exp.rva & !1;
    mod_.pe.rva_to_offset(rva)?;
    Some(text_disasm(
        mod_,
        mod_.base.wrapping_add(rva),
        mod_.base.wrapping_add(mod_.func_end(rva)),
    ))
}

fn frame_size(insns: &[TextInsn]) -> i64 {
    let mut pushed = 0i64;
    let mut subbed = 0i64;
    for ins in insns {
        let (mn, op) = (ins.mn.as_str(), ins.op.as_str());
        if matches!(mn, "push" | "stmfd" | "stmdb") {
            if let Some(open) = op.find('{') {
                if let Some(close) = op[open..].find('}') {
                    let inside = &op[open + 1..open + close];
                    pushed += 4 * inside.split(',').filter(|t| !t.trim().is_empty()).count() as i64;
                }
            }
        } else if mn == "str" && op.starts_with("lr, [sp, #-4]!") {
            pushed += 4;
        } else if mn == "sub" && op.starts_with("sp, sp, #") {
            if let Some(v) = parse_int(&op.split('#').nth(1).unwrap_or("")) {
                subbed += v;
            }
        }
    }
    pushed + subbed
}

/// Python int(s, 0) for the shapes operand text carries.
fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim();
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1, s.strip_prefix('+').unwrap_or(s)),
    };
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok().map(|v| sign * v)
    } else if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
        rest.parse::<i64>().ok().map(|v| sign * v)
    } else {
        None
    }
}

struct Wrapper {
    helper: String,
    imm: HashMap<String, i64>,
    fwd_argc: i64,
    n_stores: i64,
}

fn parse_helper_wrapper(mod_: &Mod, name: &str) -> Result<Wrapper, String> {
    let insns = disasm_export(mod_, name).ok_or("no export or no code")?;
    let calls: Vec<usize> = insns
        .iter()
        .enumerate()
        .filter(|(_, i)| i.mn == "bl" || i.mn == "blx")
        .map(|(i, _)| i)
        .collect();
    if calls.len() != 1 {
        return Err(format!("bl count {}", calls.len()));
    }
    let setup = &insns[..calls[0]];
    let frame = frame_size(setup);
    let mut imm: HashMap<String, i64> = HashMap::new();
    let mut overwritten: HashSet<String> = HashSet::new();
    let mut fwd_regs: BTreeSet<String> = BTreeSet::new();
    let mut fwd_stack: Vec<String> = Vec::new();
    let mut stores: Vec<i64> = Vec::new();
    for ins in setup {
        let (mn, op) = (ins.mn.as_str(), ins.op.trim());
        if mn == "mov" || mn == "mvn" {
            if let Some((reg, val)) = match_mov_imm(op) {
                imm.insert(reg.clone(), if mn == "mvn" { !val } else { val });
                overwritten.insert(reg);
                continue;
            }
        }
        let dest = if matches!(mn, "push" | "str" | "stmfd" | "stmdb") {
            None
        } else {
            leading_dest(op)
        };
        let mut srcs: HashSet<String> = arg_regs_in(op).into_iter().collect();
        if let Some(d) = &dest {
            if srcs.contains(d)
                && !matches!(
                    mn,
                    "lsl" | "lsr" | "asr" | "ror" | "add" | "sub" | "mov" | "eor" | "and"
                        | "orr"
                )
            {
                srcs.remove(d);
            }
        }
        for s in &srcs {
            if !overwritten.contains(s) {
                fwd_regs.insert(s.clone());
            }
        }
        if let Some(d) = &dest {
            if is_arg_reg(d) {
                overwritten.insert(d.clone());
            }
        }
        if mn == "ldr" {
            if let Some(off) = match_sp_slot(op) {
                if off >= frame {
                    fwd_stack.push(off.to_string());
                }
            }
        }
        if mn == "str" {
            if let Some(off) = match_sp_slot(op) {
                stores.push(off);
            } else if match_sp_base(op) {
                stores.push(0);
            }
        }
    }
    Ok(Wrapper {
        helper: insns[calls[0]].op.clone(),
        imm,
        fwd_argc: fwd_regs.len() as i64 + fwd_stack.len() as i64,
        n_stores: stores.len() as i64,
    })
}

fn is_arg_reg(s: &str) -> bool {
    s.len() == 2 && s.starts_with('r') && matches!(s.as_bytes()[1], b'0'..=b'3')
}

/// `(r[0-3]), #(-?0x[0-9a-fA-F]+|-?\d+)` fullmatch.
fn match_mov_imm(op: &str) -> Option<(String, i64)> {
    let reg = op.get(..2)?;
    if !is_arg_reg(reg) {
        return None;
    }
    let rest = op[2..].strip_prefix(", #")?;
    parse_int(rest).map(|v| (reg.to_string(), v))
}

/// `^(r\d+|lr|sb|sl|fp|ip|sp|pc)\b`
fn leading_dest(op: &str) -> Option<String> {
    for reg in ["lr", "sb", "sl", "fp", "ip", "sp", "pc"] {
        if let Some(rest) = op.strip_prefix(reg) {
            if rest.is_empty()
                || !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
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

/// `\b(r[0-3])\b` findall.
fn arg_regs_in(op: &str) -> Vec<String> {
    let bytes = op.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'r' && matches!(bytes[i + 1], b'0'..=b'3') {
            let before_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_ok = i + 2 >= bytes.len()
                || !(bytes[i + 2].is_ascii_alphanumeric() || bytes[i + 2] == b'_');
            if before_ok && after_ok {
                out.push(op[i..i + 2].to_string());
            }
        }
        i += 1;
    }
    out
}

/// `(r\d+|lr|sb|sl|fp|ip), \[sp, #(0x[0-9a-fA-F]+|\d+)\]` fullmatch
/// -> offset.
fn match_sp_slot(op: &str) -> Option<i64> {
    let (dst, rest) = op.split_once(", [sp, #")?;
    if !is_dest_reg(dst) {
        return None;
    }
    let imm = rest.strip_suffix(']')?;
    if imm.is_empty()
        || !imm
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X')
    {
        return None;
    }
    // Regex allows 0x.. or decimal only.
    if let Some(hex) = imm.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else if imm.chars().all(|c| c.is_ascii_digit()) {
        imm.parse().ok()
    } else {
        None
    }
}

/// `(r\d+|lr|sb|sl|fp|ip), \[sp\]` fullmatch.
fn match_sp_base(op: &str) -> bool {
    match op.strip_suffix(", [sp]") {
        Some(dst) => is_dest_reg(dst),
        None => false,
    }
}

fn is_dest_reg(s: &str) -> bool {
    if matches!(s, "lr" | "sb" | "sl" | "fp" | "ip") {
        return true;
    }
    s.len() >= 2
        && s.starts_with('r')
        && s[1..].chars().all(|c| c.is_ascii_digit())
}

/// Caller stack arguments copied by a user-side trap stub.
fn user_stub_stack_args(mod_: &Mod, name: &str) -> Option<i64> {
    let insns = disasm_export(mod_, name)?;
    let mut body: Vec<&TextInsn> = Vec::new();
    for ins in &insns {
        if ins.mn == "bx" {
            break;
        }
        body.push(ins);
    }
    let frame = frame_size(&body.iter().map(|i| TextInsn {
        addr: i.addr,
        mn: i.mn.clone(),
        op: i.op.clone(),
    }).collect::<Vec<_>>());
    let mut n = 0;
    for ins in &body {
        if ins.mn != "ldr" {
            continue;
        }
        // [sp] with no #imm is slot offset 0 (cycle 98).
        let off = match_sp_slot(ins.op.trim())
            .or_else(|| match_sp_base(ins.op.trim()).then_some(0));
        if let Some(off) = off {
            if off >= frame {
                n += 1;
            }
        }
    }
    Some(n)
}

fn owncode_of(mods: &[Mod], mod_index: &HashMap<String, usize>, mod_name: &str, name: &str) -> Option<crate::scan::OwnCode> {
    let m = &mods[*mod_index.get(mod_name)?];
    let exp = m.exports.get(&Some(name.to_string()))?;
    let rva = exp.rva & !1;
    Some(scan_function_owncode(
        &m.pe,
        &m.data,
        rva,
        m.func_end(rva),
        false,
    ))
}

/// (info, info_sane, solid) for one (bucket, u).
fn trap_argc(
    ctx: &Ctx,
    mods: &[Mod],
    mod_index: &HashMap<String, usize>,
    bucket: i64,
    u: i64,
) -> (Option<i64>, bool, Option<i64>) {
    if let Some(d) = ctx.drv.registered.get(&bucket) {
        if u >= d.count as i64 {
            return (None, false, None);
        }
        let (om_b, om_i) = match (mod_index.get(&d.table_b_owner), mod_index.get(&d.info_owner)) {
            (Some(&b), Some(&i)) => (b, i),
            _ => return (None, false, None),
        };
        let loader = match &ctx.drv.loader {
            Some(l) => l,
            None => return (None, false, None),
        };
        let esz = 1i64 << loader.entry_shift;
        let info_va = d.info.wrapping_add((u * esz) as u32);
        let e0 = mods[om_i].dw(info_va);
        let e1 = mods[om_i].dw(info_va.wrapping_add(4));
        let info = e0.map(|v| (v as i64) & loader.argc_mask);
        let sane = info.is_some()
            && info_entry_sane(e0.unwrap_or(0), e1.unwrap_or(0));
        let impl_va = mods[om_b].dw(d.table_b.wrapping_add((u as u32).wrapping_mul(4)));
        let solid = match impl_va {
            Some(va) if va != 0 => solid_argc(&impl_owncode(&mods[om_b], va)),
            _ => None,
        };
        return (info, sane, solid);
    }
    if let Some(slot) = ctx.dyn_doc.slots.get(&(bucket as u32)) {
        if u >= 0 && (u as usize) < slot.entries.len() {
            let ent = &slot.entries[u as usize];
            let info = (ent.info_e0 & 0xF) as i64;
            let sane = info_entry_sane(ent.info_e0, ent.info_e1);
            let mut solids = BTreeSet::new();
            for va in [ent.impl_user, ent.impl_kernel] {
                if va == 0 {
                    continue;
                }
                if let Some(owner) = owner_mod(mods, va) {
                    if let Some(s) = solid_argc(&impl_owncode(owner, va)) {
                        solids.insert(s);
                    }
                }
            }
            let solid = if solids.len() == 1 {
                solids.into_iter().next()
            } else {
                None
            };
            return (Some(info), sane, solid);
        }
    }
    (None, false, None)
}

// ---------------------------------------------------------------------------
// Rule 1: wrapper-forward argc
// ---------------------------------------------------------------------------

fn apply_wrapper(
    ctx: &Ctx,
    results: &mut Results,
    mods: &[Mod],
    mod_index: &HashMap<String, usize>,
) -> (Vec<Json>, Vec<Json>) {
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let res_by_lower = results.by_lower();
    for row in &ctx.drv.rows {
        let (module, name) = (&row.module, &row.name);
        let name = match name {
            Some(n) => n.clone(),
            None => continue,
        };
        let rkey = match res_by_lower.get(&module.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        let (tier, export_kind, is_forwarder, prototype) = {
            let ent = match results.entry(&rkey, &name) {
                Some(e) => e,
                None => continue,
            };
            (
                ent.confidence().map(|s| s.to_string()),
                ent.get_str("export_kind").map(|s| s.to_string()),
                ent.get("is_forwarder").map(|v| *v == Json::Bool(true)),
                ent.prototype().map(|s| s.to_string()),
            )
        };
        if export_kind.as_deref() == Some("data") || is_forwarder == Some(true) {
            continue;
        }
        if ["printf", "scanf", "snprintf", "wsprintf"]
            .iter()
            .any(|s| name.to_lowercase().contains(s))
        {
            held.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(&name)),
                ("reason", Json::str("variadic family")),
            ]));
            continue;
        }
        if tier.as_deref() != Some("low") {
            continue;
        }
        let tw = twin_of(module);
        let tmod = match mod_index.get(&tw) {
            Some(&i) => &mods[i],
            None => {
                held.push(obj(vec![
                    ("module", Json::str(module)),
                    ("export", Json::str(&name)),
                    ("reason", Json::str("no twin module")),
                ]));
                continue;
            }
        };
        let w = match parse_helper_wrapper(tmod, &name) {
            Ok(w) => w,
            Err(e) => {
                held.push(obj(vec![
                    ("module", Json::str(module)),
                    ("export", Json::str(&name)),
                    ("reason", Json::Str(format!("twin wrapper: {e}"))),
                ]));
                continue;
            }
        };
        let (bucket, u) = (row.bucket, row.u);
        let imm = &w.imm;
        let repr = |v: Option<i64>| match v {
            Some(v) => v.to_string(),
            None => "None".into(),
        };
        let reason = if imm.get("r0").map(|v| v.abs()).unwrap_or(999) != bucket {
            Some(format!(
                "wrapper bucket {} != census {bucket}",
                repr(imm.get("r0").copied())
            ))
        } else if imm.get("r1").copied() != Some(u) {
            Some(format!(
                "wrapper u {} != census {u}",
                repr(imm.get("r1").copied())
            ))
        } else if !matches!(imm.get("r2").copied(), Some(0) | Some(-1)) {
            Some(format!(
                "wrapper r2 {} not in (0, -1)",
                repr(imm.get("r2").copied())
            ))
        } else if !imm.contains_key("r3") {
            Some("wrapper has no r3 immediate".into())
        } else if imm["r3"] + 1 != w.n_stores {
            Some(format!(
                "marshal mismatch: r3+1={} stores={}",
                imm["r3"] + 1,
                w.n_stores
            ))
        } else {
            None
        };
        if let Some(reason) = reason {
            held.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(&name)),
                ("reason", Json::Str(reason)),
            ]));
            continue;
        }
        let (_, types, filed_argc) =
            parse_prototype(prototype.as_deref().unwrap_or("").trim_end_matches(';'));
        let filed_argc = match filed_argc {
            Some(f) if !types.iter().any(|t| t == "...") => f as i64,
            _ => {
                held.push(obj(vec![
                    ("module", Json::str(module)),
                    ("export", Json::str(&name)),
                    ("reason", Json::str("variadic filed prototype")),
                ]));
                continue;
            }
        };
        if w.fwd_argc != filed_argc {
            held.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(&name)),
                (
                    "reason",
                    Json::Str(format!(
                        "forwarded argc {} != filed argc {filed_argc}",
                        w.fwd_argc
                    )),
                ),
            ]));
            continue;
        }
        if let Some(&s_idx) = mod_index.get(module) {
            if let Some(ustack) = user_stub_stack_args(&mods[s_idx], &name) {
                if ustack != (filed_argc - 4).max(0) {
                    held.push(obj(vec![
                        ("module", Json::str(module)),
                        ("export", Json::str(&name)),
                        (
                            "reason",
                            Json::Str(format!(
                                "user stub copies {ustack} stack args, filed \
                                 argc {filed_argc} needs {}",
                                (filed_argc - 4).max(0)
                            )),
                        ),
                    ]));
                    continue;
                }
            }
        }
        let ent = results.entry_mut(&rkey, &name).unwrap();
        let old_proto = ent.prototype().map(|s| s.to_string());
        ent.set("sig_confidence", Json::str("medium"));
        let mut tags: Vec<Json> = match ent.get("sig_tags") {
            Some(Json::Arr(items)) => items.clone(),
            _ => Vec::new(),
        };
        if !tags.iter().any(|t| t.as_str() == Some(RULE_TAG_WRAPPER)) {
            tags.push(Json::str(RULE_TAG_WRAPPER));
            ent.set("sig_tags", Json::Arr(tags));
        }
        changes.push(obj(vec![
            ("module", Json::str(module)),
            ("export", Json::str(&name)),
            (
                "old_prototype",
                old_proto.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "new_prototype",
                old_proto.map(Json::Str).unwrap_or(Json::Null),
            ),
            ("old_tier", Json::str(tier.as_deref().unwrap_or(""))),
            ("new_tier", Json::str("medium")),
            ("bucket", Json::int(bucket)),
            ("u", Json::int(u)),
            ("forwarded_argc", Json::int(w.fwd_argc)),
            ("marshalled_argc", Json::int(imm["r3"] + 1)),
            (
                "synthesised_args",
                Json::int(w.n_stores - w.fwd_argc),
            ),
            ("wrapper_helper", Json::str(&w.helper)),
        ]));
    }
    (changes, held)
}

// ---------------------------------------------------------------------------
// Rule 2: zeroarg-twin propagation
// ---------------------------------------------------------------------------

/// True when the probe observations prove a 0-arg contract
/// (port of qemu_zeroarg._observations_corroborate).
pub fn observations_corroborate(obs: Option<&Json>) -> bool {
    let fields = match obs {
        Some(Json::Obj(f)) => f,
        _ => return false,
    };
    // prefix -> (0arg value, sentinel value, unpaired value)
    let mut pairs: Vec<(String, [Option<String>; 3])> = Vec::new();
    let slot = |pairs: &mut Vec<(String, [Option<String>; 3])>, key: &str, idx: usize, val: String| {
        match pairs.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => v[idx] = Some(val),
            None => {
                let mut v = [None, None, None];
                v[idx] = Some(val);
                pairs.push((key.to_string(), v));
            }
        }
    };
    for (k, v) in fields {
        let v = match v.as_str() {
            Some(v) => v.trim(),
            None => continue,
        };
        if v.is_empty() || !v.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Some(prefix) = k.strip_suffix("_0arg") {
            slot(&mut pairs, prefix, 0, v.to_string());
        } else if let Some(prefix) = k.strip_suffix("_4arg_sentinel") {
            slot(&mut pairs, prefix, 1, v.to_string());
        } else {
            slot(&mut pairs, k, 2, v.to_string());
        }
    }
    let agree = pairs.iter().any(|(_, v)| {
        matches!((&v[0], &v[1]), (Some(a), Some(b)) if a.to_lowercase() == b.to_lowercase())
    });
    if !agree {
        return false;
    }
    pairs
        .iter()
        .flat_map(|(_, v)| v.iter().flatten())
        .any(|v| u128::from_str_radix(v, 16).map(|n| n != 0).unwrap_or(false))
}

fn apply_zeroarg_twin(
    ctx: &Ctx,
    results: &mut Results,
    mods: &[Mod],
    mod_index: &HashMap<String, usize>,
    evidence: &Result<Vec<Json>, String>,
) -> (Vec<Json>, Vec<Json>) {
    let mut changes = Vec::new();
    let mut held = Vec::new();
    let entries = match evidence {
        Ok(e) => e,
        Err(exc) => {
            return (
                Vec::new(),
                vec![obj(vec![(
                    "reason",
                    Json::Str(format!("zeroarg evidence unloadable: {exc}")),
                )])],
            );
        }
    };
    let res_by_lower = results.by_lower();
    let row_by_key: HashMap<(String, Option<String>), (i64, i64)> = ctx
        .drv
        .rows
        .iter()
        .map(|r| ((r.module.clone(), r.name.clone()), (r.bucket, r.u)))
        .collect();
    for ent0 in entries {
        if ent0.get("argc").and_then(|v| v.as_i64()) != Some(0) {
            continue;
        }
        if !observations_corroborate(ent0.get("observations")) {
            continue;
        }
        let (module, name) = match (
            ent0.get("module").and_then(|v| v.as_str()),
            ent0.get("export").and_then(|v| v.as_str()),
        ) {
            (Some(m), Some(n)) if !m.is_empty() && !n.is_empty() => (m.to_string(), n.to_string()),
            _ => continue,
        };
        let rkey = match res_by_lower.get(&module.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        let cert_proto = match results.entry(&rkey, &name) {
            Some(e) => e.prototype().map(|s| s.to_string()),
            None => continue,
        };
        let cargc = parse_prototype(cert_proto.as_deref().unwrap_or("").trim_end_matches(';')).2;
        if cargc != Some(0) {
            held.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&name)),
                (
                    "reason",
                    Json::str("certified record is not 0-arg in results"),
                ),
            ]));
            continue;
        }
        let module_names: Vec<String> =
            results.modules.iter().map(|(n, _)| n.clone()).collect();
        for tmod_name in module_names {
            if tmod_name.to_lowercase() == module.to_lowercase() {
                continue;
            }
            let (twin_proto, export_kind, has_forwarder) = {
                let twin = match results.entry(&tmod_name, &name) {
                    Some(t) => t,
                    None => continue,
                };
                (
                    twin.prototype().map(|s| s.to_string()),
                    twin.get_str("export_kind").map(|s| s.to_string()),
                    twin.get("forwarder").map(|v| *v != Json::Null).unwrap_or(false),
                )
            };
            if export_kind.as_deref() == Some("data") || has_forwarder {
                continue;
            }
            let (ret, types, targc) =
                parse_prototype(twin_proto.as_deref().unwrap_or("").trim_end_matches(';'));
            let targc = match targc {
                Some(t) if t != 0 && !types.iter().any(|x| x == "...") => t,
                _ => continue,
            };
            let _ = targc;
            let mut backing: Option<String> = None;
            let crow = row_by_key.get(&(module.clone(), Some(name.clone())));
            let trow = row_by_key.get(&(tmod_name.clone(), Some(name.clone())));
            if let (Some(&(cb, cu)), Some(&(tb, tu))) = (crow, trow) {
                if cb == tb && cu == tu {
                    let (info, sane, solid) = trap_argc(ctx, mods, mod_index, cb, cu);
                    if sane && info == Some(0) {
                        backing = Some(format!("same-trap (bucket {cb}, u {cu}) + info 0"));
                    } else if solid == Some(0) {
                        backing =
                            Some(format!("same-trap (bucket {cb}, u {cu}) + solid-impl 0"));
                    }
                }
            }
            if backing.is_none() {
                let oc_cert = owncode_of(mods, mod_index, &module, &name);
                let oc_twin = owncode_of(mods, mod_index, &tmod_name, &name);
                if let (Some(c), Some(t)) = (oc_cert, oc_twin) {
                    if c.body_hash2.is_some()
                        && c.body_hash2 == t.body_hash2
                        && c.body_n_insns2 == t.body_n_insns2
                        && c.body_n_insns2 >= MIN_IDENTICAL_INSNS
                        && !c.is_thunk
                        && !t.is_thunk
                    {
                        backing = Some(format!(
                            "identical twin body (body_hash2, {} insns)",
                            c.body_n_insns2
                        ));
                    }
                }
            }
            let backing = match backing {
                Some(b) => b,
                None => {
                    held.push(obj(vec![
                        ("module", Json::str(&tmod_name)),
                        ("export", Json::str(&name)),
                        (
                            "reason",
                            Json::str(
                                "no twin backing (no same-trap 0-confirmation, \
                                 bodies differ)",
                            ),
                        ),
                    ]));
                    continue;
                }
            };
            let twin = results.entry_mut(&tmod_name, &name).unwrap();
            let old_proto = twin.prototype().map(|s| s.to_string());
            let old_tier = twin.confidence().map(|s| s.to_string());
            let head = if ret.as_deref().map(|r| r.ends_with('*')).unwrap_or(false) {
                format!("{}{}", ret.as_deref().unwrap_or(""), name)
            } else {
                format!("{} {}", ret.as_deref().unwrap_or("DWORD"), name)
            };
            let new_proto = format!("{head}(void);");
            let new_tier: Option<String> = if matches!(old_tier.as_deref(), Some("low") | Some("none")) {
                Some("medium".into())
            } else {
                old_tier.clone()
            };
            twin.set("prototype", Json::Str(new_proto.clone()));
            twin.set(
                "sig_confidence",
                new_tier.clone().map(Json::Str).unwrap_or(Json::Null),
            );
            let mut ev = twin.evidence();
            if !ev.iter().any(|t| t == ZEROARG_TAG) {
                ev.push(ZEROARG_TAG.into());
            }
            twin.set_evidence(ev);
            let mut tags: Vec<Json> = match twin.get("sig_tags") {
                Some(Json::Arr(items)) => items.clone(),
                _ => Vec::new(),
            };
            if !tags.iter().any(|t| t.as_str() == Some(RULE_TAG_ZEROARG_TWIN)) {
                tags.push(Json::str(RULE_TAG_ZEROARG_TWIN));
                twin.set("sig_tags", Json::Arr(tags));
            }
            changes.push(obj(vec![
                ("module", Json::str(&tmod_name)),
                ("export", Json::str(&name)),
                (
                    "old_prototype",
                    old_proto.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::Str(new_proto)),
                (
                    "old_tier",
                    old_tier.map(Json::Str).unwrap_or(Json::Null),
                ),
                (
                    "new_tier",
                    new_tier.map(Json::Str).unwrap_or(Json::Null),
                ),
                ("certified_module", Json::str(&module)),
                ("backing", Json::Str(backing)),
            ]));
        }
    }
    (changes, held)
}

/// Run the round-30 shared-trap rules. Returns (wrapper_changes,
/// wrapper_held, zeroarg_changes, zeroarg_held, summary).
pub fn apply_round30_shared_trap(
    results: &mut Results,
    mods: &[Mod],
    apply_wrapper_flag: bool,
    apply_zeroarg_flag: bool,
    zeroarg_evidence: &Result<Vec<Json>, String>,
) -> (Vec<Json>, Vec<Json>, Vec<Json>, Vec<Json>, Json) {
    let drv = derive_from_mods(mods);
    if !drv.applied {
        let reason = drv
            .reason
            .clone()
            .unwrap_or_else(|| "derivation failed".into());
        let fail = || {
            obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(&reason)),
            ])
        };
        return (
            Vec::new(),
            vec![obj(vec![("reason", Json::str(&reason))])],
            Vec::new(),
            vec![obj(vec![("reason", Json::str(&reason))])],
            obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(&reason)),
                ("wrapper_forward_argc", fail()),
                ("zeroarg_twin", fail()),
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
    let dyn_doc = derive_dynamic_registration(mods, &drv);
    let census_rows = drv.rows.len();
    let registered_buckets: Vec<i64> = drv.registered.keys().copied().collect();
    let ctx = Ctx { drv, dyn_doc };
    let (w_changes, w_held) = if apply_wrapper_flag {
        apply_wrapper(&ctx, results, mods, &mod_index)
    } else {
        (Vec::new(), Vec::new())
    };
    let (z_changes, z_held) = if apply_zeroarg_flag {
        apply_zeroarg_twin(&ctx, results, mods, &mod_index, zeroarg_evidence)
    } else {
        (Vec::new(), Vec::new())
    };
    let summary = obj(vec![
        ("applied", Json::Bool(true)),
        (
            "wrapper_forward_argc",
            obj(vec![
                ("applied", Json::Bool(apply_wrapper_flag)),
                ("changes", Json::int(w_changes.len() as i64)),
                ("held", Json::int(w_held.len() as i64)),
            ]),
        ),
        (
            "zeroarg_twin",
            obj(vec![
                ("applied", Json::Bool(apply_zeroarg_flag)),
                ("changes", Json::int(z_changes.len() as i64)),
                ("held", Json::int(z_held.len() as i64)),
            ]),
        ),
        ("census_rows", Json::int(census_rows as i64)),
        (
            "registered_buckets",
            Json::Arr(registered_buckets.iter().map(|b| Json::int(*b)).collect()),
        ),
    ]);
    (w_changes, w_held, z_changes, z_held, summary)
}

/// Load zeroarg evidence entries from a JSON file's text
/// (`{"entries": [...]}` or a bare list).
pub fn load_zeroarg_evidence(text: &str) -> Result<Vec<Json>, String> {
    let v = Json::parse(text)?;
    match v {
        Json::Obj(_) => match v.get("entries") {
            Some(Json::Arr(items)) => Ok(items.clone()),
            _ => Ok(Vec::new()),
        },
        Json::Arr(items) => Ok(items),
        _ => Ok(Vec::new()),
    }
}
