//! Dispatch-info argc corrections. Port of
//! `extract/layers/dispatch_argc.py` (four adoption rules) plus
//! `extract/vtable_dispatch.py`'s detector. Golden-checked
//! differentially against the Python layers on identical results,
//! modules, owncode map and pseudo-dynamic detail.
//!
//! 1. `apply_dispatch_info_zero`: pure dispatch stubs filed >0
//!    whose descriptor info argc is 0 and whose impl reads nothing
//!    are corrected to (void).
//! 2. `apply_forwarded_identity`: a wrapper forwarding an identity
//!    register prefix [0..k) to a trap whose info argc exceeds k
//!    is extended to k with a same-name donor's types.
//! 3. `apply_vtable_slot_arity`: a vtable-dispatch wrapper filed
//!    below its forwarded prefix k is extended when in-module
//!    vtable candidates vote solid-k.
//! 4. `apply_pseudo_zero_correction`: single-callsite low records
//!    whose body and both pseudo-dynamic variants read nothing,
//!    with an identical-body twin placeholder, correct to (void).
//!
//! No module/export name is hardcoded; no evidence file is read.
//! Advisory: derivation failure abstains.

use crate::dynreg::derive_dynamic_registration;
use crate::model::{filed_argc, parse_prototype, Json, Results};
use crate::scan::OwnCode;
use crate::stub_impl::{
    census_impl, impl_owncode, is_const_stub, solid_argc, stub_purity, text_disasm, twin_of,
};
use crate::trap::{derive_from_mods, owner_mod, Mod};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const RULE_TAG: &str = "layers:dispatch-argc:info-zero";
pub const FORWARDED_TAG: &str = "layers:dispatch-argc:forwarded-identity";
pub const VTABLE_TAG: &str = "layers:dispatch-argc:vtable-slot";
pub const ZERO_CORRECT_TAG: &str = "layers:pseudo-dynamic:zero-correct";

const STUB_TAGS: [&str; 2] = ["owncode:stub", "owncode:thunk-kernel"];

/// (module_lower, export) -> owncode, the analyses owncode map.
pub type OwncodeMap = HashMap<(String, String), OwnCode>;

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn held_with(mut change: Json, reason: String) -> Json {
    if let Json::Obj(fields) = &mut change {
        match fields.iter_mut().find(|(k, _)| k == "reason") {
            Some((_, v)) => *v = Json::Str(reason),
            None => fields.push(("reason".into(), Json::Str(reason))),
        }
    }
    change
}

fn obj_set(o: &mut Json, key: &str, value: Json) {
    if let Json::Obj(fields) = o {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => *v = value,
            None => fields.push((key.to_string(), value)),
        }
    }
}

fn variadic_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    ["printf", "scanf", "snprintf", "wsprintf"]
        .iter()
        .any(|s| lower.contains(s))
}

fn mod_index(mods: &[Mod]) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (i, m) in mods.iter().enumerate() {
        map.insert(m.name.clone(), i);
    }
    map
}

fn summary(changes: &[Json], held: &[Json]) -> Json {
    obj(vec![
        ("applied", Json::Bool(true)),
        ("changes", Json::int(changes.len() as i64)),
        ("held", Json::int(held.len() as i64)),
        ("source", Json::str("internal-derivation")),
    ])
}

/// Correct pure dispatch stubs filed >0 to the info argc 0.
pub fn apply_dispatch_info_zero(
    results: &mut Results,
    mods: &[Mod],
) -> (Vec<Json>, Vec<Json>, Json) {
    let mut changes: Vec<Json> = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    let drv = derive_from_mods(mods);
    if !drv.applied {
        let reason = drv
            .reason
            .clone()
            .unwrap_or_else(|| "derivation failed".into());
        return (
            Vec::new(),
            vec![obj(vec![("reason", Json::str(&reason))])],
            obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(&reason)),
            ]),
        );
    }
    let doc = derive_dynamic_registration(mods, &drv);
    let index = mod_index(mods);
    let res_by_lower = results.by_lower();
    let mut sharing: HashMap<(i64, i64), Vec<usize>> = HashMap::new();
    for (i, r) in drv.rows.iter().enumerate() {
        sharing.entry((r.bucket, r.u)).or_default().push(i);
    }

    for row in &drv.rows {
        let (module, name) = (&row.module, &row.name);
        let name = match name {
            Some(n) if !n.is_empty() => n.clone(),
            _ => continue,
        };
        let rkey = match res_by_lower.get(&module.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        let (confidence, export_kind, is_forwarder, filed, evidence, prototype) = {
            let entry = match results.entry(&rkey, &name) {
                Some(e) => e,
                None => continue,
            };
            (
                entry.confidence().map(|s| s.to_string()),
                entry.get_str("export_kind").map(|s| s.to_string()),
                entry.get("is_forwarder").map(|v| *v == Json::Bool(true)),
                filed_argc(entry).map(|v| v as i64),
                entry.evidence(),
                entry.prototype().map(|s| s.to_string()),
            )
        };
        if export_kind.as_deref() == Some("data") || is_forwarder == Some(true) {
            continue;
        }
        if !matches!(confidence.as_deref(), Some("low") | Some("medium")) {
            continue;
        }
        let filed = match filed {
            Some(f) if f != 0 => f,
            _ => continue,
        };
        if !STUB_TAGS.iter().any(|t| evidence.iter().any(|e| e == t)) {
            continue;
        }
        let mut change = obj(vec![
            ("module", Json::str(module)),
            ("export", Json::str(&name)),
            ("bucket", Json::int(row.bucket)),
            ("u", Json::int(row.u)),
        ]);
        if variadic_name(&name) {
            held.push(held_with(change, "variadic family".into()));
            continue;
        }
        if prototype.as_deref().unwrap_or("").contains("...") {
            held.push(held_with(change, "variadic filed prototype".into()));
            continue;
        }
        let m_idx = match index.get(module) {
            Some(&i) if mods[i].exports.contains_key(&Some(name.clone())) => i,
            _ => continue,
        };
        let (pure, why) = stub_purity(&mods[m_idx], &name);
        if !pure {
            held.push(held_with(change, format!("impure stub: {why}")));
            continue;
        }
        let tw = twin_of(module);
        if let Some(&t_idx) = index.get(&tw) {
            if mods[t_idx].exports.contains_key(&Some(name.clone())) {
                let (tpure, twhy) = stub_purity(&mods[t_idx], &name);
                if !tpure {
                    held.push(held_with(change, format!("impure twin stub: {twhy}")));
                    continue;
                }
            }
        }
        let resolved = match census_impl(&drv, mods, &index, &doc, row.bucket, row.u, module) {
            Some(r) => r,
            None => continue,
        };
        let (impl_va, info) = match (resolved.impl_va, resolved.info) {
            (Some(i), Some(info)) if i != 0 && resolved.info_sane => (i, info),
            _ => continue,
        };
        if info != 0 {
            continue;
        }
        obj_set(&mut change, "impl", Json::Str(format!("{impl_va:#x}")));
        obj_set(&mut change, "info_argc", Json::int(info));
        // Generic-dispatcher guard.
        let mut generic = false;
        for &oi in sharing.get(&(row.bucket, row.u)).map(|v| v.as_slice()).unwrap_or(&[]) {
            let other = &drv.rows[oi];
            if other.name.as_deref() == Some(name.as_str()) {
                continue;
            }
            let oname = match &other.name {
                Some(n) => n.clone(),
                None => continue,
            };
            let okey = match res_by_lower.get(&other.module.to_lowercase()) {
                Some(k) => k.clone(),
                None => continue,
            };
            let (oev, ofiled) = match results.entry(&okey, &oname) {
                Some(e) => (e.evidence(), filed_argc(e)),
                None => continue,
            };
            if !STUB_TAGS.iter().any(|t| oev.iter().any(|e| e == t)) {
                continue;
            }
            if ofiled.map(|f| f == 0).unwrap_or(true) {
                continue;
            }
            let omod = match index.get(&other.module) {
                Some(&i) if mods[i].exports.contains_key(&Some(oname.clone())) => i,
                _ => continue,
            };
            if stub_purity(&mods[omod], &oname).0 {
                generic = true;
                break;
            }
        }
        if generic {
            held.push(held_with(
                change,
                "shared trap (generic dispatcher)".into(),
            ));
            continue;
        }
        let om = match owner_mod(mods, impl_va) {
            Some(m) => m,
            None => {
                held.push(held_with(change, "impl owner unknown".into()));
                continue;
            }
        };
        let oc = impl_owncode(om, impl_va);
        if oc.is_thunk {
            held.push(held_with(change, "impl is thunk".into()));
            continue;
        }
        if is_const_stub(om, impl_va, &oc) {
            held.push(held_with(change, "impl is constant stub".into()));
            continue;
        }
        if !oc.rbw_regs.is_empty() {
            held.push(held_with(
                change,
                format!("impl reads {:?}", oc.rbw_regs),
            ));
            continue;
        }
        if oc.argc_stack != 0 {
            held.push(held_with(change, "impl takes stack args".into()));
            continue;
        }
        if !oc.returns_value {
            held.push(held_with(change, "impl returns no value".into()));
            continue;
        }
        let ret = parse_prototype(prototype.as_deref().unwrap_or("").trim_end_matches(';')).0;
        let entry = results.entry_mut(&rkey, &name).unwrap();
        let old_proto = entry.prototype().map(|s| s.to_string());
        let old_tier = entry.confidence().map(|s| s.to_string());
        let new_proto = format!("{} {}(void);", ret.as_deref().unwrap_or("DWORD"), name);
        entry.set("prototype", Json::Str(new_proto.clone()));
        entry.set("sig_confidence", Json::str("medium"));
        entry.set("sig_source", Json::str("inferred"));
        let mut ev = evidence;
        if !ev.iter().any(|t| t == RULE_TAG) {
            ev.push(RULE_TAG.into());
        }
        entry.set_evidence(ev);
        obj_set(
            &mut change,
            "old_prototype",
            old_proto.map(Json::Str).unwrap_or(Json::Null),
        );
        obj_set(&mut change, "new_prototype", Json::Str(new_proto));
        obj_set(
            &mut change,
            "old_tier",
            old_tier.map(Json::Str).unwrap_or(Json::Null),
        );
        obj_set(&mut change, "new_tier", Json::str("medium"));
        obj_set(&mut change, "filed_argc", Json::int(filed));
        obj_set(&mut change, "adopted_argc", Json::int(0));
        changes.push(change);
    }
    let s = summary(&changes, &held);
    (changes, held, s)
}

/// Extend a trap wrapper to its forwarded-identity prefix.
pub fn apply_forwarded_identity(
    results: &mut Results,
    owncode: &OwncodeMap,
    mods: &[Mod],
) -> (Vec<Json>, Vec<Json>, Json) {
    let mut changes: Vec<Json> = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    let drv = derive_from_mods(mods);
    if !drv.applied {
        let reason = drv
            .reason
            .clone()
            .unwrap_or_else(|| "derivation failed".into());
        return (
            Vec::new(),
            vec![obj(vec![("reason", Json::str(&reason))])],
            obj(vec![
                ("applied", Json::Bool(false)),
                ("reason", Json::str(&reason)),
            ]),
        );
    }
    let doc = derive_dynamic_registration(mods, &drv);
    let index = mod_index(mods);
    let res_by_lower = results.by_lower();

    // Same-name donor snapshot (usable, fixed argc).
    struct Donor {
        module: String,
        types: Vec<String>,
        argc: usize,
    }
    let mut donors: HashMap<String, Vec<Donor>> = HashMap::new();
    for (module, entries) in &results.modules {
        for (key, entry) in entries {
            if !entry.usable() {
                continue;
            }
            if entry.get_str("export_kind") == Some("data") {
                continue;
            }
            let proto = entry.prototype().unwrap_or("");
            if proto.contains("...") || proto == format!("void *{key}(void);") {
                continue;
            }
            let (_, types, argc) = parse_prototype(proto.trim_end_matches(';'));
            if let Some(argc) = argc {
                donors.entry(key.clone()).or_default().push(Donor {
                    module: module.clone(),
                    types,
                    argc,
                });
            }
        }
    }

    for row in &drv.rows {
        let (module, name) = (&row.module, &row.name);
        let name = match name {
            Some(n) if !n.is_empty() => n.clone(),
            _ => continue,
        };
        let rkey = match res_by_lower.get(&module.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        let (confidence, export_kind, is_forwarder, filed, prototype) = {
            let entry = match results.entry(&rkey, &name) {
                Some(e) => e,
                None => continue,
            };
            (
                entry.confidence().map(|s| s.to_string()),
                entry.get_str("export_kind").map(|s| s.to_string()),
                entry.get("is_forwarder").map(|v| *v == Json::Bool(true)),
                filed_argc(entry).map(|v| v as i64),
                entry.prototype().map(|s| s.to_string()),
            )
        };
        if export_kind.as_deref() == Some("data") || is_forwarder == Some(true) {
            continue;
        }
        if !matches!(confidence.as_deref(), Some("low") | Some("medium")) {
            continue;
        }
        let filed = match filed {
            Some(f) if !prototype.as_deref().unwrap_or("").contains("...") => f,
            _ => continue,
        };
        let own = match owncode.get(&(module.to_lowercase(), name.clone())) {
            Some(o) => o,
            None => continue,
        };
        if own.is_stub || own.is_thunk || own.is_tailcall_alias {
            continue;
        }
        let origins: Vec<&Vec<Option<u8>>> = own
            .call_arg_origin
            .iter()
            .filter(|(t, _)| t.is_none())
            .map(|(_, o)| o)
            .collect();
        if origins.len() != 1 {
            continue;
        }
        let origin = origins[0];
        let mut k = 0i64;
        while k < 4 && (k as usize) < origin.len() && origin[k as usize] == Some(k as u8) {
            k += 1;
        }
        if k < 2 || filed >= k {
            continue;
        }
        if origin[k as usize..].iter().any(|o| o.is_some()) {
            continue;
        }
        if !own.rbw_regs.iter().all(|r| (*r as i64) < k) {
            continue;
        }
        let mut change = obj(vec![
            ("module", Json::str(module)),
            ("export", Json::str(&name)),
            ("bucket", Json::int(row.bucket)),
            ("u", Json::int(row.u)),
            ("forwarded", Json::int(k)),
            ("filed_argc", Json::int(filed)),
        ]);
        if variadic_name(&name) {
            held.push(held_with(change, "variadic family".into()));
            continue;
        }
        let resolved = match census_impl(&drv, mods, &index, &doc, row.bucket, row.u, module) {
            Some(r) => r,
            None => continue,
        };
        let (impl_va, info) = match (resolved.impl_va, resolved.info) {
            (Some(i), Some(info)) if i != 0 && resolved.info_sane && info > k => (i, info),
            _ => {
                let info_desc = match resolved.info {
                    Some(v) => v.to_string(),
                    None => "None".into(),
                };
                held.push(held_with(
                    change,
                    format!("info argc {info_desc} does not exceed forwarded {k}"),
                ));
                continue;
            }
        };
        obj_set(&mut change, "impl", Json::Str(format!("{impl_va:#x}")));
        obj_set(&mut change, "info_argc", Json::int(info));
        let om = match owner_mod(mods, impl_va) {
            Some(m) => m,
            None => {
                held.push(held_with(change, "impl owner unknown".into()));
                continue;
            }
        };
        let oc = impl_owncode(om, impl_va);
        if oc.is_thunk || is_const_stub(om, impl_va, &oc) {
            held.push(held_with(change, "impl thunk/const stub".into()));
            continue;
        }
        if !oc.rbw_regs.iter().all(|r| (*r as i64) < info) {
            held.push(held_with(change, "impl reads beyond info".into()));
            continue;
        }
        let mut synth: HashSet<i64> = HashSet::new();
        for (tgt, regs) in own.call_const_regs.iter().chain(own.call_synth_addr_regs.iter()) {
            if tgt.is_none() {
                synth.extend(regs.iter().map(|r| *r as i64));
            }
        }
        if let Some(&m_idx) = index.get(module) {
            if let Some(exp) = mods[m_idx].exports.get(&Some(name.clone())) {
                let rva = exp.rva & !1;
                let ins = text_disasm(
                    &mods[m_idx],
                    mods[m_idx].base.wrapping_add(rva),
                    mods[m_idx].base.wrapping_add(mods[m_idx].func_end(rva)),
                );
                for i in &ins {
                    if i.mn == "bx" {
                        break;
                    }
                    let head = i.op.split(',').next().unwrap_or("").trim();
                    if matches!(head, "r0" | "r1" | "r2" | "r3")
                        && matches!(
                            i.mn.as_str(),
                            "mov" | "mvn" | "ldr" | "add" | "sub" | "and" | "orr" | "eor"
                                | "rsb" | "lsl" | "lsr" | "asr" | "ror" | "mul"
                        )
                    {
                        synth.insert(head[1..].parse::<i64>().unwrap());
                    }
                }
            }
        }
        let mut stack_synth: HashSet<i64> = HashSet::new();
        for (tgt, stores) in &own.call_stack_stores {
            if tgt.is_none() {
                for (slot, _, _) in stores {
                    stack_synth.insert(*slot);
                }
            }
        }
        let mut missing: Vec<i64> = (k..info.min(4)).filter(|p| !synth.contains(p)).collect();
        missing.extend((k.max(4)..info).filter(|p| !stack_synth.contains(&(p - 4))));
        if !missing.is_empty() {
            held.push(held_with(
                change,
                format!("positions {missing:?} not synthesised"),
            ));
            continue;
        }
        let (ret, types, _) =
            parse_prototype(prototype.as_deref().unwrap_or("").trim_end_matches(';'));
        let pool: Vec<&Donor> = donors
            .get(&name)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
            .iter()
            .filter(|d| {
                d.module != rkey
                    && d.argc as i64 == k
                    && d.types.len() >= types.len()
                    && d.types[..types.len()] == types[..]
            })
            .collect();
        if pool.is_empty() {
            held.push(held_with(
                change,
                format!("no same-name donor with argc {k}"),
            ));
            continue;
        }
        let donor_types = pool[0].types.clone();
        if pool.iter().any(|d| d.types != donor_types) {
            held.push(held_with(change, "donors disagree on types".into()));
            continue;
        }
        let entry = results.entry_mut(&rkey, &name).unwrap();
        let old_proto = entry.prototype().map(|s| s.to_string());
        let old_tier = entry.confidence().map(|s| s.to_string());
        let args: Vec<String> = donor_types
            .iter()
            .enumerate()
            .map(|(i, t)| format!("{t} a{i}"))
            .collect();
        let new_proto = format!(
            "{} {}({});",
            ret.as_deref().unwrap_or("DWORD"),
            name,
            args.join(", ")
        );
        let mut ev = entry.evidence();
        if !ev.iter().any(|t| t == FORWARDED_TAG) {
            ev.push(FORWARDED_TAG.into());
        }
        entry.set("prototype", Json::Str(new_proto.clone()));
        entry.set("sig_confidence", Json::str("medium"));
        entry.set("sig_source", Json::str("inferred"));
        entry.set_evidence(ev);
        obj_set(
            &mut change,
            "old_prototype",
            old_proto.map(Json::Str).unwrap_or(Json::Null),
        );
        obj_set(&mut change, "new_prototype", Json::Str(new_proto));
        obj_set(
            &mut change,
            "old_tier",
            old_tier.map(Json::Str).unwrap_or(Json::Null),
        );
        obj_set(&mut change, "new_tier", Json::str("medium"));
        obj_set(&mut change, "adopted_argc", Json::int(k));
        let mut donor_modules: Vec<String> =
            pool.iter().map(|d| d.module.clone()).collect::<HashSet<_>>().into_iter().collect();
        donor_modules.sort();
        obj_set(
            &mut change,
            "donor_modules",
            Json::Arr(donor_modules.into_iter().map(Json::Str).collect()),
        );
        changes.push(change);
    }
    let s = summary(&changes, &held);
    (changes, held, s)
}

// ---------------------------------------------------------------------------
// Vtable dispatch detection (vtable_dispatch.py)
// ---------------------------------------------------------------------------

pub struct VtableDispatch {
    pub slot_offset: i64,
    pub slot_index: i64,
    pub dispatch_reg: String,
    pub object_reg: String,
    pub forwarded_regs: Vec<i64>,
    pub live_prefix: i64,
    pub call_kind: &'static str,
}

fn dest_reg(op: &str) -> Option<String> {
    let head = op.trim().split(',').next().unwrap_or("").trim();
    if matches!(head, "lr" | "ip" | "sp" | "pc") {
        return Some(head.to_string());
    }
    if head.len() >= 2
        && head.starts_with('r')
        && head[1..].chars().all(|c| c.is_ascii_digit())
    {
        return Some(head.to_string());
    }
    None
}

/// `^(r\d+|lr|ip|sp|pc),\s*\[(r\d+|lr|ip|sp|pc)(?:,\s*#(-?0x..|-?\d+))?\]$`
fn match_ldr_mem(op: &str) -> Option<(String, String, Option<i64>)> {
    let (dst, rest) = op.trim().split_once(',')?;
    let dst = dst.trim();
    if dest_reg(dst).as_deref() != Some(dst) {
        return None;
    }
    let inner = rest.trim().strip_prefix('[')?.strip_suffix(']')?;
    let parts: Vec<&str> = inner.split(',').map(|p| p.trim()).collect();
    let base = parts[0];
    if dest_reg(base).as_deref() != Some(base) {
        return None;
    }
    match parts.len() {
        1 => Some((dst.to_string(), base.to_string(), None)),
        2 => {
            let imm = parts[1].strip_prefix('#')?;
            let v = parse_int(imm)?;
            Some((dst.to_string(), base.to_string(), Some(v)))
        }
        _ => None,
    }
}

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

/// Detect a vtable dispatch in a function body (instruction text
/// tuples as (mnemonic, op_str)).
pub fn detect_vtable_dispatch(insns: &[(String, String)]) -> Option<VtableDispatch> {
    if insns.is_empty() {
        return None;
    }
    let mut call: Option<(usize, String, &'static str)> = None;
    for (i, (mn, op)) in insns.iter().enumerate() {
        let op = op.trim();
        if mn == "blx" && !op.starts_with('#') {
            call = Some((i, op.to_string(), "blx"));
            break;
        }
        if mn == "bx" && op != "lr" && i >= 1 {
            let (m2, op2) = &insns[i - 1];
            if m2 == "mov" && op2.trim() == "lr, pc" {
                call = Some((i, op.to_string(), "bx"));
                break;
            }
        }
    }
    let (call_idx, dispatch_reg, call_kind) = call?;
    let mut slot: Option<(i64, String, usize)> = None;
    for i in (0..call_idx).rev() {
        let (mn, op) = &insns[i];
        if mn != "ldr" {
            continue;
        }
        if let Some((dst, base, off)) = match_ldr_mem(op) {
            if dst != dispatch_reg {
                continue;
            }
            if let Some(off) = off {
                slot = Some((off, base, i));
                break;
            }
        }
    }
    let (slot_off, vtable_reg, slot_idx) = slot?;
    let mut object_reg: Option<String> = None;
    for i in (0..slot_idx).rev() {
        let (mn, op) = &insns[i];
        if mn != "ldr" {
            continue;
        }
        if let Some((dst, base, _)) = match_ldr_mem(op) {
            if dst == vtable_reg {
                object_reg = Some(base);
                break;
            }
        }
    }
    let object_reg = object_reg?;
    let mut written: HashSet<i64> = HashSet::new();
    for (mn, op) in &insns[..call_idx] {
        if matches!(mn.as_str(), "push" | "stmdb" | "stmfd" | "cmp" | "tst" | "teq" | "cmn") {
            continue;
        }
        if let Some(d) = dest_reg(op) {
            if let Some(num) = d.strip_prefix('r') {
                if let Ok(n) = num.parse::<i64>() {
                    written.insert(n);
                }
            }
        }
    }
    let forwarded: Vec<i64> = (0..4).filter(|r| !written.contains(r)).collect();
    let mut prefix = 0i64;
    for r in 0..4 {
        if forwarded.contains(&r) {
            prefix += 1;
        } else {
            break;
        }
    }
    Some(VtableDispatch {
        slot_offset: slot_off,
        slot_index: slot_off.div_euclid(4),
        dispatch_reg,
        object_reg,
        forwarded_regs: forwarded,
        live_prefix: prefix,
        call_kind,
    })
}

/// Solid argc of every in-module vtable candidate's slot callee.
fn slot_solid_argcs(mod_: &Mod, slot: i64) -> Vec<Option<i64>> {
    let text = match mod_.pe.sections.iter().find(|s| s.name == ".text") {
        Some(s) => s.clone(),
        None => return Vec::new(),
    };
    let lo = mod_.base.wrapping_add(text.virtual_address);
    let hi = lo.wrapping_add(text.virtual_size);
    let mut solids = Vec::new();
    for sec in &mod_.pe.sections {
        if !matches!(sec.name.as_str(), ".text" | ".data" | ".rdata") {
            continue;
        }
        let start = sec.raw_offset as usize;
        let end = (start + sec.raw_size as usize).min(mod_.data.len());
        if start >= end {
            continue;
        }
        let data = &mod_.data[start..end];
        let mut run: Vec<u32> = Vec::new();
        let mut i = 0usize;
        while i + 4 <= data.len() {
            let v = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            if lo <= (v & !1) && (v & !1) < hi {
                run.push(v & !1);
            } else {
                if run.len() as i64 > slot {
                    let oc = impl_owncode(mod_, run[slot as usize]);
                    solids.push(solid_argc(&oc));
                }
                run.clear();
            }
            i += 4;
        }
        // Python: a run reaching the section end is dropped (the
        // flush happens only on a non-code word).
    }
    solids
}

/// Extend a vtable-dispatch wrapper to its forwarded prefix when
/// the module's own vtable candidates corroborate it.
pub fn apply_vtable_slot_arity(
    results: &mut Results,
    owncode: &OwncodeMap,
    mods: &[Mod],
) -> (Vec<Json>, Vec<Json>, Json) {
    let mut changes: Vec<Json> = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    let res_by_lower = results.by_lower();
    for mod_ in mods {
        let rkey = match res_by_lower.get(&mod_.name.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        let mut names: Vec<String> = results
            .modules
            .iter()
            .find(|(n, _)| n == &rkey)
            .map(|(_, entries)| entries.iter().map(|(k, _)| k.clone()).collect())
            .unwrap_or_default();
        names.sort();
        for name in names {
            let (confidence, export_kind, is_forwarder, filed, prototype) = {
                let entry = match results.entry(&rkey, &name) {
                    Some(e) => e,
                    None => continue,
                };
                (
                    entry.confidence().map(|s| s.to_string()),
                    entry.get_str("export_kind").map(|s| s.to_string()),
                    entry.get("is_forwarder").map(|v| *v == Json::Bool(true)),
                    filed_argc(entry).map(|v| v as i64),
                    entry.prototype().map(|s| s.to_string()),
                )
            };
            if !matches!(confidence.as_deref(), Some("low") | Some("medium")) {
                continue;
            }
            if export_kind.as_deref() == Some("data") || is_forwarder == Some(true) {
                continue;
            }
            let filed = match filed {
                Some(f) if !prototype.as_deref().unwrap_or("").contains("...") => f,
                _ => continue,
            };
            let exp = match mod_.exports.get(&Some(name.clone())) {
                Some(e) if e.forwarder.is_none() => e.clone(),
                _ => continue,
            };
            let own = owncode.get(&(mod_.name.to_lowercase(), name.clone()));
            if own.map(|o| o.is_stub || o.is_thunk).unwrap_or(false) {
                continue;
            }
            let rva = exp.rva & !1;
            let ins = text_disasm(
                mod_,
                mod_.base.wrapping_add(rva),
                mod_.base.wrapping_add(mod_.func_end(rva)),
            );
            let tuples: Vec<(String, String)> =
                ins.iter().map(|i| (i.mn.clone(), i.op.clone())).collect();
            let det = match detect_vtable_dispatch(&tuples) {
                Some(d) => d,
                None => continue,
            };
            let k = det.live_prefix;
            if k < 2 || filed >= k {
                continue;
            }
            if det.forwarded_regs != (0..k).collect::<Vec<_>>() {
                continue;
            }
            let rbw_ok = own
                .map(|o| o.rbw_regs.iter().all(|r| (*r as i64) < k))
                .unwrap_or(true);
            if !rbw_ok {
                continue;
            }
            let mut change = obj(vec![
                ("module", Json::str(&rkey)),
                ("export", Json::str(&name)),
                ("slot", Json::int(det.slot_index)),
                ("forwarded", Json::int(k)),
                ("filed_argc", Json::int(filed)),
            ]);
            if variadic_name(&name) {
                held.push(held_with(change, "variadic family".into()));
                continue;
            }
            let solids = slot_solid_argcs(mod_, det.slot_index);
            let mut votes: BTreeMap<i64, i64> = BTreeMap::new();
            for s in solids.iter().flatten() {
                *votes.entry(*s).or_default() += 1;
            }
            obj_set(
                &mut change,
                "slot_votes",
                Json::Obj(
                    votes
                        .iter()
                        .map(|(a, n)| (a.to_string(), Json::int(*n)))
                        .collect(),
                ),
            );
            let total: i64 = votes.values().sum();
            if votes.get(&k).copied().unwrap_or(0) < 3
                || votes.keys().any(|a| *a > k)
                || votes.get(&k).copied().unwrap_or(0) * 2 <= total
            {
                held.push(held_with(
                    change,
                    "slot votes do not corroborate".into(),
                ));
                continue;
            }
            let (ret, types, _) =
                parse_prototype(prototype.as_deref().unwrap_or("").trim_end_matches(';'));
            let deref: HashSet<u8> = own
                .map(|o| o.arg_deref.iter().copied().collect())
                .unwrap_or_default();
            let new_types: Vec<String> = (0..k)
                .map(|i| {
                    if (i as usize) < types.len() {
                        types[i as usize].clone()
                    } else if deref.contains(&(i as u8)) {
                        "LPVOID".into()
                    } else {
                        "DWORD".into()
                    }
                })
                .collect();
            let entry = results.entry_mut(&rkey, &name).unwrap();
            let old_proto = entry.prototype().map(|s| s.to_string());
            let old_tier = entry.confidence().map(|s| s.to_string());
            let args: Vec<String> = new_types
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{t} a{i}"))
                .collect();
            let new_proto = format!(
                "{} {}({});",
                ret.as_deref().unwrap_or("DWORD"),
                name,
                args.join(", ")
            );
            let mut ev = entry.evidence();
            if !ev.iter().any(|t| t == VTABLE_TAG) {
                ev.push(VTABLE_TAG.into());
            }
            entry.set("prototype", Json::Str(new_proto.clone()));
            entry.set("sig_confidence", Json::str("medium"));
            entry.set("sig_source", Json::str("inferred"));
            entry.set_evidence(ev);
            obj_set(
                &mut change,
                "old_prototype",
                old_proto.map(Json::Str).unwrap_or(Json::Null),
            );
            obj_set(&mut change, "new_prototype", Json::Str(new_proto));
            obj_set(
                &mut change,
                "old_tier",
                old_tier.map(Json::Str).unwrap_or(Json::Null),
            );
            obj_set(&mut change, "new_tier", Json::str("medium"));
            obj_set(&mut change, "adopted_argc", Json::int(k));
            changes.push(change);
        }
    }
    let s = summary(&changes, &held);
    (changes, held, s)
}

/// Correct a single-callsite filed count to the observed 0.
/// `detail` is the pseudo-dynamic detail rows (JSON objects).
pub fn apply_pseudo_zero_correction(
    results: &mut Results,
    owncode: &OwncodeMap,
    detail: &[Json],
) -> (Vec<Json>, Vec<Json>, Json) {
    let res_by_lower = results.by_lower();
    let mut changes: Vec<Json> = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    let truthy = |v: Option<&Json>| match v {
        None | Some(Json::Null) | Some(Json::Bool(false)) => false,
        Some(Json::Arr(a)) => !a.is_empty(),
        Some(Json::Str(s)) => !s.is_empty(),
        Some(Json::Num(n)) => n.parse::<f64>().map(|x| x != 0.0).unwrap_or(false),
        Some(Json::Obj(o)) => !o.is_empty(),
        Some(Json::Bool(true)) => true,
    };
    for row in detail {
        if row.get("verdict").and_then(|v| v.as_str()) != Some("observed") {
            continue;
        }
        if truthy(row.get("rbw_a")) || truthy(row.get("rbw_b")) {
            continue;
        }
        if truthy(row.get("stack_a")) || truthy(row.get("stack_b")) {
            continue;
        }
        if row.get("exit_a").and_then(|v| v.as_str()) != Some("returned")
            || row.get("exit_b").and_then(|v| v.as_str()) != Some("returned")
        {
            continue;
        }
        let filed = row.get("filed_argc").and_then(|v| v.as_i64());
        if filed.map(|f| f == 0).unwrap_or(true)
            || row.get("tier").and_then(|v| v.as_str()) != Some("low")
        {
            continue;
        }
        let filed = filed.unwrap();
        let (module, key) = match (
            row.get("module").and_then(|v| v.as_str()),
            row.get("export").and_then(|v| v.as_str()),
        ) {
            (Some(m), Some(k)) => (m.to_string(), k.to_string()),
            _ => continue,
        };
        let rkey = match res_by_lower.get(&module.to_lowercase()) {
            Some(k) => k.clone(),
            None => continue,
        };
        let (confidence, export_kind, evidence, prototype) = {
            let entry = match results.entry(&rkey, &key) {
                Some(e) => e,
                None => continue,
            };
            (
                entry.confidence().map(|s| s.to_string()),
                entry.get_str("export_kind").map(|s| s.to_string()),
                entry.evidence(),
                entry.prototype().map(|s| s.to_string()),
            )
        };
        if confidence.as_deref() != Some("low") {
            continue;
        }
        if export_kind.as_deref() == Some("data") {
            continue;
        }
        let mut change = obj(vec![
            ("module", Json::str(&module)),
            ("export", Json::str(&key)),
            ("filed_argc", Json::int(filed)),
        ]);
        if !evidence.iter().any(|t| t == "r6:p5:single-callsite") {
            continue;
        }
        let blocked = [
            "stream", "twin", "trap-fwd", "prologue", "donor", "sealed", "split", "dispute",
        ];
        if evidence
            .iter()
            .any(|t| blocked.iter().any(|b| t.contains(b)))
        {
            held.push(held_with(change, "blocked evidence tag".into()));
            continue;
        }
        let own = owncode.get(&(module.to_lowercase(), key.clone()));
        if own
            .map(|o| !o.rbw_regs.is_empty() || o.argc_stack != 0)
            .unwrap_or(false)
        {
            held.push(held_with(change, "body reads arguments".into()));
            continue;
        }
        if own
            .map(|o| o.is_stub || o.is_thunk || o.is_tailcall_alias || o.sealed_zero)
            .unwrap_or(false)
        {
            held.push(held_with(change, "stub/thunk/sealed body".into()));
            continue;
        }
        if !own.map(|o| o.returns_value).unwrap_or(false) {
            held.push(held_with(change, "body returns no value".into()));
            continue;
        }
        let mlow = module.to_lowercase();
        let twin_mod = match mlow.strip_prefix("k.") {
            Some(rest) => rest.to_string(),
            None => format!("k.{mlow}"),
        };
        let tkey = res_by_lower.get(&twin_mod).cloned();
        let twin_facts = tkey.as_ref().and_then(|tk| {
            results.entry(tk, &key).map(|t| {
                (
                    t.confidence().map(|s| s.to_string()),
                    t.prototype().map(|s| s.to_string()),
                )
            })
        });
        let twin_own = owncode.get(&(twin_mod.clone(), key.clone()));
        let twin_ok = match (&twin_facts, own, twin_own) {
            (Some((conf, proto)), Some(o), Some(t)) => {
                matches!(conf.as_deref(), Some("none") | Some("low"))
                    && proto.as_deref().unwrap_or("").starts_with("void *")
                    && o.body_hash.is_some()
                    && t.body_hash == o.body_hash
            }
            _ => false,
        };
        if !twin_ok {
            held.push(held_with(
                change,
                "no identical-body twin placeholder".into(),
            ));
            continue;
        }
        let (ret, _, argc) =
            parse_prototype(prototype.as_deref().unwrap_or("").trim_end_matches(';'));
        if argc.map(|a| a as i64) != Some(filed) {
            held.push(held_with(change, "filed argc moved".into()));
            continue;
        }
        let entry = results.entry_mut(&rkey, &key).unwrap();
        let old_proto = entry.prototype().map(|s| s.to_string());
        let new_proto = format!("{} {}(void);", ret.as_deref().unwrap_or("DWORD"), key);
        let mut ev = evidence;
        if !ev.iter().any(|t| t == ZERO_CORRECT_TAG) {
            ev.push(ZERO_CORRECT_TAG.into());
        }
        entry.set("prototype", Json::Str(new_proto.clone()));
        entry.set("sig_confidence", Json::str("medium"));
        entry.set("sig_source", Json::str("inferred"));
        entry.set_evidence(ev);
        obj_set(
            &mut change,
            "old_prototype",
            old_proto.map(Json::Str).unwrap_or(Json::Null),
        );
        obj_set(&mut change, "new_prototype", Json::Str(new_proto));
        obj_set(&mut change, "old_tier", Json::str("low"));
        obj_set(&mut change, "new_tier", Json::str("medium"));
        obj_set(&mut change, "adopted_argc", Json::int(0));
        obj_set(
            &mut change,
            "twin_module",
            tkey.map(Json::Str).unwrap_or(Json::Null),
        );
        changes.push(change);
    }
    let s = summary(&changes, &held);
    (changes, held, s)
}
