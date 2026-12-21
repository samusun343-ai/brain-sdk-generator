//! Internal-callee layers: Rust port of
//! `extract/layers/internal_callee.py` (rule / confirm-zero /
//! argc-correct / setup-tailcall rewrite / argc-correct-medium /
//! jumpthrough forwarding). Orchestrator logging is a side
//! channel not present in golden outputs and is omitted.

use crate::infer::{
    build_inferred_prototype, choose_ret, evidence_of, farr, fb, fi, fs, obj,
    resolve_ordinal_key, set_evidence, sorted_keys,
};
use crate::layers_agree::{owncode_map, MeasuredArgc, VetoSet};
use crate::model::{parse_prototype, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const BLOCK_SUBSTRINGS: &[&str] = &[
    "split",
    "dispute",
    "conflict",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "ghidra:disagree",
    "forwarder:",
];

/// `_parse_filed_argc` (internal_callee form: rfind fallback).
fn parse_filed_argc(entry: &Json) -> Option<i64> {
    let proto_raw = fs(entry, "prototype").unwrap_or("");
    let (_r, _t, argc) = parse_prototype(proto_raw.trim_end_matches(';'));
    if let Some(a) = argc {
        return Some(a as i64);
    }
    let proto = proto_raw.trim().trim_end_matches(';');
    let open = proto.rfind('(')?;
    let close = proto.rfind(')')?;
    if close < open {
        return None;
    }
    let inner = proto[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some(0);
    }
    let mut depth = 0i32;
    let mut count = 1i64;
    for ch in inner.chars() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => count += 1,
            _ => {}
        }
    }
    Some(count)
}

fn blocked(entry: &Json) -> bool {
    evidence_of(entry)
        .iter()
        .any(|t| BLOCK_SUBSTRINGS.iter().any(|b| t.contains(b)))
}

fn blocked_medium(entry: &Json) -> bool {
    evidence_of(entry)
        .iter()
        .any(|t| BLOCK_SUBSTRINGS.iter().filter(|b| **b != "split").any(|b| t.contains(b)))
}

fn rva_to_result_key(analyses: &[Json]) -> HashMap<String, HashMap<i64, String>> {
    let mut out = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        let mut by_rva = HashMap::new();
        for e in farr(a, "exports") {
            if !matches!(e.get("forwarder"), None | Some(Json::Null)) {
                continue;
            }
            let key = match fs(e, "key") {
                Some(k) => k,
                None => continue,
            };
            if let Some(rva) = fi(e, "rva") {
                by_rva.insert(rva & !1, key.to_string());
            }
        }
        out.insert(mod_, by_rva);
    }
    out
}

fn sorted_mods_keys(results: &Json) -> Vec<(String, Vec<String>)> {
    sorted_keys(results)
        .into_iter()
        .map(|m| {
            let keys = results.get(&m).map(sorted_keys).unwrap_or_default();
            (m, keys)
        })
        .collect()
}

fn entry_of(results: &Json, mod_: &str, key: &str) -> Option<Json> {
    results.get(mod_).and_then(|m| m.get(key)).cloned()
}

fn set_entry(results: &mut Json, mod_: &str, key: &str, entry: Json) {
    if let Some(e) = results.get_mut(mod_).and_then(|m| m.get_mut(key)) {
        *e = entry;
    }
}

fn ic_of<'a>(own: Option<&'a Json>) -> Option<&'a Json> {
    let own = own.filter(|o| o.truthy())?;
    match own.get("internal_callee") {
        Some(ic @ Json::Obj(_)) => Some(ic),
        _ => None,
    }
}

/// Callee gate shared by rule/confirm-zero/correct/medium.
/// Returns callee return type when target_key arm taken.
fn callee_gate(
    results: &Json,
    mod_: &str,
    ic: &Json,
    callee_argc: i64,
    rva_keys: &HashMap<String, HashMap<i64, String>>,
) -> Option<Option<String>> {
    if !matches!(ic.get("target_key"), None | Some(Json::Null)) {
        let target_rva = fi(ic, "target_rva")?;
        let cal_key = rva_keys.get(&mod_.to_lowercase())?.get(&target_rva)?;
        let cal = results.get(mod_).and_then(|m| m.get(cal_key))?;
        if !matches!(fs(cal, "sig_confidence"), Some("medium") | Some("high")) {
            return None;
        }
        if parse_filed_argc(cal) != Some(callee_argc) {
            return None;
        }
        let (ret, _t, _a) =
            parse_prototype(fs(cal, "prototype").unwrap_or("").trim_end_matches(';'));
        Some(ret)
    } else if fs(ic, "callee_shape") != Some("none") {
        None
    } else {
        Some(None)
    }
}

fn measured_of(
    measured_argc: Option<&MeasuredArgc>,
    mod_: &str,
    key: &str,
) -> Option<i64> {
    measured_argc.and_then(|m| m.get(&(mod_.to_lowercase(), key.to_string())).copied())
}

pub fn apply_internal_callee_rule(
    results: &mut Json,
    analyses: &[Json],
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let rva_keys = rva_to_result_key(analyses);
    let mut changes = Vec::new();
    for (mod_, keys) in sorted_mods_keys(results) {
        for key in keys {
            if veto.contains(&(mod_.to_lowercase(), key.clone())) {
                continue;
            }
            let entry = match entry_of(results, &mod_, &key) {
                Some(e) => e,
                None => continue,
            };
            if fs(&entry, "sig_confidence") != Some("low") {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            if blocked(&entry) {
                continue;
            }
            let own = owncode.get(&(mod_.to_lowercase(), key.clone())).copied();
            let ic = match ic_of(own) {
                Some(ic) => ic.clone(),
                None => continue,
            };
            let filed = match parse_filed_argc(&entry) {
                Some(f) if f >= 1 => f,
                _ => continue,
            };
            if Some(filed) != fi(&ic, "wrapper_argc") {
                continue;
            }
            if let Some(m) = measured_of(measured_argc, &mod_, &key) {
                if m > filed {
                    continue;
                }
            }
            let callee_argc = match fi(&ic, "callee_argc") {
                Some(c) if c >= 1 => c,
                _ => continue,
            };
            if callee_gate(results, &mod_, &ic, callee_argc, &rva_keys).is_none() {
                continue;
            }
            let mut new_entry = entry.clone();
            let mut evidence = evidence_of(&new_entry);
            if !evidence.iter().any(|t| t == "layers:internal-callee:agree") {
                evidence.push("layers:internal-callee:agree".to_string());
            }
            new_entry.set("sig_confidence", Json::str("medium"));
            set_evidence(&mut new_entry, evidence);
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                (
                    "old_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                (
                    "tags_added",
                    Json::Arr(vec![Json::str("layers:internal-callee:agree")]),
                ),
                ("callee_argc", Json::int(callee_argc)),
                (
                    "wrapper_argc",
                    ic.get("wrapper_argc").cloned().unwrap_or(Json::Null),
                ),
                (
                    "synth_regs",
                    ic.get("synth_regs").cloned().unwrap_or(Json::Null),
                ),
                (
                    "created_stack",
                    ic.get("created_stack").cloned().unwrap_or(Json::Null),
                ),
                (
                    "target_rva",
                    ic.get("target_rva").cloned().unwrap_or(Json::Null),
                ),
                (
                    "target_key",
                    ic.get("target_key").cloned().unwrap_or(Json::Null),
                ),
            ]));
            set_entry(results, &mod_, &key, new_entry);
        }
    }
    changes
}

pub fn apply_internal_callee_confirm_zero(
    results: &mut Json,
    analyses: &[Json],
    ghidra_argc: Option<&Json>,
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let ghidra_argc = match ghidra_argc.filter(|g| g.truthy()) {
        Some(g) => g,
        None => return Vec::new(),
    };
    let owncode = owncode_map(analyses);
    let rva_keys = rva_to_result_key(analyses);
    let mut changes = Vec::new();
    for (mod_, keys) in sorted_mods_keys(results) {
        for key in keys {
            if veto.contains(&(mod_.to_lowercase(), key.clone())) {
                continue;
            }
            let entry = match entry_of(results, &mod_, &key) {
                Some(e) => e,
                None => continue,
            };
            if !matches!(fs(&entry, "sig_confidence"), Some("low") | Some("none")) {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            if blocked(&entry) {
                continue;
            }
            let own = owncode.get(&(mod_.to_lowercase(), key.clone())).copied();
            let ic = match ic_of(own) {
                Some(ic) => ic.clone(),
                None => continue,
            };
            if fi(&ic, "wrapper_argc") != Some(0) {
                continue;
            }
            if parse_filed_argc(&entry) != Some(0) {
                continue;
            }
            if let Some(m) = measured_of(measured_argc, &mod_, &key) {
                if m > 0 {
                    continue;
                }
            }
            let callee_argc = match fi(&ic, "callee_argc") {
                Some(c) if c >= 1 => c,
                _ => continue,
            };
            if callee_gate(results, &mod_, &ic, callee_argc, &rva_keys).is_none() {
                continue;
            }
            let g = ghidra_argc
                .get(&mod_.to_lowercase())
                .and_then(|m| m.get(&key));
            let g = match g {
                Some(g @ Json::Obj(_)) => g,
                _ => continue,
            };
            if fi(g, "argc_used") != Some(0) {
                continue;
            }
            if g.get("decompile_ok") == Some(&Json::Bool(false)) {
                continue;
            }
            let old_tier = entry.get("sig_confidence").cloned().unwrap_or(Json::Null);
            let mut new_entry = entry.clone();
            let mut evidence = evidence_of(&new_entry);
            if !evidence
                .iter()
                .any(|t| t == "layers:internal-callee:confirm-zero")
            {
                evidence.push("layers:internal-callee:confirm-zero".to_string());
            }
            new_entry.set("sig_confidence", Json::str("medium"));
            set_evidence(&mut new_entry, evidence);
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                (
                    "old_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                (
                    "new_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("old_tier", old_tier),
                ("new_tier", Json::str("medium")),
                (
                    "tags_added",
                    Json::Arr(vec![Json::str("layers:internal-callee:confirm-zero")]),
                ),
                ("callee_argc", Json::int(callee_argc)),
                ("wrapper_argc", Json::int(0)),
                (
                    "target_rva",
                    ic.get("target_rva").cloned().unwrap_or(Json::Null),
                ),
                (
                    "target_key",
                    ic.get("target_key").cloned().unwrap_or(Json::Null),
                ),
            ]));
            set_entry(results, &mod_, &key, new_entry);
        }
    }
    changes
}

/// {(target_dll_lower, resolved target_key): [site]} borrowing the
/// callsites from the analyses.  Cloning every site (163k Json
/// objects, empty dll/key included) was the round12 RSS spike
/// (+0.46GB, cycle 89); key construction, ordinal resolution and
/// scan order are unchanged.
fn sites_by_target<'a>(
    analyses: &'a [Json],
) -> HashMap<(String, String), Vec<&'a Json>> {
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((mod_.clone(), ord), e);
            }
        }
    }
    let mut out: HashMap<(String, String), Vec<&Json>> = HashMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            let key = resolve_ordinal_key(
                &dll,
                fs(cs, "target_key").unwrap_or(""),
                &by_dll_ord,
            );
            out.entry((dll, key)).or_default().push(cs);
        }
    }
    out
}

fn site_vetoes_correction(sites: &[&Json], derived: i64) -> bool {
    for s in sites {
        let argc = match fi(s, "argc") {
            Some(a) if a > derived => a,
            _ => continue,
        };
        let strong = s.get("arg_strong").cloned().unwrap_or(Json::Obj(vec![]));
        let consts = s.get("arg_consts").cloned().unwrap_or(Json::Obj(vec![]));
        let types = s.get("arg_types").cloned().unwrap_or(Json::Obj(vec![]));
        for pos in derived..argc {
            let p = pos.to_string();
            if strong.get(&p).is_some() || consts.get(&p).is_some() {
                return true;
            }
            if let Some(t @ Json::Obj(_)) = types.get(&p) {
                if t.get("fwd").is_some() {
                    return true;
                }
            }
        }
    }
    false
}

fn twin_or_analyzer_agrees(
    results: &Json,
    mod_: &str,
    key: &str,
    derived: i64,
    ghidra_argc: Option<&Json>,
    retdec_argc: Option<&Json>,
) -> bool {
    for (m2, recs) in results.fields() {
        if m2 == mod_ {
            continue;
        }
        if let Some(r) = recs.get(key) {
            if parse_filed_argc(r) == Some(derived) {
                return true;
            }
        }
    }
    if let Some(g) = ghidra_argc
        .and_then(|g| g.get(&mod_.to_lowercase()))
        .and_then(|m| m.get(key))
    {
        if matches!(g, Json::Obj(_)) && fi(g, "argc_used") == Some(derived) {
            return true;
        }
    }
    if let Some(r) = retdec_argc
        .and_then(|r| r.get(&mod_.to_lowercase()))
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_i64())
    {
        if r == derived {
            return true;
        }
    }
    false
}

pub fn apply_internal_callee_argc_correction(
    results: &mut Json,
    analyses: &[Json],
    ghidra_argc: Option<&Json>,
    retdec_argc: Option<&Json>,
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let rva_keys = rva_to_result_key(analyses);
    let sites_map = sites_by_target(analyses);
    let mut changes = Vec::new();
    for (mod_, keys) in sorted_mods_keys(results) {
        for key in keys {
            if veto.contains(&(mod_.to_lowercase(), key.clone())) {
                continue;
            }
            let entry = match entry_of(results, &mod_, &key) {
                Some(e) => e,
                None => continue,
            };
            if fs(&entry, "sig_confidence") != Some("low") {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            if blocked(&entry) {
                continue;
            }
            let own = match owncode
                .get(&(mod_.to_lowercase(), key.clone()))
                .copied()
                .filter(|o| o.truthy())
            {
                Some(o) => o.clone(),
                None => continue,
            };
            let ic = match ic_of(Some(&own)) {
                Some(ic) => ic.clone(),
                None => continue,
            };
            let filed = match parse_filed_argc(&entry) {
                Some(f) => f,
                None => continue,
            };
            let derived = match fi(&ic, "wrapper_argc") {
                Some(d) if d >= 0 => d,
                _ => continue,
            };
            if filed == derived {
                continue;
            }
            let callee_argc = match fi(&ic, "callee_argc") {
                Some(c) if c >= 1 => c,
                _ => continue,
            };
            if ic.get("callee_argc_stack").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            if ic.get("created_stack").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            if ic.get("forwarded_stack").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            if let Some(m) = measured_of(measured_argc, &mod_, &key) {
                if m != derived {
                    continue;
                }
            }
            let callee_ret = match callee_gate(results, &mod_, &ic, callee_argc, &rva_keys)
            {
                Some(r) => r,
                None => continue,
            };
            let ev_tags = evidence_of(&entry);
            if ev_tags
                .iter()
                .any(|t| t.contains("stream-driver") || t.contains("stream-contract"))
            {
                continue;
            }
            if fb(&own, "sealed_zero") {
                continue;
            }
            let sites: &[&Json] = sites_map
                .get(&(mod_.to_lowercase(), key.clone()))
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            if site_vetoes_correction(sites, derived) {
                continue;
            }
            if !fb(&own, "is_stub") {
                if !twin_or_analyzer_agrees(
                    results, &mod_, &key, derived, ghidra_argc, retdec_argc,
                ) {
                    continue;
                }
            } else if filed > derived {
                let mut ok = false;
                for s in sites {
                    let strong = s.get("arg_strong").cloned().unwrap_or(Json::Obj(vec![]));
                    let consts = s.get("arg_consts").cloned().unwrap_or(Json::Obj(vec![]));
                    for pos in 0..derived {
                        let p = pos.to_string();
                        if strong.get(&p).is_some() || consts.get(&p).is_some() {
                            ok = true;
                            break;
                        }
                    }
                    if ok {
                        break;
                    }
                }
                if !ok {
                    continue;
                }
            }
            let (ret, types, _argc) = parse_prototype(
                fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            let ret = if ret.as_deref() == Some("void *") {
                callee_ret.clone().or(ret)
            } else {
                ret
            };
            let mut new_types: BTreeMap<i64, String> = BTreeMap::new();
            for i in 0..derived {
                new_types.insert(
                    i,
                    types
                        .get(i as usize)
                        .cloned()
                        .unwrap_or_else(|| "DWORD".to_string()),
                );
            }
            let old_proto = entry.get("prototype").cloned().unwrap_or(Json::Null);
            let new_proto = build_inferred_prototype(
                &key,
                Some(derived),
                &new_types,
                ret.as_deref().unwrap_or("None"),
            );
            if Json::str(&new_proto) == old_proto {
                continue;
            }
            let mut new_entry = entry.clone();
            let mut evidence = evidence_of(&new_entry);
            if !evidence
                .iter()
                .any(|t| t == "layers:internal-callee:argc-correct")
            {
                evidence.push("layers:internal-callee:argc-correct".to_string());
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("old_prototype", old_proto),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                (
                    "tags_added",
                    Json::Arr(vec![Json::str("layers:internal-callee:argc-correct")]),
                ),
                ("filed_argc", Json::int(filed)),
                ("derived_argc", Json::int(derived)),
                ("callee_argc", Json::int(callee_argc)),
                ("wrapper_argc", Json::int(derived)),
                (
                    "synth_regs",
                    ic.get("synth_regs").cloned().unwrap_or(Json::Null),
                ),
                (
                    "target_rva",
                    ic.get("target_rva").cloned().unwrap_or(Json::Null),
                ),
                (
                    "target_key",
                    ic.get("target_key").cloned().unwrap_or(Json::Null),
                ),
            ]));
            new_entry.set("prototype", Json::str(&new_proto));
            new_entry.set("sig_confidence", Json::str("medium"));
            new_entry.set("sig_source", Json::str("inferred"));
            set_evidence(&mut new_entry, evidence);
            set_entry(results, &mod_, &key, new_entry);
        }
    }
    changes
}

/// `_forwarder_target_from_tags` (infer_rules).
pub fn forwarder_target_from_tags(
    evidence: &[String],
    source_module: &str,
) -> Option<(String, Option<String>)> {
    for t in evidence {
        // ^forwarder:([A-Za-z0-9_]+(?:\.dll)?)\.#(\d+)$  (i)
        // ^forwarder:([A-Za-z0-9_]+(?:\.dll)?)\.([A-Za-z_][A-Za-z0-9_]*)$ (i)
        let rest = match t
            .get(.."forwarder:".len())
            .filter(|p| p.eq_ignore_ascii_case("forwarder:"))
        {
            Some(_) => &t["forwarder:".len()..],
            None => continue,
        };
        let parsed = parse_forwarder_tag(rest);
        let (target_raw, name) = match parsed {
            Some(v) => v,
            None => continue,
        };
        let mut target = target_raw.to_lowercase();
        if !target.ends_with(".dll") {
            target.push_str(".dll");
        }
        if source_module.to_lowercase().starts_with("k.") {
            target = format!("k.{target}");
        }
        return Some((target, name));
    }
    None
}

fn parse_forwarder_tag(rest: &str) -> Option<(String, Option<String>)> {
    // module part: [A-Za-z0-9_]+ with optional .dll, then '.'
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let mut module_end = i;
    if rest[i..].len() >= 4 && rest[i..i + 4].eq_ignore_ascii_case(".dll") {
        module_end = i + 4;
    }
    if bytes.get(module_end) != Some(&b'.') {
        return None;
    }
    let tail = &rest[module_end + 1..];
    let module = rest[..module_end].to_string();
    if let Some(num) = tail.strip_prefix('#') {
        if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
            return Some((module, None));
        }
        return None;
    }
    let mut chars = tail.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return None,
    }
    if !tail.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((module, Some(tail.to_string())))
}

pub fn apply_setup_tailcall_rewrite(
    results: &mut Json,
    analyses: &[Json],
    ghidra_argc: Option<&Json>,
    retdec_argc: Option<&Json>,
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
    allow_forwarder_copies: bool,
) -> Vec<Json> {
    let ghidra_argc = match ghidra_argc.filter(|g| g.truthy()) {
        Some(g) => g,
        None => return Vec::new(),
    };
    let owncode = owncode_map(analyses);
    let mut fwd_in: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
    for (mod_, recs) in results.fields() {
        for (key, entry) in recs.fields() {
            let edge = forwarder_target_from_tags(&evidence_of(entry), mod_);
            if let Some((target_mod, target_name)) = edge {
                fwd_in
                    .entry((
                        target_mod.to_lowercase(),
                        target_name.unwrap_or_else(|| key.clone()),
                    ))
                    .or_default()
                    .push((mod_.to_lowercase(), key.clone()));
            }
        }
    }
    let mut changes = Vec::new();
    for (mod_, keys) in sorted_mods_keys(results) {
        for key in keys {
            let entry = match entry_of(results, &mod_, &key) {
                Some(e) => e,
                None => continue,
            };
            if fs(&entry, "sig_confidence") != Some("none") {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            if blocked(&entry) {
                continue;
            }
            if veto.contains(&(mod_.to_lowercase(), key.clone())) {
                continue;
            }
            if parse_filed_argc(&entry) != Some(0) {
                continue;
            }
            let own = match owncode
                .get(&(mod_.to_lowercase(), key.clone()))
                .copied()
                .filter(|o| o.truthy())
            {
                Some(o) => o.clone(),
                None => continue,
            };
            let st = match own.get("setup_tailcall") {
                Some(s @ Json::Obj(_)) => s.clone(),
                _ => continue,
            };
            let derived = match fi(&st, "wrapper_argc") {
                Some(d) if d >= 0 => d,
                _ => continue,
            };
            if let Some(m) = measured_of(measured_argc, &mod_, &key) {
                if m > derived {
                    continue;
                }
            }
            let g = ghidra_argc
                .get(&mod_.to_lowercase())
                .and_then(|m| m.get(&key));
            let g = match g {
                Some(g @ Json::Obj(_)) => g.clone(),
                _ => continue,
            };
            if fi(&g, "argc_used") != Some(derived) {
                continue;
            }
            if g.get("decompile_ok") == Some(&Json::Bool(false)) {
                continue;
            }
            if let Some(retdec) = retdec_argc {
                let r = retdec
                    .get(&mod_.to_lowercase())
                    .and_then(|m| m.get(&key))
                    .and_then(|v| v.as_i64());
                if let Some(r) = r {
                    if r != 0 && r != derived {
                        continue;
                    }
                }
            }
            let target_own = obj(vec![
                (
                    "returns_value",
                    Json::Bool(fb(&st, "target_returns_value")),
                ),
                (
                    "returns_boolish",
                    Json::Bool(fb(&st, "target_returns_boolish")),
                ),
                ("returns_ptr", Json::Bool(fb(&st, "target_returns_ptr"))),
                ("saw_return", Json::Bool(true)),
            ]);
            let is_zero = derived == 0;
            let tag = if is_zero {
                "round12:setup-tailcall:confirm-zero"
            } else {
                "round12:setup-tailcall:rewrite"
            };
            let old_proto = entry.get("prototype").cloned().unwrap_or(Json::Null);
            // Confirm-zero must materialize the prototype when
            // the old one is the void* placeholder: keeping it
            // left sig_source unknown and blocked the later
            // final-witness promotion (cycle 98).
            let old_is_placeholder = old_proto
                .as_str()
                .map(|p| p.starts_with("void *"))
                .unwrap_or(false);
            let new_proto = if is_zero && !old_is_placeholder {
                old_proto.clone()
            } else {
                let ret = choose_ret(&target_own, &[]).unwrap_or("DWORD");
                Json::str(&build_inferred_prototype(
                    &key,
                    Some(derived),
                    &BTreeMap::new(),
                    ret,
                ))
            };
            let mut targets: Vec<(String, String, &'static str)> =
                vec![(mod_.clone(), key.clone(), "setup-tailcall")];
            // Forwarder copies are cross-entry (twin) transfer;
            // suppressed when the twin source is masked
            // (cycle 69, W4).  The primary entry is body
            // evidence and is unaffected.
            if allow_forwarder_copies {
                if let Some(copies) =
                    fwd_in.get(&(mod_.to_lowercase(), key.clone()))
                {
                    for (m, k) in copies {
                        targets.push((
                            m.clone(),
                            k.clone(),
                            "setup-tailcall:forwarder-copy",
                        ));
                    }
                }
            }
            for (tmod, tkey, via) in targets {
                let tgt = match entry_of(results, &tmod, &tkey) {
                    Some(t) => t,
                    None => continue,
                };
                if !matches!(fs(&tgt, "sig_confidence"), Some("none") | Some("low")) {
                    continue;
                }
                if fs(&tgt, "export_kind") == Some("data") {
                    continue;
                }
                if tgt.get("prototype").cloned().unwrap_or(Json::Null) != old_proto {
                    continue;
                }
                if veto.contains(&(tmod.to_lowercase(), tkey.clone())) {
                    continue;
                }
                if blocked(&tgt) {
                    continue;
                }
                let mut new_tgt = tgt.clone();
                let mut evidence = evidence_of(&new_tgt);
                if !evidence.iter().any(|t| t == tag) {
                    evidence.push(tag.to_string());
                }
                changes.push(obj(vec![
                    ("module", Json::str(&tmod)),
                    ("export", Json::str(&tkey)),
                    (
                        "old_prototype",
                        tgt.get("prototype").cloned().unwrap_or(Json::Null),
                    ),
                    ("new_prototype", new_proto.clone()),
                    (
                        "old_tier",
                        tgt.get("sig_confidence").cloned().unwrap_or(Json::Null),
                    ),
                    ("new_tier", Json::str("medium")),
                    ("tags_added", Json::Arr(vec![Json::str(tag)])),
                    ("via", Json::str(via)),
                    ("derived_argc", Json::int(derived)),
                    (
                        "ghidra_argc",
                        g.get("argc_used").cloned().unwrap_or(Json::Null),
                    ),
                ]));
                new_tgt.set("prototype", new_proto.clone());
                new_tgt.set("sig_confidence", Json::str("medium"));
                new_tgt.set("sig_source", Json::str("inferred"));
                set_evidence(&mut new_tgt, evidence);
                set_entry(results, &tmod, &tkey, new_tgt);
            }
        }
    }
    changes
}

pub fn apply_internal_callee_argc_correction_medium(
    results: &mut Json,
    analyses: &[Json],
    ghidra_argc: Option<&Json>,
    retdec_argc: Option<&Json>,
    measured_argc: Option<&MeasuredArgc>,
    qemu_pass_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let rva_keys = rva_to_result_key(analyses);
    let sites_map = sites_by_target(analyses);
    let mut changes = Vec::new();
    for _pass in 0..2 {
        for (mod_, keys) in sorted_mods_keys(results) {
            for key in keys {
                if veto.contains(&(mod_.to_lowercase(), key.clone())) {
                    continue;
                }
                let entry = match entry_of(results, &mod_, &key) {
                    Some(e) => e,
                    None => continue,
                };
                if fs(&entry, "sig_confidence") != Some("medium") {
                    continue;
                }
                if fs(&entry, "export_kind") == Some("data") {
                    continue;
                }
                if blocked_medium(&entry) {
                    continue;
                }
                let own = match owncode
                    .get(&(mod_.to_lowercase(), key.clone()))
                    .copied()
                    .filter(|o| o.truthy())
                {
                    Some(o) => o.clone(),
                    None => continue,
                };
                let ic = match ic_of(Some(&own)) {
                    Some(ic) => ic.clone(),
                    None => continue,
                };
                let filed = match parse_filed_argc(&entry) {
                    Some(f) => f,
                    None => continue,
                };
                let derived = match fi(&ic, "wrapper_argc") {
                    Some(d) if d >= 0 => d,
                    _ => continue,
                };
                if filed == derived {
                    continue;
                }
                let callee_argc = match fi(&ic, "callee_argc") {
                    Some(c) if c >= 1 => c,
                    _ => continue,
                };
                if ic.get("forwarded_stack").map(|v| v.truthy()).unwrap_or(false) {
                    continue;
                }
                if let Some(m) = measured_of(measured_argc, &mod_, &key) {
                    if m != derived {
                        continue;
                    }
                }
                if callee_gate(results, &mod_, &ic, callee_argc, &rva_keys).is_none() {
                    continue;
                }
                let ev_tags = evidence_of(&entry);
                if ev_tags
                    .iter()
                    .any(|t| t.contains("stream-driver") || t.contains("stream-contract"))
                {
                    continue;
                }
                if fb(&own, "sealed_zero") {
                    continue;
                }
                let sites: &[&Json] = sites_map
                    .get(&(mod_.to_lowercase(), key.clone()))
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                if site_vetoes_correction(sites, derived) {
                    continue;
                }
                let how = if twin_or_analyzer_agrees(
                    results, &mod_, &key, derived, ghidra_argc, retdec_argc,
                ) {
                    "twin-or-analyzer"
                } else if qemu_pass_argc
                    .and_then(|q| q.get(&(mod_.to_lowercase(), key.clone())).copied())
                    == Some(derived)
                {
                    "qemu-pass"
                } else {
                    continue;
                };
                let (ret, types, _argc) = parse_prototype(
                    fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
                );
                let mut new_types: BTreeMap<i64, String> = BTreeMap::new();
                for i in 0..derived {
                    new_types.insert(
                        i,
                        types
                            .get(i as usize)
                            .cloned()
                            .unwrap_or_else(|| "DWORD".to_string()),
                    );
                }
                let old_proto = entry.get("prototype").cloned().unwrap_or(Json::Null);
                let new_proto = build_inferred_prototype(
                    &key,
                    Some(derived),
                    &new_types,
                    ret.as_deref().unwrap_or("None"),
                );
                if Json::str(&new_proto) == old_proto {
                    continue;
                }
                let mut new_entry = entry.clone();
                let mut evidence = evidence_of(&new_entry);
                if !evidence
                    .iter()
                    .any(|t| t == "layers:internal-callee:argc-correct-medium")
                {
                    evidence.push("layers:internal-callee:argc-correct-medium".to_string());
                }
                changes.push(obj(vec![
                    ("module", Json::str(&mod_)),
                    ("export", Json::str(&key)),
                    ("old_prototype", old_proto),
                    ("new_prototype", Json::str(&new_proto)),
                    ("old_tier", Json::str("medium")),
                    ("new_tier", Json::str("medium")),
                    (
                        "tags_added",
                        Json::Arr(vec![Json::str(
                            "layers:internal-callee:argc-correct-medium",
                        )]),
                    ),
                    ("filed_argc", Json::int(filed)),
                    ("derived_argc", Json::int(derived)),
                    ("callee_argc", Json::int(callee_argc)),
                    ("corroboration", Json::str(how)),
                ]));
                new_entry.set("prototype", Json::str(&new_proto));
                new_entry.set("sig_source", Json::str("inferred"));
                set_evidence(&mut new_entry, evidence);
                set_entry(results, &mod_, &key, new_entry);
            }
        }
    }
    changes
}

fn first_pair_regs(own: &Json, field: &str) -> BTreeSet<i64> {
    // (own.get(field) or [[None, []]])[0][1]
    let rows = farr(own, field);
    if rows.is_empty() {
        return BTreeSet::new();
    }
    rows[0]
        .as_arr()
        .and_then(|a| a.get(1))
        .and_then(|v| v.as_arr())
        .map(|regs| regs.iter().filter_map(|r| r.as_i64()).collect())
        .unwrap_or_default()
}

pub fn apply_jumpthrough_forwarding(
    results: &mut Json,
    analyses: &[Json],
    measured_argc: Option<&MeasuredArgc>,
    veto: &VetoSet,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut ordinal_keys: HashMap<String, HashMap<i64, String>> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        let mut by_ord = HashMap::new();
        for e in farr(a, "exports") {
            if !matches!(e.get("forwarder"), None | Some(Json::Null)) {
                continue;
            }
            if let (Some(k), Some(o)) = (fs(e, "key"), fi(e, "ordinal")) {
                by_ord.insert(o, k.to_string());
            }
        }
        ordinal_keys.insert(mod_, by_ord);
    }
    let mut changes = Vec::new();
    for (mod_, keys) in sorted_mods_keys(results) {
        for key in keys {
            if veto.contains(&(mod_.to_lowercase(), key.clone())) {
                continue;
            }
            let entry = match entry_of(results, &mod_, &key) {
                Some(e) => e,
                None => continue,
            };
            if fs(&entry, "sig_confidence") != Some("none") {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            if blocked(&entry) {
                continue;
            }
            let own = match owncode
                .get(&(mod_.to_lowercase(), key.clone()))
                .copied()
                .filter(|o| o.truthy())
            {
                Some(o) => o.clone(),
                None => continue,
            };
            if !fb(&own, "is_stub") {
                continue;
            }
            if own.get("argc_stack").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            if own.get("arg_deref").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            let calls = farr(&own, "call_live");
            if calls.len() != 1 {
                continue;
            }
            let targets = farr(&own, "jumpthrough_targets");
            if targets.len() != 1 {
                continue;
            }
            let tgt = match targets[0].as_arr() {
                Some(a) if a.len() >= 3 => a.clone(),
                _ => continue,
            };
            let call0 = match calls[0].as_arr() {
                Some(a) if a.len() >= 2 => a.clone(),
                _ => continue,
            };
            if call0[0] != tgt[0] {
                continue;
            }
            let tgt_mod = tgt[1].as_str().unwrap_or("").to_lowercase();
            let tgt_key_raw = tgt[2].clone();
            let tgt_key_resolved: String = match tgt_key_raw.as_str() {
                Some(s) if s.starts_with("Ordinal_") => {
                    let ord: i64 = match s["Ordinal_".len()..].parse() {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    match ordinal_keys.get(&tgt_mod).and_then(|m| m.get(&ord)) {
                        Some(k) => k.clone(),
                        None => continue,
                    }
                }
                Some(s) => s.to_string(),
                None => continue,
            };
            let tgt_entry = match results
                .get(&tgt_mod)
                .and_then(|m| m.get(&tgt_key_resolved))
                .cloned()
            {
                Some(t) => t,
                None => continue,
            };
            if !matches!(
                fs(&tgt_entry, "sig_confidence"),
                Some("medium") | Some("high")
            ) {
                continue;
            }
            let tgt_argc = match parse_filed_argc(&tgt_entry) {
                Some(a) if (1..=4).contains(&a) => a,
                _ => continue,
            };
            let live: BTreeSet<i64> = call0[1]
                .as_arr()
                .map(|r| r.iter().filter_map(|v| v.as_i64()).collect())
                .unwrap_or_default();
            let consts = first_pair_regs(&own, "call_const_regs");
            let synth = first_pair_regs(&own, "call_synth_addr_regs");
            let stores = farr(&own, "call_stack_stores");
            let stores_nonempty = !stores.is_empty()
                && stores[0]
                    .as_arr()
                    .and_then(|a| a.get(1))
                    .map(|v| v.truthy())
                    .unwrap_or(false);
            if stores_nonempty {
                continue;
            }
            let supplied: BTreeSet<i64> =
                live.iter().chain(consts.iter()).chain(synth.iter()).copied().collect();
            if !(0..tgt_argc).all(|r| supplied.contains(&r)) {
                continue;
            }
            let forwarded: Vec<i64> =
                (0..tgt_argc).filter(|r| live.contains(r)).collect();
            if forwarded.is_empty() {
                continue;
            }
            if forwarded != (0..forwarded.len() as i64).collect::<Vec<_>>() {
                continue;
            }
            let derived = forwarded.len() as i64;
            if let Some(m) = measured_of(measured_argc, &mod_, &key) {
                if m > derived {
                    continue;
                }
            }
            let (_r, tgt_types, _a) = parse_prototype(
                fs(&tgt_entry, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            if (tgt_types.len() as i64) < derived {
                continue;
            }
            let (ret, _t, _f) = parse_prototype(
                fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            let args: Vec<String> = (0..derived)
                .map(|i| format!("{} a{}", tgt_types[i as usize], i))
                .collect();
            let new_proto = format!(
                "{} {}({});",
                ret.as_deref().unwrap_or("DWORD"),
                key,
                args.join(", ")
            );
            let mut new_entry = entry.clone();
            new_entry.set("prototype", Json::str(&new_proto));
            new_entry.set("sig_confidence", Json::str("medium"));
            let mut evidence = evidence_of(&new_entry);
            if !evidence
                .iter()
                .any(|t| t == "layers:internal-callee:jumpthrough-forward")
            {
                evidence.push("layers:internal-callee:jumpthrough-forward".to_string());
            }
            set_evidence(&mut new_entry, evidence);
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("from", Json::str("void()")),
                ("to", Json::str(&new_proto)),
                ("target", Json::str(&format!("{tgt_mod}:{tgt_key_resolved}"))),
                ("target_argc", Json::int(tgt_argc)),
                (
                    "forwarded",
                    Json::Arr(forwarded.iter().map(|v| Json::int(*v)).collect()),
                ),
                ("rule", Json::str("jumpthrough-forward")),
            ]));
            set_entry(results, &mod_, &key, new_entry);
        }
    }
    changes
}
