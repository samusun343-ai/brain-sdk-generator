//! Twin / round-10 / round-11 layers: Rust port of
//! `extract/round10_correctness.py` (M1 cap, deref guard,
//! effective owncode argc), `extract/round11_twin.py`,
//! `layers/twin_owncode_agreement.py`,
//! `layers/twin_type_transfer.py`,
//! `layers/twin_jumpthrough_adjudication.py` and
//! `layers/twin_ceiling.py`.

use crate::infer::{
    evidence_of, farr, fb, fi, fs, is_mangled_data_export, obj, resolve_ordinal_key,
    set_evidence, sorted_keys, stream_entry_verb,
};
use crate::layers_agree::owncode_map;
use crate::model::{parse_prototype, Json};
use std::collections::{BTreeSet, HashMap, HashSet};

const BLOCK_TAGS: &[&str] = &[
    "ghidra:disagree",
    "sealed-vs-sites-conflict",
    "stub-shaped-caps",
    "round10:held",
    "round11:held",
    "dispute",
    "conflict",
];

fn blocked_tags(evidence: &[String]) -> bool {
    evidence
        .iter()
        .any(|t| BLOCK_TAGS.iter().any(|b| t.contains(b)))
}

pub fn effective_owncode_argc(own: Option<&Json>) -> Option<i64> {
    let own = own.filter(|o| o.truthy())?;
    if fb(own, "is_stub") || fb(own, "is_thunk") || fb(own, "is_tailcall_alias") {
        return None;
    }
    if fb(own, "sealed_zero") {
        return None;
    }
    if !farr(own, "jumpthrough_call_live").is_empty() {
        return None;
    }
    let argc = fi(own, "argc");
    if argc.is_none() {
        if let Some(a) = fi(own, "alias_argc") {
            return Some(a);
        }
        return None;
    }
    let argc = argc.unwrap();
    let fwd: Vec<i64> = farr(own, "passthrough_forwarded")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    if !fwd.is_empty() {
        return Some(argc.max(fwd.iter().max().unwrap() + 1));
    }
    Some(argc)
}

fn is_variadic(key: &str, prototype: &str) -> bool {
    if prototype.contains("...") {
        return true;
    }
    let low = key.to_lowercase();
    ["printf", "scanf", "snprintf", "wsprintf"]
        .iter()
        .any(|p| low.contains(p))
}

fn build_prototype_r10(name: &str, ret: &str, types: &[String]) -> String {
    let head = if ret.ends_with('*') {
        format!("{ret}{name}")
    } else {
        format!("{ret} {name}")
    };
    if types.is_empty() {
        return format!("{head}(void);");
    }
    let args: Vec<String> = types
        .iter()
        .enumerate()
        .map(|(i, t)| format!("{t} a{i}"))
        .collect();
    format!("{head}({});", args.join(", "))
}

// ---------------------------------------------------------------------------
// round10: M1 cap + deref guard
// ---------------------------------------------------------------------------

const M1_SUPPORT_PREFIXES: &[&str] = &[
    "callsites:",
    "layers:",
    "proto-correct:",
    "transfer-read:",
    "joint:",
    "qemu",
    "twin",
    "round8:p8",
    "wrapper-forward",
    "v5:source:",
    "forwarder:",
];

pub fn apply_m1_cap(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            if !matches!(fs(&entry, "sig_confidence"), Some("high") | Some("medium")) {
                continue;
            }
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            let proto = fs(&entry, "prototype").unwrap_or("").trim_end_matches(';');
            let (ret, types, argc) = parse_prototype(proto);
            let argc = match argc {
                Some(a) if a > 0 => a as i64,
                _ => continue,
            };
            if is_variadic(&key, proto) {
                continue;
            }
            let evidence = evidence_of(&entry);
            if evidence.iter().any(|t| {
                t.contains("forwarder") || t.contains("thunk") || t.contains("tailcall-alias")
            }) {
                continue;
            }
            if stream_entry_verb(&key).is_some() {
                continue;
            }
            if evidence
                .iter()
                .any(|t| M1_SUPPORT_PREFIXES.iter().any(|p| t.starts_with(p)))
            {
                continue;
            }
            let eff = effective_owncode_argc(
                owncode.get(&(mod_.to_lowercase(), key.clone())).copied(),
            );
            let eff = match eff {
                Some(e) if e < argc => e,
                _ => continue,
            };
            let new_types: Vec<String> = types.iter().take(eff as usize).cloned().collect();
            let new_proto =
                build_prototype_r10(&key, ret.as_deref().unwrap_or("DWORD"), &new_types);
            let tag = "round10:m1-cap";
            let mut ev = evidence.clone();
            if !ev.iter().any(|t| t == tag) {
                ev.push(tag.to_string());
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("m1-cap")),
                (
                    "old_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "new_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                ("effective_owncode_argc", Json::int(eff)),
            ]));
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                e.set("prototype", Json::str(&new_proto));
                set_evidence(e, ev);
            }
        }
    }
    changes
}

fn deref_positions(own: Option<&Json>) -> BTreeSet<i64> {
    let mut out = BTreeSet::new();
    let own = match own.filter(|o| o.truthy()) {
        Some(o) => o,
        None => return out,
    };
    let alias_used = fi(own, "argc").is_none() && fi(own, "alias_argc").is_some();
    let (deref_key, stack_key) = if alias_used {
        ("alias_arg_deref", "alias_stack_ptr")
    } else {
        ("arg_deref", "stack_ptr")
    };
    for p in farr(own, deref_key) {
        if let Some(v) = p.as_i64() {
            out.insert(v);
        }
    }
    for slot in farr(own, stack_key) {
        if let Some(v) = slot.as_i64() {
            out.insert(4 + v);
        }
    }
    out
}

pub fn apply_deref_guard(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            let proto = fs(&entry, "prototype").unwrap_or("").trim_end_matches(';');
            let (ret, types, argc) = parse_prototype(proto);
            if argc.map(|a| a == 0).unwrap_or(true) || types.is_empty() {
                continue;
            }
            let evidence = evidence_of(&entry);
            if evidence.iter().any(|t| t == "callsites:const1-refutes-ptr") {
                continue;
            }
            let positions =
                deref_positions(owncode.get(&(mod_.to_lowercase(), key.clone())).copied());
            if positions.is_empty() {
                continue;
            }
            let fixed: Vec<i64> = positions
                .iter()
                .copied()
                .filter(|p| *p >= 0 && (*p as usize) < types.len() && types[*p as usize] == "DWORD")
                .collect();
            if fixed.is_empty() {
                continue;
            }
            let mut new_types = types.clone();
            for p in &fixed {
                new_types[*p as usize] = "LPVOID".to_string();
            }
            let new_proto =
                build_prototype_r10(&key, ret.as_deref().unwrap_or("DWORD"), &new_types);
            let tag = "round10:deref-guard";
            let mut ev = evidence.clone();
            if !ev.iter().any(|t| t == tag) {
                ev.push(tag.to_string());
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("deref-guard")),
                (
                    "old_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "new_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "positions",
                    Json::Arr(fixed.iter().map(|p| Json::int(*p)).collect()),
                ),
            ]));
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                e.set("prototype", Json::str(&new_proto));
                set_evidence(e, ev);
            }
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// shared twin helpers
// ---------------------------------------------------------------------------

pub fn build_site_argcs(analyses: &[Json]) -> HashMap<(String, String), Vec<i64>> {
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((module.clone(), ord), e);
            }
        }
    }
    let mut site_argcs: HashMap<(String, String), Vec<i64>> = HashMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            if dll.is_empty() {
                continue;
            }
            let key = resolve_ordinal_key(&dll, fs(cs, "target_key").unwrap_or(""), &by_dll_ord);
            if let Some(argc) = fi(cs, "argc") {
                site_argcs.entry((dll, key)).or_default().push(argc);
            }
        }
    }
    site_argcs
}

fn forwarder_keys(analyses: &[Json], lower_module: bool) -> HashSet<(String, String)> {
    let mut out = HashSet::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("");
        let module = if lower_module {
            module.to_lowercase()
        } else {
            module.to_string()
        };
        for e in farr(a, "exports") {
            if e.get("forwarder").map(|v| !matches!(v, Json::Null)).unwrap_or(false) {
                if let Some(k) = fs(e, "key") {
                    out.insert((module.clone(), k.to_string()));
                }
            }
        }
    }
    out
}

fn pre_tiers(results: &Json) -> HashMap<(String, String), Option<String>> {
    let mut out = HashMap::new();
    for (mod_, mod_out) in results.fields() {
        for (key, entry) in mod_out.fields() {
            out.insert(
                (mod_.clone(), key.clone()),
                fs(entry, "sig_confidence").map(|s| s.to_string()),
            );
        }
    }
    out
}

fn promote_twin(results: &mut Json, mod_: &str, key: &str, tags: &[String]) {
    if let Some(e) = results.get_mut(mod_).and_then(|m| m.get_mut(key)) {
        let mut ev = evidence_of(e);
        for tag in tags {
            if !ev.contains(tag) {
                ev.push(tag.clone());
            }
        }
        e.set("sig_confidence", Json::str("medium"));
        e.set("sig_source", Json::str("inferred"));
        set_evidence(e, ev);
    }
}

// ---------------------------------------------------------------------------
// round11 twin agreement
// ---------------------------------------------------------------------------

pub(crate) type Fingerprint = (
    Option<i64>,
    Vec<i64>,
    Option<Json>,
    Option<Json>,
    Option<Json>,
    bool,
    bool,
    bool,
);

pub(crate) fn twin_fingerprint(own: Option<&Json>) -> Option<Fingerprint> {
    let own = own.filter(|o| o.truthy())?;
    Some((
        effective_owncode_argc(Some(own)),
        farr(own, "arg_deref")
            .iter()
            .filter_map(|v| v.as_i64())
            .collect(),
        own.get("returns_value").cloned(),
        own.get("returns_ptr").cloned(),
        own.get("returns_boolish").cloned(),
        fb(own, "is_stub"),
        fb(own, "is_thunk"),
        fb(own, "is_tailcall_alias"),
    ))
}

fn is_wrapper(own: Option<&Json>) -> bool {
    own.map(|o| fb(o, "is_stub") || fb(o, "is_thunk") || fb(o, "is_tailcall_alias"))
        .unwrap_or(false)
}

fn is_pure_dispatch(own: Option<&Json>) -> bool {
    let own = match own.filter(|o| o.truthy()) {
        Some(o) => o,
        None => return false,
    };
    if fb(own, "sealed_zero") {
        return false;
    }
    if !farr(own, "call_targets").is_empty() {
        return false;
    }
    if is_wrapper(Some(own)) {
        return true;
    }
    !farr(own, "indirect_call_live").is_empty()
}

fn relaxed_fingerprint(own: Option<&Json>) -> Option<(Option<i64>, Vec<i64>)> {
    let own = own.filter(|o| o.truthy())?;
    Some((
        effective_owncode_argc(Some(own)),
        farr(own, "arg_deref")
            .iter()
            .filter_map(|v| v.as_i64())
            .collect(),
    ))
}

pub fn apply_twin_agreement_promotion(
    results: &mut Json,
    analyses: &[Json],
) -> (Vec<Json>, Vec<Json>) {
    let owncode = owncode_map(analyses);
    let site_argcs = build_site_argcs(analyses);
    let forwarders = forwarder_keys(analyses, false);
    let anchor_tier = pre_tiers(results);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for mod_ in sorted_keys(results) {
        if mod_.starts_with("k.") {
            continue;
        }
        let twin_mod = format!("k.{mod_}");
        if results.get(&twin_mod).is_none() {
            continue;
        }
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            for (tmod, amod) in [(mod_.clone(), twin_mod.clone()), (twin_mod.clone(), mod_.clone())]
            {
                let target = results
                    .get(&tmod)
                    .and_then(|m| m.get(&key))
                    .cloned();
                let anchor = results
                    .get(&amod)
                    .and_then(|m| m.get(&key))
                    .cloned();
                let (target, anchor) = match (target, anchor) {
                    (Some(t), Some(a)) => (t, a),
                    _ => continue,
                };
                if !matches!(fs(&target, "sig_confidence"), Some("low") | Some("none")) {
                    continue;
                }
                let at = anchor_tier
                    .get(&(amod.clone(), key.clone()))
                    .cloned()
                    .flatten();
                if !matches!(at.as_deref(), Some("medium") | Some("high")) {
                    continue;
                }
                if fs(&target, "prototype").unwrap_or("")
                    != fs(&anchor, "prototype").unwrap_or("")
                {
                    continue;
                }
                if forwarders.contains(&(tmod.clone(), key.clone())) {
                    held.push(obj(vec![
                        ("module", Json::str(&tmod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("forwarder")),
                    ]));
                    continue;
                }
                let ev = evidence_of(&target);
                if blocked_tags(&ev) {
                    held.push(obj(vec![
                        ("module", Json::str(&tmod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("blocked-tag")),
                    ]));
                    continue;
                }
                let own_t = owncode.get(&(tmod.to_lowercase(), key.clone())).copied();
                let own_a = owncode.get(&(amod.to_lowercase(), key.clone())).copied();
                let (fp_t, fp_a) = (twin_fingerprint(own_t), twin_fingerprint(own_a));
                if fp_t.is_none() || fp_a.is_none() {
                    held.push(obj(vec![
                        ("module", Json::str(&tmod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("no-owncode")),
                    ]));
                    continue;
                }
                let mut normalised = false;
                if fp_t != fp_a {
                    if is_pure_dispatch(own_t)
                        && is_pure_dispatch(own_a)
                        && relaxed_fingerprint(own_t) == relaxed_fingerprint(own_a)
                    {
                        normalised = true;
                    } else {
                        held.push(obj(vec![
                            ("module", Json::str(&tmod)),
                            ("export", Json::str(&key)),
                            ("reason", Json::str("fingerprint-differs")),
                        ]));
                        continue;
                    }
                }
                if is_wrapper(own_t) || is_wrapper(own_a) {
                    let ct = own_t.map(|o| !farr(o, "call_targets").is_empty()).unwrap_or(false);
                    let ca = own_a.map(|o| !farr(o, "call_targets").is_empty()).unwrap_or(false);
                    if ct || ca {
                        held.push(obj(vec![
                            ("module", Json::str(&tmod)),
                            ("export", Json::str(&key)),
                            ("reason", Json::str("wrapper-direct-call")),
                        ]));
                        continue;
                    }
                }
                let proto = fs(&target, "prototype").unwrap_or("");
                let (_ret, _types, n) = parse_prototype(proto.trim_end_matches(';'));
                let n = match n {
                    Some(n) => n as i64,
                    None => {
                        held.push(obj(vec![
                            ("module", Json::str(&tmod)),
                            ("export", Json::str(&key)),
                            ("reason", Json::str("unparsable-prototype")),
                        ]));
                        continue;
                    }
                };
                let mut sites: Vec<i64> = Vec::new();
                for m2 in [tmod.to_lowercase(), amod.to_lowercase()] {
                    if let Some(v) = site_argcs.get(&(m2, key.clone())) {
                        sites.extend(v.iter().copied());
                    }
                }
                let agree = sites.iter().filter(|a| **a == n).count();
                let contra = sites.iter().filter(|a| **a > n).count();
                if contra > 0 && contra >= agree {
                    held.push(obj(vec![
                        ("module", Json::str(&tmod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("caller-veto")),
                    ]));
                    continue;
                }
                let aproto = fs(&anchor, "prototype").unwrap_or("");
                let (t_ret, _tt, _ta) = parse_prototype(aproto.trim_end_matches(';'));
                let own_t_returns = own_t.map(|o| fb(o, "returns_value")).unwrap_or(false);
                let own_t_saw = own_t.map(|o| fb(o, "saw_return")).unwrap_or(false);
                if t_ret.as_deref() == Some("void") && own_t_returns {
                    held.push(obj(vec![
                        ("module", Json::str(&tmod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("return-void-vs-value")),
                    ]));
                    continue;
                }
                if t_ret.is_some()
                    && t_ret.as_deref() != Some("void")
                    && !own_t_returns
                    && own_t_saw
                {
                    held.push(obj(vec![
                        ("module", Json::str(&tmod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("return-nonvoid-vs-no-retval")),
                    ]));
                    continue;
                }
                let mut tags = vec![
                    "v5:source:round11:twin-agreement".to_string(),
                    "twin-agreement:anchored".to_string(),
                ];
                if normalised {
                    tags.push("twin-agreement:dispatch-normalised".to_string());
                }
                changes.push(obj(vec![
                    ("module", Json::str(&tmod)),
                    ("export", Json::str(&key)),
                    (
                        "old_prototype",
                        target.get("prototype").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "new_prototype",
                        target.get("prototype").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "old_tier",
                        target.get("sig_confidence").cloned().unwrap_or(Json::Null),
                    ),
                    ("new_tier", Json::str("medium")),
                    (
                        "tags_added",
                        Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                    ),
                    ("anchor", Json::str(&format!("{amod}:{key}"))),
                ]));
                promote_twin(results, &tmod, &key, &tags);
                break;
            }
        }
    }
    (changes, held)
}

// ---------------------------------------------------------------------------
// twin owncode agreement
// ---------------------------------------------------------------------------

pub fn apply_twin_owncode_agreement_rule(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let site_argcs = build_site_argcs(analyses);
    let forwarders = forwarder_keys(analyses, false);
    let pre_tier = pre_tiers(results);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        if mod_.starts_with("k.") {
            continue;
        }
        let twin_mod = format!("k.{mod_}");
        if results.get(&twin_mod).is_none() {
            continue;
        }
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let target = results.get(&mod_).and_then(|m| m.get(&key)).cloned();
            let anchor = results.get(&twin_mod).and_then(|m| m.get(&key)).cloned();
            let (target, anchor) = match (target, anchor) {
                (Some(t), Some(a)) => (t, a),
                _ => continue,
            };
            let tier_of = |m: &str| {
                pre_tier
                    .get(&(m.to_string(), key.clone()))
                    .cloned()
                    .flatten()
            };
            if !matches!(tier_of(&mod_).as_deref(), Some("low") | Some("none")) {
                continue;
            }
            if !matches!(tier_of(&twin_mod).as_deref(), Some("low") | Some("none")) {
                continue;
            }
            let proto = fs(&target, "prototype").unwrap_or("").to_string();
            if proto != fs(&anchor, "prototype").unwrap_or("") {
                continue;
            }
            let (ret, _types, n) = parse_prototype(proto.trim_end_matches(';'));
            let n = match n {
                Some(n) if n >= 1 => n as i64,
                _ => continue,
            };
            if fs(&target, "export_kind") == Some("data")
                || fs(&anchor, "export_kind") == Some("data")
                || is_mangled_data_export(Some(&key))
            {
                continue;
            }
            let own_a = owncode.get(&(mod_.to_lowercase(), key.clone())).copied();
            let own_b = owncode.get(&(twin_mod.to_lowercase(), key.clone())).copied();
            let (eff_a, eff_b) = (
                effective_owncode_argc(own_a),
                effective_owncode_argc(own_b),
            );
            if eff_a != Some(n) || eff_b != Some(n) {
                continue;
            }
            let fwd = |o: Option<&Json>| {
                o.map(|o| !farr(o, "passthrough_forwarded").is_empty())
                    .unwrap_or(false)
            };
            if fwd(own_a) || fwd(own_b) {
                continue;
            }
            let mut sites: Vec<i64> = Vec::new();
            for m2 in [mod_.to_lowercase(), twin_mod.to_lowercase()] {
                if let Some(v) = site_argcs.get(&(m2, key.clone())) {
                    sites.extend(v.iter().copied());
                }
            }
            let agree = sites.iter().filter(|a| **a == n).count();
            let contra = sites.iter().filter(|a| **a > n).count();
            if contra > 0 && contra >= agree {
                continue;
            }
            for (tmod, own_t) in [(mod_.clone(), own_a), (twin_mod.clone(), own_b)] {
                let entry = match results.get(&tmod).and_then(|m| m.get(&key)).cloned() {
                    Some(e) => e,
                    None => continue,
                };
                if forwarders.contains(&(tmod.clone(), key.clone())) {
                    continue;
                }
                let ev = evidence_of(&entry);
                if blocked_tags(&ev) {
                    continue;
                }
                let returns = own_t.map(|o| fb(o, "returns_value")).unwrap_or(false);
                let saw = own_t.map(|o| fb(o, "saw_return")).unwrap_or(false);
                if ret.as_deref() == Some("void") && returns {
                    continue;
                }
                if ret.is_some() && ret.as_deref() != Some("void") && !returns && saw {
                    continue;
                }
                let tags = vec!["round22:twin-owncode-agree".to_string()];
                changes.push(obj(vec![
                    ("module", Json::str(&tmod)),
                    ("export", Json::str(&key)),
                    (
                        "old_prototype",
                        entry.get("prototype").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "new_prototype",
                        entry.get("prototype").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "old_tier",
                        entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                    ),
                    ("new_tier", Json::str("medium")),
                    (
                        "tags_added",
                        Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                    ),
                    ("agreed_argc", Json::int(n)),
                    ("mechanism", Json::str("twin-owncode-agreement")),
                ]));
                promote_twin(results, &tmod, &key, &tags);
            }
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// twin type transfer
// ---------------------------------------------------------------------------

const POINTER_TYPES: &[&str] = &["LPVOID", "LPWSTR", "LPSTR"];

fn twin_agree_count(evidence: &[String]) -> i64 {
    let mut best = 0i64;
    for t in evidence {
        if let Some(rest) = t.strip_prefix("callsites:") {
            if let Some(num) = rest.strip_suffix("-agree") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    best = best.max(num.parse().unwrap_or(0));
                }
            }
        }
    }
    best
}

fn has_split(evidence: &[String]) -> bool {
    evidence.iter().any(|t| {
        t.strip_prefix("callsites:")
            .and_then(|r| r.strip_suffix("-split"))
            .map(|num| !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
    })
}

fn build_sites<'a>(analyses: &'a [Json]) -> HashMap<(String, String), Vec<&'a Json>> {
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((module.clone(), ord), e);
            }
        }
    }
    let mut sites: HashMap<(String, String), Vec<&Json>> = HashMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            if dll.is_empty() {
                continue;
            }
            let key = resolve_ordinal_key(&dll, fs(cs, "target_key").unwrap_or(""), &by_dll_ord);
            sites.entry((dll, key)).or_default().push(cs);
        }
    }
    sites
}

fn site_contradicts(sites: &[&Json], pos: usize, adopted_type: &str) -> bool {
    let pos_s = pos.to_string();
    for s in sites {
        let strong = s.get("arg_strong").and_then(|m| m.get(&pos_s));
        let strong_list: Vec<String> = match strong {
            Some(Json::Arr(items)) => items
                .iter()
                .filter_map(|v| v.as_str().map(|x| x.to_string()))
                .collect(),
            Some(Json::Str(v)) => vec![v.clone()],
            _ => Vec::new(),
        };
        for h in &strong_list {
            if !POINTER_TYPES.contains(&h.as_str()) && h != adopted_type {
                return true;
            }
        }
        let votes = s.get("arg_types").and_then(|m| m.get(&pos_s));
        let consts = s.get("arg_consts").and_then(|m| m.get(&pos_s));
        let const_keys: BTreeSet<&str> = consts
            .map(|c| c.fields().iter().map(|(k, _)| k.as_str()).collect())
            .unwrap_or_default();
        if let Some(votes) = votes {
            for (t, _) in votes.fields() {
                if t == adopted_type || t == "fwd" {
                    continue;
                }
                if const_keys.len() == 1 && const_keys.contains("const:0") {
                    continue;
                }
                return true;
            }
        }
    }
    false
}

fn replace_types(proto: &str, new_types: &[String]) -> Option<String> {
    // ^\s*(\S+)\s+(\S+)\((.*)\)\s*;\s*$ with DOTALL
    let s = proto.trim();
    let s = s.strip_suffix(';')?.trim_end();
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    if close != s.len() - 1 || close < open {
        return None;
    }
    let head = s[..open].trim_end();
    let mut parts = head.splitn(2, |c: char| c.is_whitespace());
    let ret = parts.next()?;
    let name = parts.next()?.trim();
    if ret.is_empty() || name.is_empty() || name.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let inner = s[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return None;
    }
    let args: Vec<&str> = inner.split(',').map(|a| a.trim()).collect();
    if args.len() != new_types.len() {
        return None;
    }
    let mut rebuilt = Vec::new();
    for (old, new_t) in args.iter().zip(new_types.iter()) {
        let parts: Vec<&str> = old.split_whitespace().collect();
        let arg_name = if parts.len() > 1 {
            parts[parts.len() - 1].to_string()
        } else {
            format!("a{}", rebuilt.len())
        };
        rebuilt.push(format!("{new_t} {arg_name}"));
    }
    Some(format!("{ret} {name}({});", rebuilt.join(", ")))
}

pub fn apply_twin_type_transfer_rule(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let sites = build_sites(analyses);
    let forwarders = forwarder_keys(analyses, false);
    let pre_tier = pre_tiers(results);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        if mod_.starts_with("k.") {
            continue;
        }
        let twin_mod = format!("k.{mod_}");
        if results.get(&twin_mod).is_none() {
            continue;
        }
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            for (tmod, amod) in [(mod_.clone(), twin_mod.clone()), (twin_mod.clone(), mod_.clone())]
            {
                let target = results.get(&tmod).and_then(|m| m.get(&key)).cloned();
                let anchor = results.get(&amod).and_then(|m| m.get(&key)).cloned();
                let (target, anchor) = match (target, anchor) {
                    (Some(t), Some(a)) => (t, a),
                    _ => continue,
                };
                let tier_of = |m: &str| {
                    pre_tier
                        .get(&(m.to_string(), key.clone()))
                        .cloned()
                        .flatten()
                };
                if !matches!(tier_of(&tmod).as_deref(), Some("low") | Some("none")) {
                    continue;
                }
                if tier_of(&amod).as_deref() != Some("high") {
                    continue;
                }
                if forwarders.contains(&(tmod.clone(), key.clone())) {
                    continue;
                }
                if fs(&target, "export_kind") == Some("data")
                    || fs(&anchor, "export_kind") == Some("data")
                    || is_mangled_data_export(Some(&key))
                {
                    continue;
                }
                let t_ev = evidence_of(&target);
                let a_ev = evidence_of(&anchor);
                if blocked_tags(&t_ev) || blocked_tags(&a_ev) {
                    continue;
                }
                let t_proto = fs(&target, "prototype").unwrap_or("").to_string();
                let a_proto = fs(&anchor, "prototype").unwrap_or("").to_string();
                if t_proto == a_proto {
                    continue;
                }
                let (t_ret, t_types, t_argc) =
                    parse_prototype(t_proto.trim_end_matches(';'));
                let (a_ret, a_types, a_argc) =
                    parse_prototype(a_proto.trim_end_matches(';'));
                let (t_argc, a_argc) = match (t_argc, a_argc) {
                    (Some(t), Some(a)) if t == a => (t, a),
                    _ => continue,
                };
                if t_argc < 1 || t_ret != a_ret {
                    continue;
                }
                if t_types.len() != t_argc || a_types.len() != a_argc {
                    continue;
                }
                if t_types == a_types {
                    continue;
                }
                if !a_types
                    .iter()
                    .zip(t_types.iter())
                    .filter(|(a, t)| a != t)
                    .all(|(a, t)| POINTER_TYPES.contains(&a.as_str()) && t == "DWORD")
                {
                    continue;
                }
                if twin_agree_count(&a_ev) < 10 {
                    continue;
                }
                if has_split(&a_ev) {
                    continue;
                }
                let own_a = owncode.get(&(amod.to_lowercase(), key.clone())).copied();
                if !own_a.map(|o| fb(o, "is_thunk")).unwrap_or(false) {
                    continue;
                }
                if own_a.and_then(|o| fs(o, "thunk_kind")) != Some("kernel") {
                    continue;
                }
                let own_t = owncode.get(&(tmod.to_lowercase(), key.clone())).copied();
                if !own_t.map(|o| fb(o, "is_stub")).unwrap_or(false) {
                    continue;
                }
                if own_t.map(|o| !farr(o, "arg_deref").is_empty()).unwrap_or(false) {
                    continue;
                }
                if t_ev
                    .iter()
                    .any(|t| t == "owncode:deref-ptr" || t == "owncode:transfer-deref")
                {
                    continue;
                }
                let t_sites = sites
                    .get(&(tmod.to_lowercase(), key.clone()))
                    .cloned()
                    .unwrap_or_default();
                let mut blocked = false;
                for (pos, (a_t, t_t)) in a_types.iter().zip(t_types.iter()).enumerate() {
                    if a_t == t_t {
                        continue;
                    }
                    if site_contradicts(&t_sites, pos, a_t) {
                        blocked = true;
                        break;
                    }
                }
                if blocked {
                    continue;
                }
                let new_proto = match replace_types(&t_proto, &a_types) {
                    Some(p) => p,
                    None => continue,
                };
                let tags = vec!["round22:twin-type-transfer".to_string()];
                changes.push(obj(vec![
                    ("module", Json::str(&tmod)),
                    ("export", Json::str(&key)),
                    ("old_prototype", Json::str(&t_proto)),
                    ("new_prototype", Json::str(&new_proto)),
                    (
                        "old_tier",
                        target.get("sig_confidence").cloned().unwrap_or(Json::Null),
                    ),
                    ("new_tier", Json::str("medium")),
                    (
                        "tags_added",
                        Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                    ),
                    ("agreed_argc", Json::int(t_argc as i64)),
                    ("anchor", Json::str(&format!("{amod}:{key}"))),
                    ("mechanism", Json::str("twin-type-transfer")),
                ]));
                if let Some(e) = results.get_mut(&tmod).and_then(|m| m.get_mut(&key)) {
                    e.set("prototype", Json::str(&new_proto));
                }
                promote_twin(results, &tmod, &key, &tags);
            }
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// twin jumpthrough adjudication
// ---------------------------------------------------------------------------

fn regcount(own: &Json) -> i64 {
    if let Some(v) = fi(own, "argc_reg") {
        return v;
    }
    if fi(own, "argc_stack").map(|v| v != 0).unwrap_or(false) {
        4
    } else {
        0
    }
}

fn restacked_stack_idxs(own: &Json, tgt_va: Option<i64>) -> Option<BTreeSet<i64>> {
    for pair in farr(own, "call_stack_stores") {
        let arr = pair.as_arr()?;
        if arr.len() < 2 {
            continue;
        }
        let tgt = arr[0].as_i64();
        if tgt == tgt_va {
            let mut out = BTreeSet::new();
            if let Some(stores) = arr[1].as_arr() {
                for st in stores {
                    if let Some(sa) = st.as_arr() {
                        if sa.len() >= 3 && sa[1].as_str() == Some("stack") {
                            if let Some(idx) = sa[2].as_i64() {
                                out.insert(idx);
                            }
                        }
                    }
                }
            }
            return Some(out);
        }
    }
    None
}

fn detail_reason(reason: &str) -> Vec<Json> {
    vec![obj(vec![("reason", Json::str(reason))])]
}

pub fn adjudicate_jumpthrough_body(
    own: Option<&Json>,
    results_index: &HashMap<(String, String), Json>,
    by_dll_ord: &HashMap<(String, i64), &Json>,
    pair_keys: &HashSet<(String, String)>,
) -> (bool, Vec<Json>) {
    let mut detail: Vec<Json> = Vec::new();
    let own = match own.filter(|o| o.truthy()) {
        Some(o) => o,
        None => return (false, detail_reason("no owncode")),
    };
    if fb(own, "is_stub") || fb(own, "is_thunk") || fb(own, "is_tailcall_alias") {
        return (false, detail_reason("wrapper body"));
    }
    if fb(own, "sealed_zero") {
        return (false, detail_reason("sealed zero"));
    }
    if fi(own, "argc").is_none() {
        return (false, detail_reason("no raw argc"));
    }
    if !farr(own, "passthrough_forwarded").is_empty() {
        return (false, detail_reason("passthrough forwarded"));
    }
    let mut jt_targets: HashMap<i64, (String, String)> = HashMap::new();
    for entry in farr(own, "jumpthrough_targets") {
        if let Some(arr) = entry.as_arr() {
            if arr.len() == 3 {
                if let (Some(va), Some(dll), Some(key)) =
                    (arr[0].as_i64(), arr[1].as_str(), arr[2].as_str())
                {
                    jt_targets.insert(va, (dll.to_string(), key.to_string()));
                }
            }
        }
    }
    let regcount = regcount(own);
    let argc_stack = fi(own, "argc_stack").unwrap_or(0);
    for pair in farr(own, "call_live") {
        let arr = match pair.as_arr() {
            Some(a) if a.len() >= 2 => a,
            _ => continue,
        };
        let tgt_va = arr[0].as_i64();
        let live: Vec<i64> = arr[1]
            .as_arr()
            .map(|r| r.iter().filter_map(|v| v.as_i64()).collect())
            .unwrap_or_default();
        if live.is_empty() {
            continue;
        }
        let live_sorted: Vec<i64> = {
            let mut v = live.clone();
            v.sort();
            v
        };
        let live_json = Json::Arr(live_sorted.iter().map(|v| Json::int(*v)).collect());
        if tgt_va.is_none() {
            if argc_stack < 1 {
                detail.push(obj(vec![
                    ("call", Json::str("indirect")),
                    (
                        "reason",
                        Json::str("no stack argument to prove the register prefix"),
                    ),
                    ("live", live_json),
                ]));
                return (false, detail);
            }
            let live_set: BTreeSet<i64> = live.iter().copied().collect();
            if live_set != BTreeSet::from([0, 1, 2, 3]) {
                detail.push(obj(vec![
                    ("call", Json::str("indirect")),
                    (
                        "reason",
                        Json::str("not all four register arguments forwarded"),
                    ),
                    ("live", live_json),
                ]));
                return (false, detail);
            }
            let idxs = restacked_stack_idxs(own, None);
            let expect: BTreeSet<i64> = (0..argc_stack).collect();
            if idxs.as_ref() != Some(&expect) {
                detail.push(obj(vec![
                    ("call", Json::str("indirect")),
                    (
                        "reason",
                        Json::str("stack arguments not all restacked for the call"),
                    ),
                    (
                        "restacked",
                        idxs.map(|s| {
                            Json::Arr(s.iter().map(|v| Json::int(*v)).collect())
                        })
                        .unwrap_or(Json::Null),
                    ),
                    ("argc_stack", Json::int(argc_stack)),
                ]));
                return (false, detail);
            }
            detail.push(obj(vec![
                ("call", Json::str("indirect")),
                ("via", Json::str("stack-proof")),
                ("argc_stack", Json::int(argc_stack)),
                ("live", live_json),
            ]));
            continue;
        }
        let tgt_va = tgt_va.unwrap();
        let call_s = format!("0x{tgt_va:08X}");
        let (dll, key) = match jt_targets.get(&tgt_va) {
            Some(v) => v.clone(),
            None => {
                detail.push(obj(vec![
                    ("call", Json::str(&call_s)),
                    (
                        "reason",
                        Json::str("direct in-image target, not a resolved import"),
                    ),
                    ("live", live_json),
                ]));
                return (false, detail);
            }
        };
        let tmod = dll.to_lowercase();
        let tkey = resolve_ordinal_key(&tmod, &key, by_dll_ord);
        if pair_keys.contains(&(tmod.clone(), tkey.clone())) {
            detail.push(obj(vec![
                ("call", Json::str(&call_s)),
                ("reason", Json::str("jump target is the twin pair itself")),
                (
                    "target",
                    Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
                ),
            ]));
            return (false, detail);
        }
        let target = match results_index.get(&(tmod.clone(), tkey.clone())) {
            Some(t) => t,
            None => {
                detail.push(obj(vec![
                    ("call", Json::str(&call_s)),
                    (
                        "reason",
                        Json::str("import target not in this run's results"),
                    ),
                    (
                        "target",
                        Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
                    ),
                ]));
                return (false, detail);
            }
        };
        if !matches!(fs(target, "sig_confidence"), Some("medium") | Some("high")) {
            detail.push(obj(vec![
                ("call", Json::str(&call_s)),
                ("reason", Json::str("import target not usable")),
                (
                    "target",
                    Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
                ),
                (
                    "target_tier",
                    target.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
            ]));
            return (false, detail);
        }
        if fs(target, "export_kind") == Some("data") {
            detail.push(obj(vec![
                ("call", Json::str(&call_s)),
                ("reason", Json::str("import target is data")),
                (
                    "target",
                    Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
                ),
            ]));
            return (false, detail);
        }
        let tproto = fs(target, "prototype").unwrap_or("");
        let (_r, _t, n_t) = parse_prototype(tproto.trim_end_matches(';'));
        let n_t = match n_t {
            Some(n) => n as i64,
            None => {
                detail.push(obj(vec![
                    ("call", Json::str(&call_s)),
                    ("reason", Json::str("import target prototype unparsable")),
                    (
                        "target",
                        Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
                    ),
                ]));
                return (false, detail);
            }
        };
        let reg_part = n_t.min(4);
        let consumed_live: Vec<i64> = live.iter().copied().filter(|r| *r < reg_part).collect();
        if consumed_live.iter().any(|r| *r >= regcount) {
            detail.push(obj(vec![
                ("call", Json::str(&call_s)),
                (
                    "reason",
                    Json::str(
                        "import target consumes a live register beyond the body's own register count",
                    ),
                ),
                (
                    "target",
                    Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
                ),
                ("target_argc", Json::int(n_t)),
                ("live", live_json),
                ("regcount", Json::int(regcount)),
            ]));
            return (false, detail);
        }
        if n_t > 4 && argc_stack != 0 {
            detail.push(obj(vec![
                ("call", Json::str(&call_s)),
                (
                    "reason",
                    Json::str(
                        "import target takes stack arguments and the body reads stack arguments",
                    ),
                ),
                (
                    "target",
                    Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
                ),
                ("target_argc", Json::int(n_t)),
                ("argc_stack", Json::int(argc_stack)),
            ]));
            return (false, detail);
        }
        detail.push(obj(vec![
            ("call", Json::str(&call_s)),
            ("via", Json::str("import-consumption-cap")),
            (
                "target",
                Json::Arr(vec![Json::str(&tmod), Json::str(&tkey)]),
            ),
            ("target_argc", Json::int(n_t)),
            (
                "target_tier",
                target.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            ("live", live_json),
            (
                "consumed_live",
                Json::Arr(consumed_live.iter().map(|v| Json::int(*v)).collect()),
            ),
        ]));
    }
    (true, detail)
}

pub fn apply_twin_jumpthrough_adjudication_rule(
    results: &mut Json,
    analyses: &[Json],
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let site_argcs = build_site_argcs(analyses);
    let mut results_index: HashMap<(String, String), Json> = HashMap::new();
    for (mod_, mod_out) in results.fields() {
        for (key, entry) in mod_out.fields() {
            results_index.insert((mod_.to_lowercase(), key.clone()), entry.clone());
        }
    }
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((mod_.clone(), ord), e);
            }
        }
    }
    let forwarders = forwarder_keys(analyses, false);
    let pre_tier = pre_tiers(results);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        if mod_.starts_with("k.") {
            continue;
        }
        let twin_mod = format!("k.{mod_}");
        if results.get(&twin_mod).is_none() {
            continue;
        }
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let target = results.get(&mod_).and_then(|m| m.get(&key)).cloned();
            let anchor = results.get(&twin_mod).and_then(|m| m.get(&key)).cloned();
            let (target, anchor) = match (target, anchor) {
                (Some(t), Some(a)) => (t, a),
                _ => continue,
            };
            let tier_of = |m: &str| {
                pre_tier
                    .get(&(m.to_string(), key.clone()))
                    .cloned()
                    .flatten()
            };
            if !matches!(tier_of(&mod_).as_deref(), Some("low") | Some("none")) {
                continue;
            }
            if !matches!(tier_of(&twin_mod).as_deref(), Some("low") | Some("none")) {
                continue;
            }
            let proto = fs(&target, "prototype").unwrap_or("").to_string();
            if proto != fs(&anchor, "prototype").unwrap_or("") {
                continue;
            }
            let (ret, _types, n) = parse_prototype(proto.trim_end_matches(';'));
            let n = match n {
                Some(n) if n >= 1 => n as i64,
                _ => continue,
            };
            if fs(&target, "export_kind") == Some("data")
                || fs(&anchor, "export_kind") == Some("data")
            {
                continue;
            }
            let own_a = owncode.get(&(mod_.to_lowercase(), key.clone())).copied();
            let own_b = owncode.get(&(twin_mod.to_lowercase(), key.clone())).copied();
            if own_a.and_then(|o| fi(o, "argc")) != Some(n) {
                continue;
            }
            if own_b.and_then(|o| fi(o, "argc")) != Some(n) {
                continue;
            }
            let jt = |o: Option<&Json>| {
                o.map(|o| !farr(o, "jumpthrough_call_live").is_empty())
                    .unwrap_or(false)
            };
            if !jt(own_a) && !jt(own_b) {
                continue;
            }
            let fwd = |o: Option<&Json>| {
                o.map(|o| !farr(o, "passthrough_forwarded").is_empty())
                    .unwrap_or(false)
            };
            if fwd(own_a) || fwd(own_b) {
                continue;
            }
            let mut sites: Vec<i64> = Vec::new();
            for m2 in [mod_.to_lowercase(), twin_mod.to_lowercase()] {
                if let Some(v) = site_argcs.get(&(m2, key.clone())) {
                    sites.extend(v.iter().copied());
                }
            }
            let agree = sites.iter().filter(|a| **a == n).count();
            let contra = sites.iter().filter(|a| **a > n).count();
            if contra > 0 && contra >= agree {
                continue;
            }
            let pair_keys: HashSet<(String, String)> = [
                (mod_.to_lowercase(), key.clone()),
                (twin_mod.to_lowercase(), key.clone()),
            ]
            .into_iter()
            .collect();
            let (ok_a, detail_a) =
                adjudicate_jumpthrough_body(own_a, &results_index, &by_dll_ord, &pair_keys);
            if !ok_a {
                continue;
            }
            let (ok_b, detail_b) =
                adjudicate_jumpthrough_body(own_b, &results_index, &by_dll_ord, &pair_keys);
            if !ok_b {
                continue;
            }
            for (tmod, own_t, detail_t) in [
                (mod_.clone(), own_a, detail_a),
                (twin_mod.clone(), own_b, detail_b),
            ] {
                let entry = match results.get(&tmod).and_then(|m| m.get(&key)).cloned() {
                    Some(e) => e,
                    None => continue,
                };
                if forwarders.contains(&(tmod.clone(), key.clone())) {
                    continue;
                }
                let ev = evidence_of(&entry);
                if blocked_tags(&ev) {
                    continue;
                }
                let returns = own_t.map(|o| fb(o, "returns_value")).unwrap_or(false);
                let saw = own_t.map(|o| fb(o, "saw_return")).unwrap_or(false);
                if ret.as_deref() == Some("void") && returns {
                    continue;
                }
                if ret.is_some() && ret.as_deref() != Some("void") && !returns && saw {
                    continue;
                }
                let tags = vec!["round23:twin-jumpthrough-adjudicated".to_string()];
                changes.push(obj(vec![
                    ("module", Json::str(&tmod)),
                    ("export", Json::str(&key)),
                    (
                        "old_prototype",
                        entry.get("prototype").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "new_prototype",
                        entry.get("prototype").cloned().unwrap_or(Json::Null),
                    ),
                    (
                        "old_tier",
                        entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                    ),
                    ("new_tier", Json::str("medium")),
                    (
                        "tags_added",
                        Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                    ),
                    ("agreed_argc", Json::int(n)),
                    ("mechanism", Json::str("twin-jumpthrough-adjudication")),
                    ("jumpthrough_adjudication", Json::Arr(detail_t)),
                ]));
                promote_twin(results, &tmod, &key, &tags);
            }
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// twin ceiling + mangled data
// ---------------------------------------------------------------------------

fn real_body_effective_argc(own: Option<&Json>) -> Option<i64> {
    let own = own.filter(|o| o.truthy())?;
    if fb(own, "sealed_zero") {
        return None;
    }
    if !farr(own, "jumpthrough_call_live").is_empty() {
        return None;
    }
    let argc = fi(own, "argc");
    if argc.is_none() {
        if let Some(a) = fi(own, "alias_argc") {
            return Some(a);
        }
        return None;
    }
    let argc = argc.unwrap();
    let fwd: Vec<i64> = farr(own, "passthrough_forwarded")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    if !fwd.is_empty() {
        return Some(argc.max(fwd.iter().max().unwrap() + 1));
    }
    Some(argc)
}

pub fn twin_body_effective_argc(own: Option<&Json>) -> Option<i64> {
    let own = own.filter(|o| o.truthy())?;
    if fb(own, "is_tailcall_alias") {
        return fi(own, "alias_argc");
    }
    if fb(own, "is_stub") || fb(own, "is_thunk") {
        let live: Vec<i64> = farr(own, "indirect_call_live")
            .iter()
            .filter_map(|v| v.as_i64())
            .collect();
        if live.is_empty() {
            return None;
        }
        return Some(live.iter().max().unwrap() + 1);
    }
    real_body_effective_argc(Some(own))
}

fn twin_module(mod_lower: &str) -> String {
    if let Some(rest) = mod_lower.strip_prefix("k.") {
        rest.to_string()
    } else {
        format!("k.{mod_lower}")
    }
}

fn twin_body_undecidable(own: Option<&Json>) -> bool {
    let own = match own.filter(|o| o.truthy()) {
        Some(o) => o,
        None => return false,
    };
    if fb(own, "is_tailcall_alias") {
        return fi(own, "alias_argc").is_none();
    }
    if fb(own, "is_stub") || fb(own, "is_thunk") {
        return false;
    }
    real_body_effective_argc(Some(own)).is_none()
}

pub fn apply_twin_body_ceiling(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let forwarders = forwarder_keys(analyses, true);
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            if forwarders.contains(&(mod_.to_lowercase(), key.clone())) {
                continue;
            }
            let proto = fs(&entry, "prototype").unwrap_or("").trim_end_matches(';');
            let (ret, types, argc) = parse_prototype(proto);
            let argc = match argc {
                Some(a) if a > 0 => a as i64,
                _ => continue,
            };
            if is_variadic(&key, proto) {
                continue;
            }
            let evidence = evidence_of(&entry);
            if !evidence.iter().any(|t| t.starts_with("callsites:")) {
                continue;
            }
            let own = owncode.get(&(mod_.to_lowercase(), key.clone())).copied();
            let own = match own.filter(|o| o.truthy()) {
                Some(o) if fb(o, "is_stub") || fb(o, "is_thunk") => o,
                _ => continue,
            };
            if fb(own, "sealed_zero") {
                continue;
            }
            let mut effs: Vec<(String, i64)> = Vec::new();
            if let Some(e) = twin_body_effective_argc(Some(own)) {
                effs.push(("own".to_string(), e));
            }
            let twin_mod = twin_module(&mod_.to_lowercase());
            let twin_own = owncode.get(&(twin_mod.clone(), key.clone())).copied();
            if let Some(twin_own) = twin_own {
                if twin_body_undecidable(Some(twin_own)) {
                    continue;
                }
                if let Some(te) = twin_body_effective_argc(Some(twin_own)) {
                    effs.push((twin_mod.clone(), te));
                }
            }
            if effs.is_empty() {
                continue;
            }
            let values: BTreeSet<i64> = effs.iter().map(|(_, v)| *v).collect();
            if values.len() != 1 {
                continue;
            }
            let ceiling = effs[0].1;
            if argc <= ceiling {
                continue;
            }
            let new_types: Vec<String> =
                types.iter().take(ceiling as usize).cloned().collect();
            let new_proto =
                build_prototype_r10(&key, ret.as_deref().unwrap_or("DWORD"), &new_types);
            let tag = format!("round24:twin-ceiling-{ceiling}args");
            let mut ev = evidence.clone();
            if !ev.contains(&tag) {
                ev.push(tag);
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("twin-body-ceiling")),
                (
                    "old_prototype",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "new_tier",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                ("ceiling", Json::int(ceiling)),
                (
                    "body_effective_argc",
                    Json::Obj(
                        effs.iter()
                            .map(|(k, v)| (k.clone(), Json::int(*v)))
                            .collect(),
                    ),
                ),
            ]));
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                e.set("prototype", Json::str(&new_proto));
                set_evidence(e, ev);
            }
        }
    }
    changes
}

pub struct SectionInfo {
    pub name: String,
    pub start: i64,
    pub end: i64,
    pub executable: bool,
}

fn c_identifier(key: &str, ordinal: Option<i64>) -> Option<String> {
    let ident = !key.is_empty()
        && key
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ident {
        return Some(key.to_string());
    }
    ordinal.map(|o| format!("Ordinal_{o}"))
}

pub fn apply_mangled_data_reclassification(
    results: &mut Json,
    analyses: &[Json],
    sections_by_module: &HashMap<String, Vec<SectionInfo>>,
) -> Vec<Json> {
    let mut rva_by_key: HashMap<(String, String), Option<i64>> = HashMap::new();
    let mut ordinal_by_key: HashMap<(String, String), Option<i64>> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let Some(k) = fs(e, "key") {
                rva_by_key.insert((mod_.clone(), k.to_string()), fi(e, "rva"));
                ordinal_by_key.insert((mod_.clone(), k.to_string()), fi(e, "ordinal"));
            }
        }
    }
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let entry = results.get(&mod_).unwrap().get(&key).unwrap().clone();
            if fs(&entry, "export_kind") == Some("data") {
                continue;
            }
            if !is_mangled_data_export(Some(&key)) {
                continue;
            }
            let mut new_record = entry.clone();
            new_record.set("export_kind", Json::str("data"));
            let rva = rva_by_key
                .get(&(mod_.to_lowercase(), key.clone()))
                .copied()
                .flatten();
            let section = rva.and_then(|rva| {
                sections_by_module
                    .get(&mod_.to_lowercase())
                    .and_then(|secs| {
                        secs.iter()
                            .find(|s| s.start <= rva && rva < s.end)
                            .map(|s| s.name.clone())
                    })
            });
            if let Some(section) = &section {
                new_record.set("data_section", Json::str(section));
            }
            let ordinal = ordinal_by_key
                .get(&(mod_.to_lowercase(), key.clone()))
                .copied()
                .flatten();
            let c_ident = c_identifier(&key, ordinal);
            match &c_ident {
                Some(ident) => {
                    new_record.set(
                        "data_declaration",
                        Json::str(&format!("extern unsigned char {ident}[];")),
                    );
                }
                None => {
                    if let Json::Obj(fields) = &mut new_record {
                        fields.retain(|(k, _)| k != "data_declaration");
                    }
                }
            }
            let mut evidence = evidence_of(&entry);
            if !evidence.iter().any(|t| t == "round24:mangled-data") {
                evidence.push("round24:mangled-data".to_string());
            }
            set_evidence(&mut new_record, evidence);
            let data_declaration = fs(&new_record, "data_declaration")
                .unwrap_or("")
                .to_string();
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                *e = new_record;
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("mangled-data-reclass")),
                (
                    "section",
                    section.map(|s| Json::str(&s)).unwrap_or(Json::Null),
                ),
                (
                    "tier_before",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "tier_after",
                    entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                (
                    "prototype_before",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                (
                    "prototype_after",
                    entry.get("prototype").cloned().unwrap_or(Json::Null),
                ),
                ("data_declaration", Json::str(&data_declaration)),
            ]));
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// twin reconciliation (late): slot-wise specificity merge
//
// A user/kernel twin pair is the same API exported from both
// spaces, so the signatures are the same; remaining prototype
// disagreement is almost always evidence asymmetry (the kernel
// copy has few in-image callers, so its slots stay at the
// generic DWORD / placeholder void* while the user copy is
// typed from call sites, or the reverse for own-code deref
// evidence).  Merge per slot by specificity instead of picking
// a whole-prototype winner, so specific slots from both sides
// survive.  Guards: BOOL vs DWORD is not a specificity
// difference (checked-null evidence is too weak to spread), a
// small-integer constant set on the generic side is scalar
// evidence that blocks pointer adoption at that slot, void
// return is only overridden when retval-use evidence refutes
// it, and argc conflicts are left alone.
// ---------------------------------------------------------------------------

fn specificity(t: &str) -> Option<i64> {
    match t {
        "DWORD" | "void *" => Some(0),
        "LONG" => Some(1),
        "LPVOID" => Some(2),
        "HANDLE" | "FARPROC" | "LPWSTR" | "LPSTR" | "LPCTSTR" | "LPCSTR"
        | "LPDWORD" | "LPWORD" | "LPBYTE" => Some(3),
        _ => None,
    }
}

/// Scalar constant evidence at an argument position: an observed
/// literal set of small integers including a value above 1, or a
/// 0/1-only set.  Either refutes a pointer type at that slot.
fn const_scalar_guard(evidence: &[String], pos: usize) -> bool {
    let prefix = format!("arg{pos}:consts-");
    let bool_prefix = format!("arg{pos}:bool-consts-");
    for t in evidence {
        if t.starts_with(&bool_prefix) {
            return true;
        }
        if let Some(rest) = t.strip_prefix(&prefix) {
            let vals: Vec<i64> = rest
                .split(',')
                .filter_map(|v| v.trim().parse::<i64>().ok())
                .collect();
            if vals.iter().any(|v| *v > 1) && vals.iter().all(|v| *v >= 0 && *v < 0x10000) {
                return true;
            }
        }
    }
    false
}

fn retval_use_evidence(evidence: &[String]) -> bool {
    evidence.iter().any(|t| {
        t.starts_with("retval:flow-arg-")
            || t == "retval:checked-null"
            || t == "retval:checked-minus1"
            || t == "retval:stored"
            || t == "retval:returned"
            || t == "retval:used-ptr"
    })
}

fn bool_return_evidence(ev: &[String]) -> bool {
    if ev.iter().any(|t| t == "retval:bool-return") {
        return true;
    }
    if !ev.iter().any(|t| t == "owncode:returns-boolish") {
        return false;
    }
    let mut total = 0i64;
    let mut saw = false;
    for t in ev {
        let Some(rest) = t.strip_prefix("retval:cmp-") else {
            continue;
        };
        saw = true;
        for part in rest.split(',') {
            let Some((v, n)) = part.split_once('x') else {
                return false;
            };
            if v != "0" {
                return false;
            }
            total += n.parse::<i64>().unwrap_or(0);
        }
    }
    saw && total >= 2
}

pub fn apply_twin_reconcile(results: &mut Json) -> Vec<Json> {
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        if mod_.starts_with("k.") {
            continue;
        }
        let twin_mod = format!("k.{mod_}");
        if results.get(&twin_mod).is_none() {
            continue;
        }
        let keys = sorted_keys(results.get(&mod_).unwrap());
        for key in keys {
            let a = match results.get(&mod_).and_then(|m| m.get(&key)) {
                Some(e) => e.clone(),
                None => continue,
            };
            let b = match results.get(&twin_mod).and_then(|m| m.get(&key)) {
                Some(e) => e.clone(),
                None => continue,
            };
            if fs(&a, "export_kind") == Some("data")
                || fs(&b, "export_kind") == Some("data")
            {
                continue;
            }
            let a_proto = fs(&a, "prototype").unwrap_or("").to_string();
            let b_proto = fs(&b, "prototype").unwrap_or("").to_string();
            if a_proto == b_proto || a_proto.contains("...") || b_proto.contains("...") {
                continue;
            }
            let a_src = fs(&a, "sig_source").unwrap_or("");
            let b_src = fs(&b, "sig_source").unwrap_or("");
            if a_src == "unknown" && b_src == "unknown" {
                continue;
            }
            let (a_ret, a_types, a_argc) = parse_prototype(a_proto.trim_end_matches(';'));
            let (b_ret, b_types, b_argc) = parse_prototype(b_proto.trim_end_matches(';'));
            let (a_ret, b_ret) = match (a_ret, b_ret) {
                (Some(x), Some(y)) => (x, y),
                _ => continue,
            };
            if a_argc.is_none() || a_argc != b_argc || a_types.len() != b_types.len() {
                continue;
            }
            let a_ev = evidence_of(&a);
            let b_ev = evidence_of(&b);
            // Third-copy agreement: copies of the same export
            // name in other modules (outside this twin pair)
            // with the same argc.  When they unanimously carry
            // one return type and at least one is high
            // confidence with a boolish body, that settles a
            // BOOL-vs-DWORD twin disagreement the pair's own
            // evidence cannot (the BOOL side may only carry
            // joint-tag evidence below the two-witness bar).
            let third_copy_ret: Option<String> = {
                let mut rets: BTreeSet<String> = BTreeSet::new();
                let mut strong = false;
                for other_mod in sorted_keys(results) {
                    if other_mod == mod_ || other_mod == twin_mod {
                        continue;
                    }
                    let Some(e) = results.get(&other_mod).and_then(|m| m.get(&key))
                    else {
                        continue;
                    };
                    if fs(e, "export_kind") == Some("data") {
                        continue;
                    }
                    let proto = fs(e, "prototype").unwrap_or("");
                    if proto.contains("...") {
                        continue;
                    }
                    let (r, _t, ac) = parse_prototype(proto.trim_end_matches(';'));
                    if ac != a_argc {
                        continue;
                    }
                    if let Some(r) = r {
                        if fs(e, "sig_confidence") == Some("high")
                            && evidence_of(e)
                                .iter()
                                .any(|t| t == "owncode:returns-boolish")
                        {
                            strong = true;
                        }
                        rets.insert(r);
                    }
                }
                if strong && rets.len() == 1 {
                    rets.into_iter().next()
                } else {
                    None
                }
            };
            // Placeholder inheritance: one side carries no typed
            // signature of its own (unknown source or void*
            // return); adopt the twin's prototype wholesale.
            let a_placeholder = a_src == "unknown" || a_ret == "void *";
            let b_placeholder = b_src == "unknown" || b_ret == "void *";
            // Per-side merged (ret, types): guarded slots keep
            // each side's own type instead of spreading or
            // erasing the specific one.
            let (merged_a, merged_b, mechanism) =
                if a_placeholder && !b_placeholder && b_src == "inferred" {
                    (
                        (b_ret.clone(), b_types.clone()),
                        (b_ret.clone(), b_types.clone()),
                        "twin-reconcile-placeholder",
                    )
                } else if b_placeholder && !a_placeholder && a_src == "inferred" {
                    (
                        (a_ret.clone(), a_types.clone()),
                        (a_ret.clone(), a_types.clone()),
                        "twin-reconcile-placeholder",
                    )
                } else {
                    let merge_slot = |x: &str,
                                      y: &str,
                                      pos: Option<usize>|
                     -> (String, String) {
                        let keep = (x.to_string(), y.to_string());
                        if x == y {
                            return keep;
                        }
                        if x == "void" || y == "void" {
                            if retval_use_evidence(&a_ev) || retval_use_evidence(&b_ev) {
                                let w = if x == "void" { y } else { x };
                                return (w.to_string(), w.to_string());
                            }
                            return keep;
                        }
                        if x == "BOOL" || y == "BOOL" {
                            // Spread BOOL only with the
                            // two-witness evidence on the BOOL
                            // side (boolish body + zero-only
                            // caller comparisons); a bare BOOL
                            // from naming plausibility stays.
                            let bool_ev = if x == "BOOL" { &a_ev } else { &b_ev };
                            if bool_return_evidence(bool_ev) {
                                return ("BOOL".to_string(), "BOOL".to_string());
                            }
                            if pos.is_none() {
                                if let Some(r) = &third_copy_ret {
                                    if r == x || r == y {
                                        return (r.clone(), r.clone());
                                    }
                                }
                            }
                            return keep;
                        }
                        // Constant-set evidence on the DWORD
                        // side proves a scalar; a pointer-like
                        // specific type (LPVOID / HANDLE /
                        // FARPROC / string pointer) on the twin
                        // side is the error, not just LPVOID.
                        if let Some(p) = pos {
                            let pointer_like = |t: &str| {
                                matches!(
                                    t,
                                    "LPVOID"
                                        | "LPCVOID"
                                        | "HANDLE"
                                        | "FARPROC"
                                        | "LPWSTR"
                                        | "LPSTR"
                                        | "LPCTSTR"
                                        | "LPCSTR"
                                )
                            };
                            if x == "DWORD"
                                && pointer_like(y)
                                && const_scalar_guard(&a_ev, p)
                            {
                                return ("DWORD".to_string(), "DWORD".to_string());
                            }
                            if y == "DWORD"
                                && pointer_like(x)
                                && const_scalar_guard(&b_ev, p)
                            {
                                return ("DWORD".to_string(), "DWORD".to_string());
                            }
                        }
                        let (sx, sy) = match (specificity(x), specificity(y)) {
                            (Some(sx), Some(sy)) => (sx, sy),
                            _ => return keep,
                        };
                        if sx == sy {
                            return keep;
                        }
                        let (winner, loser_ev) = if sx > sy {
                            (x, &b_ev)
                        } else {
                            (y, &a_ev)
                        };
                        if let Some(p) = pos {
                            if winner != "LONG" && const_scalar_guard(loser_ev, p) {
                                return keep;
                            }
                        }
                        (winner.to_string(), winner.to_string())
                    };
                    let (ra, rb) = merge_slot(&a_ret, &b_ret, None);
                    let mut ta = Vec::new();
                    let mut tb = Vec::new();
                    for (i, (x, y)) in a_types.iter().zip(b_types.iter()).enumerate() {
                        let (mx, my) = merge_slot(x, y, Some(i));
                        ta.push(mx);
                        tb.push(my);
                    }
                    ((ra, ta), (rb, tb), "twin-reconcile-merge")
                };
            for (m, entry, old_proto, old_ret, old_types, merged) in [
                (&mod_, &a, &a_proto, &a_ret, &a_types, &merged_a),
                (&twin_mod, &b, &b_proto, &b_ret, &b_types, &merged_b),
            ] {
                let (ret, merged_types) = merged;
                if ret == old_ret && merged_types == old_types {
                    continue;
                }
                let new_proto = build_prototype_r10(&key, ret, merged_types);
                if &new_proto == old_proto {
                    continue;
                }
                changes.push(obj(vec![
                    ("module", Json::str(m)),
                    ("export", Json::str(&key)),
                    ("old_prototype", Json::str(old_proto)),
                    ("new_prototype", Json::str(&new_proto)),
                    ("mechanism", Json::str(mechanism)),
                    (
                        "twin",
                        Json::str(&format!(
                            "{}:{key}",
                            if m == &mod_ { &twin_mod } else { &mod_ }
                        )),
                    ),
                ]));
                if let Some(e) = results.get_mut(m).and_then(|mm| mm.get_mut(&key)) {
                    e.set("prototype", Json::str(&new_proto));
                    if fs(entry, "sig_source") == Some("unknown") {
                        e.set("sig_source", Json::str("inferred"));
                    }
                    let mut ev = evidence_of(e);
                    let tag = format!("twin-reconcile:{}", &mechanism["twin-reconcile-".len()..]);
                    if !ev.contains(&tag) {
                        ev.push(tag);
                    }
                    set_evidence(e, ev);
                }
            }
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// interface-family reconciliation: generalization of the twin
// merge to modules whose export-name sets overlap strongly
// (Jaccard >= 0.7, at least 5 shared names, twin pairs not an
// edge).  Such modules are separate implementations of one
// interface, so same-name prototypes should agree; remaining
// disagreement is mostly evidence asymmetry.  Unlike twins,
// family members can genuinely differ in contract (an extra
// context argument in one implementation), so the guards are
// stricter than the twin merge:
// - argc conflicts and variadic copies are held, never forced
//   (a majority argc can be a majority of stubs);
// - a specific slot type spreads only with support from at
//   least two copies or deref evidence on a supporting copy;
// - string types spread over LPVOID only with string-width
//   deref evidence (a wide struct deref is not a string);
// - BOOL vs DWORD return needs the two-witness evidence;
// - a small-integer constant set on a DWORD copy proves the
//   scalar and corrects pointer-typed copies, as in twins;
// - placeholder copies (unknown source / void* return) adopt
//   the family's merged form.
// ---------------------------------------------------------------------------

fn family_name(name: &str) -> bool {
    !name.starts_with("Ordinal_")
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn deref_evidence(evidence: &[String], pos: usize) -> bool {
    let prefix = format!("arg{pos}:deref");
    evidence
        .iter()
        .any(|t| t.starts_with(&prefix) || t == &format!("owncode:arg-deref-{pos}"))
}

/// Deref census widths recorded at a slot, if any
/// (`argN:deref-size>=S-widths-W-...`).
fn deref_widths(evidence: &[String], pos: usize) -> Vec<i64> {
    let prefix = format!("arg{pos}:deref-size>=");
    for t in evidence {
        if let Some(rest) = t.strip_prefix(&prefix) {
            if let Some((_, widths)) = rest.split_once("-widths-") {
                return widths
                    .split('-')
                    .filter_map(|w| w.parse::<i64>().ok())
                    .collect();
            }
        }
    }
    Vec::new()
}

pub fn apply_family_reconcile(results: &mut Json) -> (Vec<Json>, Vec<Json>) {
    let modules = sorted_keys(results);
    // Named-export sets (data exports and ordinal-only names
    // are module-local and do not form families).
    let name_sets: Vec<HashSet<String>> = modules
        .iter()
        .map(|m| {
            let mut set = HashSet::new();
            if let Some(entries) = results.get(m) {
                for key in sorted_keys(entries) {
                    if !family_name(&key) {
                        continue;
                    }
                    if let Some(e) = entries.get(&key) {
                        if fs(e, "export_kind") != Some("data") {
                            set.insert(key);
                        }
                    }
                }
            }
            set
        })
        .collect();
    // Union-find over strong name-set overlap; a user/kernel
    // twin pair is not itself an edge (twin reconciliation
    // already covers it), though both can join one family
    // through a third module.
    let mut parent: Vec<usize> = (0..modules.len()).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    for i in 0..modules.len() {
        if name_sets[i].len() < 5 {
            continue;
        }
        for j in (i + 1)..modules.len() {
            if name_sets[j].len() < 5 {
                continue;
            }
            let (a, b) = (
                modules[i].to_lowercase(),
                modules[j].to_lowercase(),
            );
            if a == format!("k.{b}") || b == format!("k.{a}") {
                continue;
            }
            let common = name_sets[i].intersection(&name_sets[j]).count();
            let union = name_sets[i].union(&name_sets[j]).count();
            if common >= 5 && common * 10 >= union * 7 {
                let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                if ri != rj {
                    parent[ri] = rj;
                }
            }
        }
    }
    let mut families: Vec<Vec<usize>> = Vec::new();
    for i in 0..modules.len() {
        if name_sets[i].len() < 5 {
            continue;
        }
        let root = find(&mut parent, i);
        match families.iter_mut().find(|f| find(&mut parent, f[0]) == root) {
            Some(f) => f.push(i),
            None => families.push(vec![i]),
        }
    }
    families.retain(|f| f.len() >= 2);

    let mut changes = Vec::new();
    let mut held = Vec::new();
    for family in &families {
        let family_modules: Vec<String> =
            family.iter().map(|i| modules[*i].clone()).collect();
        // Names present in at least two family modules.
        let mut counts: Vec<(String, usize)> = Vec::new();
        for i in family {
            for name in &name_sets[*i] {
                match counts.iter_mut().find(|(n, _)| n == name) {
                    Some((_, c)) => *c += 1,
                    None => counts.push((name.clone(), 1)),
                }
            }
        }
        let mut shared: Vec<String> = counts
            .into_iter()
            .filter(|(_, c)| *c >= 2)
            .map(|(n, _)| n)
            .collect();
        shared.sort();
        for key in shared {
            // (module, entry, ret, types, argc, evidence, placeholder)
            let mut copies: Vec<(
                String,
                Json,
                String,
                Vec<String>,
                Option<usize>,
                Vec<String>,
                bool,
            )> = Vec::new();
            for i in family {
                let m = &modules[*i];
                let Some(entry) = results.get(m).and_then(|mm| mm.get(&key))
                else {
                    continue;
                };
                let proto = fs(entry, "prototype").unwrap_or("").to_string();
                let (ret, types, argc) =
                    parse_prototype(proto.trim_end_matches(';'));
                let Some(ret) = ret else { continue };
                let placeholder = fs(entry, "sig_source") == Some("unknown")
                    || ret == "void *";
                copies.push((
                    m.clone(),
                    entry.clone(),
                    ret,
                    types,
                    argc,
                    evidence_of(entry),
                    placeholder,
                ));
            }
            if copies.len() < 2 {
                continue;
            }
            let protos: Vec<String> = copies
                .iter()
                .map(|c| fs(&c.1, "prototype").unwrap_or("").to_string())
                .collect();
            if protos.iter().all(|p| p == &protos[0]) {
                continue;
            }
            let held_row = |reason: &str| {
                obj(vec![
                    ("export", Json::str(&key)),
                    (
                        "family",
                        Json::Arr(
                            family_modules
                                .iter()
                                .map(|m| Json::str(m))
                                .collect(),
                        ),
                    ),
                    ("reason", Json::str(reason)),
                    (
                        "prototypes",
                        Json::Arr(
                            copies
                                .iter()
                                .zip(protos.iter())
                                .map(|(c, p)| {
                                    Json::str(&format!("{}: {p}", c.0))
                                })
                                .collect(),
                        ),
                    ),
                ])
            };
            if protos.iter().any(|p| p.contains("...")) {
                held.push(held_row("variadic-copy"));
                continue;
            }
            let argcs: HashSet<Option<usize>> =
                copies.iter().map(|c| c.4).collect();
            if argcs.len() != 1 || copies[0].4.is_none() {
                // A one-argument copy that dereferences its
                // argument as a struct (size >= 12, at least
                // two field offsets) beside multi-argument
                // copies is a different contract (a context
                // struct callback), not an unresolved conflict:
                // forcing the argcs together would be the
                // error.  Name it so it is not counted as
                // remaining work.
                let context_struct = copies.iter().any(|c| {
                    c.4 == Some(1)
                        && c.5.iter().any(|t| {
                            t.strip_prefix("arg0:deref-size>=")
                                .and_then(|r| {
                                    r.split('-').next()?.parse::<i64>().ok()
                                })
                                .map(|n| n >= 12)
                                .unwrap_or(false)
                        })
                        && c.5.iter().any(|t| {
                            t.strip_prefix("arg0:deref-offsets-")
                                .and_then(|r| {
                                    r.split('-').next()?.parse::<i64>().ok()
                                })
                                .map(|n| n >= 2)
                                .unwrap_or(false)
                        })
                }) && copies.iter().any(|c| c.4.map(|a| a >= 2).unwrap_or(false));
                // Strict-gate raise: body-consumption argc is
                // a lower bound, so a copy one short of the
                // family form may simply not read its last
                // argument.  Raise only when the larger form
                // is supported by two independent module
                // groups (a twin pair counts once, unless a
                // callsite agree backs it), the smaller copy
                // has no callsite agree of its own, and the
                // shape is not the context-struct contract.
                // Unconditional family-max was measured at
                // 5/109 wrong; this gate at 17/17.
                let argcs_some: Vec<usize> =
                    copies.iter().filter_map(|c| c.4).collect();
                let raised = if !context_struct
                    && argcs_some.len() == copies.len()
                    && argcs_some.iter().max().unwrap()
                        - argcs_some.iter().min().unwrap()
                        == 1
                {
                    let big = *argcs_some.iter().max().unwrap();
                    let small = *argcs_some.iter().min().unwrap();
                    let groups: HashSet<String> = copies
                        .iter()
                        .filter(|c| c.4 == Some(big))
                        .map(|c| {
                            c.0.to_lowercase()
                                .strip_prefix("k.")
                                .unwrap_or(&c.0.to_lowercase())
                                .to_string()
                        })
                        .collect();
                    let big_agree = copies.iter().any(|c| {
                        c.4 == Some(big)
                            && c.5.iter().any(|t| {
                                t.starts_with("callsites:")
                                    && t.ends_with("-agree")
                            })
                    });
                    let small_agree = copies.iter().any(|c| {
                        c.4 == Some(small)
                            && c.5.iter().any(|t| {
                                t.starts_with("callsites:")
                                    && t.ends_with("-agree")
                            })
                    });
                    if (groups.len() >= 2 || big_agree) && !small_agree {
                        for c in copies.iter().filter(|c| c.4 == Some(small)) {
                            let proto =
                                fs(&c.1, "prototype").unwrap_or("").to_string();
                            let new_proto = if small == 0 {
                                proto.replace("(void);", "(DWORD a0);")
                            } else {
                                proto.replace(
                                    ");",
                                    &format!(", DWORD a{small});"),
                                )
                            };
                            if new_proto != proto {
                                changes.push(obj(vec![
                                    ("module", Json::str(&c.0)),
                                    ("export", Json::str(&key)),
                                    ("old_prototype", Json::str(&proto)),
                                    ("new_prototype", Json::str(&new_proto)),
                                    (
                                        "mechanism",
                                        Json::str("family-argc-raise"),
                                    ),
                                ]));
                                if let Some(e) = results
                                    .get_mut(&c.0)
                                    .and_then(|m| m.get_mut(&key))
                                {
                                    e.set("prototype", Json::str(&new_proto));
                                    let mut ev = evidence_of(e);
                                    ev.push(
                                        "family:argc-raise-strict-gate"
                                            .to_string(),
                                    );
                                    set_evidence(e, ev);
                                }
                            }
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if raised {
                    continue;
                }
                held.push(held_row(if context_struct {
                    "argc-conflict-context-struct"
                } else {
                    "argc-conflict"
                }));
                continue;
            }
            let argc = copies[0].4.unwrap();
            let real: Vec<usize> = (0..copies.len())
                .filter(|i| !copies[*i].6)
                .collect();
            if real.is_empty() {
                held.push(held_row("all-placeholder"));
                continue;
            }
            // Merged return type.
            let mut merged_ret: Option<String> = None;
            {
                let rets: HashSet<&str> =
                    real.iter().map(|i| copies[*i].2.as_str()).collect();
                if rets.len() == 1 {
                    merged_ret = Some(copies[real[0]].2.clone());
                } else if rets.contains("BOOL")
                    && rets.iter().all(|r| *r == "BOOL" || *r == "DWORD")
                    && real.iter().any(|i| {
                        copies[*i].2 == "BOOL"
                            && bool_return_evidence(&copies[*i].5)
                    })
                {
                    merged_ret = Some("BOOL".into());
                } else if rets.contains("void")
                    && real
                        .iter()
                        .any(|i| retval_use_evidence(&copies[*i].5))
                {
                    let other: HashSet<&str> =
                        rets.iter().filter(|r| **r != "void").copied().collect();
                    if other.len() == 1 {
                        merged_ret = Some(other.iter().next().unwrap().to_string());
                    }
                }
                if merged_ret.is_none() {
                    held.push(held_row("return-conflict"));
                }
            }
            // Merged argument types, slot by slot.
            let mut merged_types: Vec<Option<String>> = vec![None; argc];
            for pos in 0..argc {
                let types: Vec<&str> = real
                    .iter()
                    .map(|i| copies[*i].3[pos].as_str())
                    .collect();
                if types.iter().all(|t| *t == types[0]) {
                    merged_types[pos] = Some(types[0].to_string());
                    continue;
                }
                // Constant-set scalar proof on a DWORD copy
                // corrects pointer-typed copies.
                let const_scalar = real.iter().any(|i| {
                    copies[*i].3[pos] == "DWORD"
                        && const_scalar_guard(&copies[*i].5, pos)
                });
                if const_scalar
                    && types.iter().any(|t| *t == "DWORD")
                    && types.iter().all(|t| {
                        matches!(
                            *t,
                            "DWORD"
                                | "LPVOID"
                                | "LPCVOID"
                                | "HANDLE"
                                | "FARPROC"
                                | "LPWSTR"
                                | "LPSTR"
                                | "LPCTSTR"
                                | "LPCSTR"
                        )
                    })
                {
                    merged_types[pos] = Some("DWORD".into());
                    continue;
                }
                let best = types
                    .iter()
                    .filter_map(|t| specificity(t))
                    .max()
                    .unwrap_or(0);
                let winners: HashSet<&str> = types
                    .iter()
                    .filter(|t| specificity(t) == Some(best))
                    .copied()
                    .collect();
                if winners.len() != 1 || best == 0 {
                    held.push(held_row(&format!("slot-{pos}-specificity-tie")));
                    continue;
                }
                let winner = *winners.iter().next().unwrap();
                let support: Vec<usize> = real
                    .iter()
                    .copied()
                    .filter(|i| copies[*i].3[pos] == winner)
                    .collect();
                let losers: Vec<usize> = real
                    .iter()
                    .copied()
                    .filter(|i| copies[*i].3[pos] != winner)
                    .collect();
                // Losers must be generic, or LPVOID under a
                // more specific pointer type.
                let losers_ok = losers.iter().all(|i| {
                    let t = copies[*i].3[pos].as_str();
                    t == "DWORD"
                        || t == "void *"
                        || (t == "LPVOID"
                            && matches!(
                                winner,
                                "HANDLE" | "FARPROC" | "LPWSTR" | "LPSTR"
                                    | "LPCTSTR" | "LPCSTR" | "LPDWORD"
                                    | "LPWORD" | "LPBYTE"
                            ))
                });
                if !losers_ok {
                    held.push(held_row(&format!("slot-{pos}-non-generic-loser")));
                    continue;
                }
                // Scalar-use evidence on a loser blocks pointer
                // adoption at that slot.
                let scalar_use = losers.iter().any(|i| {
                    copies[*i].5.iter().any(|t| {
                        t == &format!("arg{pos}:arith")
                            || t == &format!("arg{pos}:test0")
                    })
                });
                if scalar_use && winner != "LONG" {
                    held.push(held_row(&format!("slot-{pos}-scalar-use")));
                    continue;
                }
                let supported = support.len() >= 2
                    || support.iter().any(|i| deref_evidence(&copies[*i].5, pos))
                    || (winner == "LONG"
                        && support.iter().any(|i| {
                            copies[*i]
                                .5
                                .iter()
                                .any(|t| t == &format!("arg{pos}:signed-use"))
                        }));
                if !supported {
                    held.push(held_row(&format!("slot-{pos}-unsupported-specific")));
                    continue;
                }
                // String types need string-width deref evidence
                // when spreading over LPVOID.
                if matches!(winner, "LPWSTR" | "LPCTSTR" | "LPSTR" | "LPCSTR")
                    && losers.iter().any(|i| copies[*i].3[pos] == "LPVOID")
                {
                    let want: i64 = if winner.contains('W')
                        || winner == "LPCTSTR"
                    {
                        2
                    } else {
                        1
                    };
                    let string_ev = support.iter().any(|i| {
                        deref_widths(&copies[*i].5, pos).contains(&want)
                    });
                    if !string_ev {
                        held.push(held_row(&format!(
                            "slot-{pos}-string-without-width-evidence"
                        )));
                        continue;
                    }
                }
                merged_types[pos] = Some(winner.to_string());
            }
            // Apply: placeholder copies adopt the merged form
            // wholesale; real copies take merged slots that
            // were decided, keeping their own where held.
            for (ci, copy) in copies.iter().enumerate() {
                let (module, entry, ret, types, _, _, placeholder) = copy;
                let new_ret = match (&merged_ret, placeholder) {
                    (Some(r), _) => r.clone(),
                    (None, true) => continue,
                    (None, false) => ret.clone(),
                };
                let mut new_types: Vec<String> = Vec::new();
                let mut complete = true;
                for pos in 0..argc {
                    match (&merged_types[pos], placeholder) {
                        (Some(t), _) => new_types.push(t.clone()),
                        (None, true) => {
                            complete = false;
                            break;
                        }
                        (None, false) => new_types.push(types[pos].clone()),
                    }
                }
                if !complete {
                    continue;
                }
                if &new_ret == ret && &new_types == types && !placeholder {
                    continue;
                }
                let new_proto = build_prototype_r10(&key, &new_ret, &new_types);
                let old_proto = protos[ci].clone();
                if new_proto == old_proto && !placeholder {
                    continue;
                }
                let mechanism = if *placeholder {
                    "family-reconcile-placeholder"
                } else {
                    "family-reconcile-merge"
                };
                changes.push(obj(vec![
                    ("module", Json::str(module)),
                    ("export", Json::str(&key)),
                    ("old_prototype", Json::str(&old_proto)),
                    ("new_prototype", Json::str(&new_proto)),
                    ("mechanism", Json::str(mechanism)),
                    (
                        "family",
                        Json::Arr(
                            family_modules
                                .iter()
                                .map(|m| Json::str(m))
                                .collect(),
                        ),
                    ),
                ]));
                if let Some(e) = results.get_mut(module).and_then(|m| m.get_mut(&key))
                {
                    e.set("prototype", Json::str(&new_proto));
                    if fs(entry, "sig_source") == Some("unknown") {
                        e.set("sig_source", Json::str("inferred"));
                    }
                    let mut ev = evidence_of(e);
                    let tag = format!(
                        "family-reconcile:{}",
                        &mechanism["family-reconcile-".len()..]
                    );
                    if !ev.contains(&tag) {
                        ev.push(tag);
                    }
                    set_evidence(e, ev);
                }
            }
        }
    }
    (changes, held)
}
