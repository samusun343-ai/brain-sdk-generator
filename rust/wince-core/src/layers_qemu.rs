//! QEMU evidence layers: Rust port of `extract/qemu_pass.py`,
//! `extract/qemu_arity.py`, `extract/layers/qemu_zeroarg.py`,
//! `extract/layers/qemu_measured_arity.py` and the QEMU-pass
//! promotion rules in `extract/infer_rules.py`.
//!
//! Evidence documents are passed as parsed [`Json`]; file IO and
//! default bundled paths live in the orchestrator.

use crate::infer::{
    evidence_of, farr, fi, fs, has_caller_setup, obj, set_evidence, sorted_keys,
    stream_entry_verb,
};
use crate::layers_agree::MeasuredArgc;
use crate::layers_internal::forwarder_target_from_tags;
use crate::layers_rules::{
    apply_measured_twin_promotion, qemu_call_is_weak_all_zero,
    qemu_call_is_weak_void_zero_scalars, qemu_call_realness, VerifiedMap,
};
use crate::model::{parse_prototype, Json};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const QEMU_PASS_FORMAT: &str = "qemu-pass-evidence/1";
pub const STRONG_PROOF_FORMAT: &str = "qemu-strong-proof/1";
pub const QEMU_ARITY_FORMAT: &str = "qemu-arity-evidence/1";

const NAND_BLOCK: &[&str] = &[
    "split",
    "sealed-vs-sites-conflict",
    "stub-shaped-caps",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "dispute",
    "conflict",
];
const QEMU_FORWARDER_BLOCK: &[&str] = &[
    "split",
    "dispute",
    "conflict",
    "round10:held",
    "round11:holds",
    "withdrawn",
    "ghidra:disagree",
];

fn entries_of(doc: &Json) -> Vec<Json> {
    match doc {
        Json::Obj(_) => farr(doc, "entries").to_vec(),
        Json::Arr(a) => a.clone(),
        _ => Vec::new(),
    }
}

fn arg_kinds_of(v: &Json) -> Vec<String> {
    farr(v, "arg_kinds")
        .iter()
        .filter_map(|k| k.as_str().map(|s| s.to_string()))
        .collect()
}

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// ---------------------------------------------------------------------------
// zeroarg
// ---------------------------------------------------------------------------

fn observations_corroborate(obs: Option<&Json>) -> bool {
    let obs = match obs {
        Some(o @ Json::Obj(_)) => o,
        _ => return false,
    };
    let mut pairs: BTreeMap<String, HashMap<&'static str, String>> = BTreeMap::new();
    for (k, v) in obs.fields() {
        let v = match v.as_str() {
            Some(s) => s.trim(),
            None => continue,
        };
        if v.is_empty() || !v.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let mut placed = false;
        for suffix in ["_0arg", "_4arg_sentinel"] {
            if let Some(base) = k.strip_suffix(suffix) {
                pairs
                    .entry(base.to_string())
                    .or_default()
                    .insert(suffix, v.to_string());
                placed = true;
                break;
            }
        }
        if !placed {
            pairs
                .entry(k.clone())
                .or_default()
                .insert("value", v.to_string());
        }
    }
    let agree = pairs.values().any(|d| {
        match (d.get("_0arg"), d.get("_4arg_sentinel")) {
            (Some(a), Some(b)) => a.to_lowercase() == b.to_lowercase(),
            _ => false,
        }
    });
    if !agree {
        return false;
    }
    pairs
        .values()
        .flat_map(|d| d.values())
        .any(|v| i64::from_str_radix(v, 16).map(|n| n != 0).unwrap_or(false))
}

pub fn apply_qemu_zeroarg(results: &mut Json, doc: &Json) -> Vec<Json> {
    let mut changes = Vec::new();
    for ent in entries_of(doc) {
        if !matches!(ent, Json::Obj(_)) {
            continue;
        }
        if fi(&ent, "argc") != Some(0) {
            continue;
        }
        if !observations_corroborate(ent.get("observations")) {
            continue;
        }
        let (mod_, key) = match (fs(&ent, "module"), fs(&ent, "export")) {
            (Some(m), Some(k)) if !m.is_empty() && !k.is_empty() => {
                (m.to_string(), k.to_string())
            }
            _ => continue,
        };
        let entry = match results.get(&mod_).and_then(|m| m.get(&key)).cloned() {
            Some(e) => e,
            None => continue,
        };
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        if fs(&entry, "sig_source") != Some("inferred") {
            continue;
        }
        let proto = fs(&entry, "prototype").unwrap_or("").trim_end_matches(';');
        let (ret, _types, argc) = parse_prototype(proto);
        match argc {
            Some(a) if a != 0 => {}
            _ => continue,
        }
        if proto.contains("...") {
            continue;
        }
        if !matches!(entry.get("forwarder"), None | Some(Json::Null)) {
            continue;
        }
        let head = if ret.as_deref().map(|r| r.ends_with('*')).unwrap_or(false) {
            format!("{}{}", ret.as_deref().unwrap(), key)
        } else {
            format!("{} {}", ret.as_deref().unwrap_or("DWORD"), key)
        };
        let new_proto = format!("{head}(void);");
        let old_tier = entry.get("sig_confidence").cloned().unwrap_or(Json::Null);
        let new_tier = if fs(&entry, "sig_confidence") == Some("low") {
            "medium".to_string()
        } else {
            fs(&entry, "sig_confidence").unwrap_or("").to_string()
        };
        let mut new_entry = entry.clone();
        let mut evidence = evidence_of(&new_entry);
        if !evidence.iter().any(|t| t == "round24:qemu-zeroarg") {
            evidence.push("round24:qemu-zeroarg".to_string());
        }
        changes.push(obj(vec![
            ("module", Json::str(&mod_)),
            ("export", Json::str(&key)),
            ("mechanism", Json::str("qemu-zeroarg")),
            (
                "old_prototype",
                entry.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", old_tier),
            ("new_tier", Json::str(&new_tier)),
        ]));
        new_entry.set("prototype", Json::str(&new_proto));
        new_entry.set("sig_confidence", Json::str(&new_tier));
        set_evidence(&mut new_entry, evidence);
        if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
            *e = new_entry;
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// measured arity
// ---------------------------------------------------------------------------

fn hex_val(v: Option<&Json>) -> Option<i64> {
    let s = v.and_then(|x| x.as_str())?.trim();
    if s.is_empty() {
        return None;
    }
    // int(v, 16) accepts 0x prefix and sign
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, s)
    };
    let rest = rest
        .strip_prefix("0x")
        .or_else(|| rest.strip_prefix("0X"))
        .unwrap_or(rest);
    i64::from_str_radix(rest, 16).ok().map(|n| sign * n)
}

fn recompute_argc(ent: &Json) -> Option<i64> {
    let obs = ent.get("observations").cloned().unwrap_or(Json::Obj(vec![]));
    let positions = ent.get("positions")?;
    if !matches!(positions, Json::Obj(_)) || !positions.truthy() {
        return None;
    }
    let mut differing = Vec::new();
    for (pos_key, spec) in positions.fields() {
        let pos: i64 = pos_key.parse().ok()?;
        if !matches!(spec, Json::Obj(_)) {
            return None;
        }
        let base = hex_val(
            fs(spec, "baseline").and_then(|b| obs.get(b)),
        )?;
        let probes = farr(spec, "probes");
        if probes.is_empty() {
            return None;
        }
        let mut vals = Vec::new();
        for p in probes {
            vals.push(hex_val(p.as_str().and_then(|name| obs.get(name)))?);
        }
        if vals.iter().any(|v| *v != base) {
            differing.push(pos);
        }
    }
    if differing.is_empty() {
        Some(0)
    } else {
        Some(differing.iter().max().unwrap() + 1)
    }
}

fn owncode_of<'a>(
    analyses: &'a [Json],
    mod_: &str,
    key: &str,
) -> Option<&'a Json> {
    for a in analyses {
        if fs(a, "module") == Some(mod_) {
            return a.get("owncode").and_then(|oc| oc.get(key));
        }
    }
    None
}

fn is_stub_or_thunk(analyses: &[Json], mod_: &str, key: &str) -> bool {
    let oc = match owncode_of(analyses, mod_, key) {
        Some(o) => o,
        None => return false,
    };
    if oc.get("is_stub").map(|v| v.truthy()).unwrap_or(false)
        || oc.get("is_thunk").map(|v| v.truthy()).unwrap_or(false)
    {
        return true;
    }
    let rbw: HashSet<i64> = match oc.get("rbw_regs").and_then(|v| v.as_arr()) {
        Some(a) => a.iter().filter_map(|v| v.as_i64()).collect(),
        None => return false,
    };
    for entry in farr(oc, "call_live") {
        let arr = match entry.as_arr() {
            Some(a) if a.len() >= 2 => a,
            _ => continue,
        };
        if !matches!(arr[0], Json::Null) {
            continue;
        }
        if let Some(live) = arr[1].as_arr() {
            if !live.is_empty()
                && !live
                    .iter()
                    .filter_map(|v| v.as_i64())
                    .all(|r| rbw.contains(&r))
            {
                return true;
            }
        }
    }
    false
}

fn is_real_body(analyses: &[Json], mod_: &str, key: &str) -> bool {
    let oc = match owncode_of(analyses, mod_, key) {
        Some(o) => o,
        None => return false,
    };
    if oc.get("is_stub").map(|v| v.truthy()).unwrap_or(false)
        || oc.get("is_thunk").map(|v| v.truthy()).unwrap_or(false)
    {
        return false;
    }
    let rbw: HashSet<i64> = match oc.get("rbw_regs").and_then(|v| v.as_arr()) {
        Some(a) if !a.is_empty() => a.iter().filter_map(|v| v.as_i64()).collect(),
        _ => return false,
    };
    let live = oc
        .get("live_at_call")
        .filter(|v| !matches!(v, Json::Null))
        .or_else(|| oc.get("indirect_call_live"));
    if let Some(live) = live.and_then(|v| v.as_arr()) {
        if !live.is_empty()
            && !live
                .iter()
                .filter_map(|v| v.as_i64())
                .all(|r| rbw.contains(&r))
        {
            return false;
        }
    }
    true
}

fn donor_types(
    results: &Json,
    analyses: &[Json],
    name: &str,
    measured: i64,
    prefix_types: &[String],
) -> Option<Vec<String>> {
    for (mod_, entries) in results.fields() {
        let ent = match entries.get(name) {
            Some(e) => e,
            None => continue,
        };
        if fs(ent, "export_kind") == Some("data") {
            continue;
        }
        let (_ret, types, argc) = parse_prototype(
            fs(ent, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        if argc.map(|a| a as i64) != Some(measured) {
            continue;
        }
        if types.len() < prefix_types.len()
            || types[..prefix_types.len()] != *prefix_types
        {
            continue;
        }
        if !is_real_body(analyses, mod_, name) {
            continue;
        }
        return Some(types);
    }
    None
}

pub fn apply_qemu_measured_arity(
    results: &mut Json,
    analyses: &[Json],
    doc: &Json,
) -> (Vec<Json>, Vec<Json>) {
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for ent in entries_of(doc) {
        if !matches!(ent, Json::Obj(_)) {
            continue;
        }
        let (mod_, key) = match (fs(&ent, "module"), fs(&ent, "export")) {
            (Some(m), Some(k)) if !m.is_empty() && !k.is_empty() => {
                (m.to_string(), k.to_string())
            }
            _ => continue,
        };
        let claimed = ent.get("argc").cloned().unwrap_or(Json::Null);
        let recomputed = match recompute_argc(&ent) {
            Some(r) => r,
            None => {
                held.push(obj(vec![
                    ("module", Json::str(&mod_)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("incomplete observations")),
                ]));
                continue;
            }
        };
        if claimed.as_i64() != Some(recomputed) {
            held.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                (
                    "reason",
                    Json::str(&format!(
                        "claimed argc {} != recomputed {}",
                        json_scalar(&claimed),
                        recomputed
                    )),
                ),
            ]));
            continue;
        }
        let measured = recomputed;
        let mut targets: Vec<String> = Vec::new();
        if results.get(&mod_).and_then(|m| m.get(&key)).is_some() {
            targets.push(mod_.clone());
        }
        for (other_mod, entries) in results.fields() {
            if *other_mod == mod_ {
                continue;
            }
            if entries.get(&key).is_none() {
                continue;
            }
            if is_stub_or_thunk(analyses, other_mod, &key) {
                targets.push(other_mod.clone());
            }
        }
        for tmod in targets {
            let tentry = match results.get(&tmod).and_then(|m| m.get(&key)).cloned() {
                Some(e) => e,
                None => continue,
            };
            if fs(&tentry, "export_kind") == Some("data") {
                continue;
            }
            if fs(&tentry, "sig_source") != Some("inferred") {
                continue;
            }
            let (ret, types, argc) = parse_prototype(
                fs(&tentry, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            let argc = match argc {
                Some(a) => a as i64,
                None => continue,
            };
            if types.iter().any(|t| t == "...") || argc == measured {
                continue;
            }
            if tentry.get("is_forwarder").map(|v| v.truthy()).unwrap_or(false) {
                continue;
            }
            let old_proto = tentry.get("prototype").cloned().unwrap_or(Json::Null);
            let old_tier = tentry.get("sig_confidence").cloned().unwrap_or(Json::Null);
            let new_types: Vec<String> = if measured < argc {
                types[..measured.max(0) as usize].to_vec()
            } else {
                match donor_types(results, analyses, &key, measured, &types) {
                    Some(donor) => {
                        let mut v = types.clone();
                        v.extend(donor[types.len()..].iter().cloned());
                        v
                    }
                    None => {
                        held.push(obj(vec![
                            ("module", Json::str(&tmod)),
                            ("export", Json::str(&key)),
                            (
                                "reason",
                                Json::str("no real-body donor for extension positions"),
                            ),
                        ]));
                        continue;
                    }
                }
            };
            let ret_str = ret.as_deref().unwrap_or("None");
            let new_proto = if measured == 0 {
                format!("{ret_str} {key}(void);")
            } else {
                let args: Vec<String> = new_types
                    .iter()
                    .enumerate()
                    .map(|(i, t)| format!("{t} a{i}"))
                    .collect();
                format!("{ret_str} {key}({});", args.join(", "))
            };
            let new_tier = if fs(&tentry, "sig_confidence") == Some("low") {
                "medium".to_string()
            } else {
                fs(&tentry, "sig_confidence").unwrap_or("").to_string()
            };
            if let Some(e) = results.get_mut(&tmod).and_then(|m| m.get_mut(&key)) {
                e.set("prototype", Json::str(&new_proto));
                e.set("sig_confidence", Json::str(&new_tier));
                let tags: Vec<String> = e
                    .get("sig_tags")
                    .and_then(|t| t.as_arr())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                if !tags.iter().any(|t| t == "round26:qemu-measured-arity") {
                    let mut tags = tags;
                    tags.push("round26:qemu-measured-arity".to_string());
                    e.set(
                        "sig_tags",
                        Json::Arr(tags.into_iter().map(Json::Str).collect()),
                    );
                }
            }
            changes.push(obj(vec![
                ("module", Json::str(&tmod)),
                ("export", Json::str(&key)),
                ("old_prototype", old_proto),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", old_tier),
                ("new_tier", Json::str(&new_tier)),
                ("measured_argc", Json::int(measured)),
                ("probe", ent.get("probe").cloned().unwrap_or(Json::Null)),
            ]));
        }
    }
    (changes, held)
}

fn json_scalar(v: &Json) -> String {
    match v {
        Json::Null => "None".to_string(),
        Json::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Json::Num(n) => n.clone(),
        Json::Str(s) => s.clone(),
        other => other.to_compact(),
    }
}

// ---------------------------------------------------------------------------
// qemu_pass loading / verified builders
// ---------------------------------------------------------------------------

pub fn resolve_qemu_pass_base(module_exports: &Json, name: &str) -> Option<String> {
    let mut cand = name.to_string();
    loop {
        if module_exports.get(&cand).is_some() {
            return Some(cand);
        }
        match cand.rfind('-') {
            Some(i) => cand.truncate(i),
            None => return None,
        }
    }
}

fn live_mod<'a>(results: &'a Json, module: &str) -> Option<&'a Json> {
    results
        .get(module)
        .filter(|m| m.truthy())
        .or_else(|| results.get(&module.to_lowercase()))
}

pub fn build_qemu_pass_verified(calls: &[Json], results: &Json) -> VerifiedMap {
    let mut per_base: VerifiedMap = HashMap::new();
    for r in calls {
        let tc = match r.get("test_call") {
            Some(t @ Json::Obj(_)) => t,
            _ => continue,
        };
        let module_raw = fs(r, "module").unwrap_or("");
        let module = module_raw.to_lowercase();
        let live = live_mod(results, module_raw);
        let base = match live.and_then(|m| resolve_qemu_pass_base(m, fs(r, "name").unwrap_or(""))) {
            Some(b) => b,
            None => continue,
        };
        let entry = obj(vec![
            (
                "test",
                Json::str(&format!(
                    "batch{}:{}",
                    json_scalar(r.get("batch").unwrap_or(&Json::Null)),
                    json_scalar(r.get("shard").unwrap_or(&Json::Null))
                )),
            ),
            (
                "category",
                r.get("category").cloned().unwrap_or(Json::Null),
            ),
            ("argc", tc.get("argc").cloned().unwrap_or(Json::Null)),
            (
                "arg_kinds",
                tc.get("arg_kinds").cloned().unwrap_or_else(|| Json::Arr(vec![])),
            ),
            ("has_call", Json::Bool(true)),
            ("line_ret", r.get("line_ret").cloned().unwrap_or(Json::Null)),
            (
                "is_data",
                Json::Bool(r.get("is_data").map(|v| v.truthy()).unwrap_or(false)),
            ),
            ("state", Json::str("success")),
            ("pass_key", r.get("key").cloned().unwrap_or(Json::Null)),
        ]);
        let key = (module, base.clone());
        let cur = match per_base.get(&key) {
            Some(c) => c.clone(),
            None => {
                per_base.insert(key, entry);
                continue;
            }
        };
        let live_proto = live
            .and_then(|m| m.get(&base))
            .and_then(|e| fs(e, "prototype"))
            .unwrap_or("");
        let (ret, _t, _a) = parse_prototype(live_proto.trim_end_matches(';'));
        let rank = |e: &Json| -> (i64, i64, i64) {
            (
                if qemu_call_is_weak_all_zero(&arg_kinds_of(e)) { 1 } else { 0 },
                if qemu_call_is_weak_void_zero_scalars(
                    ret.as_deref(),
                    &arg_kinds_of(e),
                    fs(e, "line_ret"),
                ) {
                    1
                } else {
                    0
                },
                if fs(e, "pass_key") != Some(&format!("{module_raw}!{base}")) {
                    0
                } else {
                    1
                },
            )
        };
        if rank(&entry) < rank(&cur) {
            per_base.insert(key, entry);
        }
    }
    per_base
}

pub fn build_qemu_data_verified(calls: &[Json], results: &Json) -> VerifiedMap {
    let mut per_base: VerifiedMap = HashMap::new();
    for r in calls {
        if !r.get("is_data").map(|v| v.truthy()).unwrap_or(false) {
            continue;
        }
        let result_ret = farr(r, "result_ret");
        if result_ret.first().and_then(|v| v.as_str()) != Some("PASS") {
            continue;
        }
        let module_raw = fs(r, "module").unwrap_or("");
        let module = module_raw.to_lowercase();
        let live = live_mod(results, module_raw);
        let base = match live.and_then(|m| resolve_qemu_pass_base(m, fs(r, "name").unwrap_or(""))) {
            Some(b) => b,
            None => continue,
        };
        let key = (module, base);
        if per_base.contains_key(&key) {
            continue;
        }
        per_base.insert(
            key,
            obj(vec![
                (
                    "test",
                    Json::str(&format!(
                        "batch{}:{}",
                        json_scalar(r.get("batch").unwrap_or(&Json::Null)),
                        json_scalar(r.get("shard").unwrap_or(&Json::Null))
                    )),
                ),
                (
                    "category",
                    r.get("category").cloned().unwrap_or(Json::Null),
                ),
                ("observed", Json::str("dword-read")),
                ("has_call", Json::Bool(false)),
                ("is_data", Json::Bool(true)),
                ("state", Json::str("success")),
                ("pass_key", r.get("key").cloned().unwrap_or(Json::Null)),
            ]),
        );
    }
    per_base
}

pub type RowsByBase = HashMap<(String, String), Vec<Json>>;

pub fn build_qemu_pass_rows_by_base(calls: &[Json], results: &Json) -> RowsByBase {
    let mut per_base: RowsByBase = HashMap::new();
    for r in calls {
        let tc = match r.get("test_call") {
            Some(t @ Json::Obj(_)) => t,
            _ => continue,
        };
        let module_raw = fs(r, "module").unwrap_or("");
        let module = module_raw.to_lowercase();
        let live = live_mod(results, module_raw);
        let base = match live.and_then(|m| resolve_qemu_pass_base(m, fs(r, "name").unwrap_or(""))) {
            Some(b) => b,
            None => continue,
        };
        per_base.entry((module, base)).or_default().push(obj(vec![
            (
                "test",
                Json::str(&format!(
                    "batch{}:{}",
                    json_scalar(r.get("batch").unwrap_or(&Json::Null)),
                    json_scalar(r.get("shard").unwrap_or(&Json::Null))
                )),
            ),
            (
                "category",
                r.get("category").cloned().unwrap_or(Json::Null),
            ),
            ("argc", tc.get("argc").cloned().unwrap_or(Json::Null)),
            (
                "arg_kinds",
                tc.get("arg_kinds").cloned().unwrap_or_else(|| Json::Arr(vec![])),
            ),
            ("has_call", Json::Bool(true)),
            ("line_ret", r.get("line_ret").cloned().unwrap_or(Json::Null)),
            ("line_kind", r.get("line_kind").cloned().unwrap_or(Json::Null)),
            (
                "is_data",
                Json::Bool(r.get("is_data").map(|v| v.truthy()).unwrap_or(false)),
            ),
            ("state", Json::str("success")),
            ("pass_key", r.get("key").cloned().unwrap_or(Json::Null)),
        ]));
    }
    per_base
}

fn none_kinds_compatible(a: &str, b: &str) -> bool {
    if a == b || a == "var" || b == "var" {
        return true;
    }
    let scalar = |k: &str| matches!(k, "zero" | "nonzero-const" | "var");
    let pointer = |k: &str| matches!(k, "buf" | "string");
    (scalar(a) && scalar(b)) || (pointer(a) && pointer(b))
}

pub fn build_strong_proof_map(
    rows_by_base: &RowsByBase,
    entries: &[Json],
    results: &Json,
) -> (BTreeMap<(String, String), Json>, Vec<Json>) {
    let mut proof_map: BTreeMap<(String, String), Json> = BTreeMap::new();
    let mut skipped = Vec::new();
    for e in entries {
        let module_raw = fs(e, "module").unwrap_or("");
        let module = module_raw.to_lowercase();
        let live = live_mod(results, module_raw);
        let base = match live.and_then(|m| resolve_qemu_pass_base(m, fs(e, "name").unwrap_or(""))) {
            Some(b) => b,
            None => {
                skipped.push(obj(vec![
                    ("module", Json::str(module_raw)),
                    (
                        "name",
                        e.get("name").cloned().unwrap_or(Json::Null),
                    ),
                    ("reason", Json::str("no-live-export")),
                ]));
                continue;
            }
        };
        let key = (module, base);
        let rows = rows_by_base.get(&key).cloned().unwrap_or_default();
        let tc = e.get("test_call").cloned().unwrap_or(Json::Obj(vec![]));
        let tc_argc = fi(&tc, "argc");
        let tc_kinds = arg_kinds_of(&tc);
        let matched = rows.iter().find(|r| {
            matches!(
                fs(r, "category"),
                Some("user-direct") | Some("user-direct-already-pass")
            ) && r.get("has_call").map(|v| v.truthy()).unwrap_or(false)
                && fi(r, "argc") == tc_argc
                && arg_kinds_of(r) == tc_kinds
        });
        let matched = match matched {
            Some(m) => m.clone(),
            None => {
                skipped.push(obj(vec![
                    ("module", Json::str(module_raw)),
                    (
                        "name",
                        e.get("name").cloned().unwrap_or(Json::Null),
                    ),
                    ("reason", Json::str("no-matching-measured-row")),
                ]));
                continue;
            }
        };
        let bad = rows.iter().any(|r| {
            if fi(r, "argc") != tc_argc {
                return true;
            }
            let other = arg_kinds_of(r);
            if Some(other.len() as i64) != tc_argc {
                return true;
            }
            !other
                .iter()
                .zip(tc_kinds.iter())
                .all(|(a, b)| none_kinds_compatible(a, b))
        });
        if bad {
            skipped.push(obj(vec![
                ("module", Json::str(module_raw)),
                ("name", e.get("name").cloned().unwrap_or(Json::Null)),
                ("reason", Json::str("rows-disagree")),
            ]));
            continue;
        }
        proof_map.insert(
            key,
            obj(vec![
                ("module", Json::str(module_raw)),
                ("name", e.get("name").cloned().unwrap_or(Json::Null)),
                ("lane", e.get("lane").cloned().unwrap_or(Json::Null)),
                (
                    "proof",
                    e.get("proof").cloned().unwrap_or_else(|| Json::Arr(vec![])),
                ),
                (
                    "test_call",
                    obj(vec![
                        ("argc", tc.get("argc").cloned().unwrap_or(Json::Null)),
                        (
                            "arg_kinds",
                            Json::Arr(tc_kinds.iter().map(|k| Json::str(k)).collect()),
                        ),
                    ]),
                ),
                (
                    "observations",
                    e.get("observations")
                        .cloned()
                        .unwrap_or_else(|| Json::Arr(vec![])),
                ),
                (
                    "matched_test",
                    matched.get("test").cloned().unwrap_or(Json::Null),
                ),
            ]),
        );
    }
    (proof_map, skipped)
}

// ---------------------------------------------------------------------------
// promotions (infer_rules)
// ---------------------------------------------------------------------------

fn real_arg_evidence_valid(
    arg_kinds: &[String],
    line_ret: Option<&str>,
    line_kind: Option<&str>,
    evidence: &Json,
) -> bool {
    let tags = match evidence.as_arr() {
        Some(a) => a,
        None => return false,
    };
    for tag_json in tags {
        let tag = tag_json.as_str().unwrap_or("");
        match tag {
            "retval-asserted" => {
                if !line_kind.map(|k| k.starts_with("assertion")).unwrap_or(false) {
                    return false;
                }
            }
            "retval-used" => {
                let ok = line_ret.map(is_identifier).unwrap_or(false)
                    || line_kind.map(|k| k.starts_with("assertion")).unwrap_or(false);
                if !ok {
                    return false;
                }
            }
            "buf-readback" | "buf-write-observed" => {
                if !arg_kinds.iter().any(|k| k == "buf") {
                    return false;
                }
            }
            "string-content" => {
                if !arg_kinds.iter().any(|k| k == "string") {
                    return false;
                }
            }
            "handle-from-real-api" => {
                if !arg_kinds.iter().any(|k| k == "var") {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn qemu_pass_thunk_blocked(evidence: &[String]) -> bool {
    evidence.iter().any(|t| {
        t.contains("tailcall-alias")
            || t.contains("forwarder")
            || (t.contains("thunk") && t != "owncode:thunk-kernel")
    })
}

fn state_ok(v: &Json) -> bool {
    matches!(v.get("state"), None | Some(Json::Null)) || fs(v, "state") == Some("success")
}

fn sorted_entries(results: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for mod_ in sorted_keys(results) {
        for key in results.get(&mod_).map(sorted_keys).unwrap_or_default() {
            out.push((mod_.clone(), key));
        }
    }
    out
}

fn promote_low(
    results: &mut Json,
    mod_: &str,
    key: &str,
    tags: &[&str],
    set_source_inferred: bool,
) {
    if let Some(e) = results.get_mut(mod_).and_then(|m| m.get_mut(key)) {
        let mut evidence = evidence_of(e);
        for tag in tags {
            if !evidence.iter().any(|t| t == tag) {
                evidence.push(tag.to_string());
            }
        }
        e.set("sig_confidence", Json::str("medium"));
        if set_source_inferred {
            e.set("sig_source", Json::str("inferred"));
        }
        set_evidence(e, evidence);
    }
}

pub fn apply_fresh_qemu_pass_promotion(
    results: &mut Json,
    verified: &VerifiedMap,
    exclude: &HashSet<(String, String)>,
) -> Vec<Json> {
    let mut changes = Vec::new();
    for (mod_, key) in sorted_entries(results) {
        if exclude.contains(&(mod_.clone(), key.clone())) {
            continue;
        }
        let entry = match results.get(&mod_).and_then(|m| m.get(&key)).cloned() {
            Some(e) => e,
            None => continue,
        };
        if fs(&entry, "sig_confidence") != Some("low") {
            continue;
        }
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        if fs(&entry, "sig_source") != Some("inferred") {
            continue;
        }
        let (ret, _types, argc) = parse_prototype(
            fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        let argc = match argc {
            Some(a) => a as i64,
            None => continue,
        };
        let evidence = evidence_of(&entry);
        let v = match verified.get(&(mod_.to_lowercase(), key.clone())) {
            Some(v) if v.truthy() => v.clone(),
            _ => continue,
        };
        if !state_ok(&v) {
            continue;
        }
        if !matches!(
            fs(&v, "category"),
            Some("user-direct") | Some("user-direct-already-pass")
        ) {
            continue;
        }
        if v.get("is_data").map(|x| x.truthy()).unwrap_or(false) {
            continue;
        }
        if !v.get("has_call").map(|x| x.truthy()).unwrap_or(false) {
            continue;
        }
        if let Some(va) = fi(&v, "argc") {
            if va != argc {
                continue;
            }
        }
        let arg_kinds = arg_kinds_of(&v);
        if qemu_call_is_weak_all_zero(&arg_kinds) {
            continue;
        }
        if qemu_call_is_weak_void_zero_scalars(ret.as_deref(), &arg_kinds, fs(&v, "line_ret")) {
            continue;
        }
        let (is_real, strength, _) = qemu_call_realness(
            &arg_kinds,
            fs(&v, "line_ret"),
            fs(&v, "line_kind"),
            ret.as_deref(),
        );
        if !is_real {
            continue;
        }
        let real_evidence = v.get("real_arg_evidence").cloned();
        let harness_ok = match &real_evidence {
            Some(ev) if !matches!(ev, Json::Null) => real_arg_evidence_valid(
                &arg_kinds,
                fs(&v, "line_ret"),
                fs(&v, "line_kind"),
                ev,
            ),
            _ => false,
        };
        let (strength, mechanism, tags): (&str, &str, [&str; 2]) = if harness_ok {
            (
                "strong",
                "qemu-pass-fresh-real-arg",
                ["v5:source:engine:qemu-pass-fresh", "round4:qemu-pass-real-arg"],
            )
        } else {
            (
                strength,
                "qemu-pass-fresh",
                ["v5:source:engine:qemu-pass-fresh", "round3:qemu-pass"],
            )
        };
        if evidence
            .iter()
            .any(|t| NAND_BLOCK.iter().any(|b| t.contains(b)))
        {
            continue;
        }
        if qemu_pass_thunk_blocked(&evidence) {
            continue;
        }
        if stream_entry_verb(&key).is_some() {
            continue;
        }
        if argc == 0 && has_caller_setup(&evidence) {
            continue;
        }
        let mut change = obj(vec![
            ("module", Json::str(&mod_)),
            ("export", Json::str(&key)),
            ("mechanism", Json::str(mechanism)),
            ("qemu_test", v.get("test").cloned().unwrap_or(Json::Null)),
            ("qemu_argc", v.get("argc").cloned().unwrap_or(Json::Null)),
            (
                "qemu_arg_kinds",
                Json::Arr(arg_kinds.iter().map(|k| Json::str(k)).collect()),
            ),
            (
                "qemu_line_ret",
                v.get("line_ret").cloned().unwrap_or(Json::Null),
            ),
            ("realness", Json::str(strength)),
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
                Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
            ),
        ]);
        if harness_ok {
            change.set("real_arg_evidence", real_evidence.clone().unwrap());
        }
        changes.push(change);
        promote_low(results, &mod_, &key, &tags, false);
    }
    changes
}

pub fn apply_fresh_qemu_driver_call_promotion(
    results: &mut Json,
    verified: &VerifiedMap,
    exclude: &HashSet<(String, String)>,
) -> Vec<Json> {
    let mut changes = Vec::new();
    for (mod_, key) in sorted_entries(results) {
        if exclude.contains(&(mod_.clone(), key.clone())) {
            continue;
        }
        let entry = match results.get(&mod_).and_then(|m| m.get(&key)).cloned() {
            Some(e) => e,
            None => continue,
        };
        if !matches!(fs(&entry, "sig_confidence"), Some("low") | Some("none")) {
            continue;
        }
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        let (ret, _types, argc) = parse_prototype(
            fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        let argc = match argc {
            Some(a) => a as i64,
            None => continue,
        };
        let evidence = evidence_of(&entry);
        let v = match verified.get(&(mod_.to_lowercase(), key.clone())) {
            Some(v) if v.truthy() => v.clone(),
            _ => continue,
        };
        if !state_ok(&v) {
            continue;
        }
        if !matches!(
            fs(&v, "category"),
            Some("driver-open") | Some("driver-wrapper")
        ) {
            continue;
        }
        if v.get("is_data").map(|x| x.truthy()).unwrap_or(false) {
            continue;
        }
        if !v.get("has_call").map(|x| x.truthy()).unwrap_or(false) {
            continue;
        }
        if let Some(va) = fi(&v, "argc") {
            if va != argc {
                continue;
            }
        }
        let arg_kinds = arg_kinds_of(&v);
        if qemu_call_is_weak_all_zero(&arg_kinds) {
            continue;
        }
        if qemu_call_is_weak_void_zero_scalars(ret.as_deref(), &arg_kinds, fs(&v, "line_ret")) {
            continue;
        }
        let (is_real, strength, _) = qemu_call_realness(
            &arg_kinds,
            fs(&v, "line_ret"),
            fs(&v, "line_kind"),
            ret.as_deref(),
        );
        if !is_real {
            continue;
        }
        if evidence
            .iter()
            .any(|t| NAND_BLOCK.iter().any(|b| t.contains(b)))
        {
            continue;
        }
        if evidence.iter().any(|t| {
            t.contains("thunk") || t.contains("tailcall-alias") || t.contains("forwarder")
        }) {
            continue;
        }
        if argc == 0 && has_caller_setup(&evidence) {
            continue;
        }
        if fs(&v, "category") == Some("driver-open") {
            if !evidence.iter().any(|t| t == "v5:source:stream-contract") {
                continue;
            }
        } else {
            if evidence.iter().any(|t| t == "v5:source:stream-contract") {
                continue;
            }
            if stream_entry_verb(&key).is_some() {
                continue;
            }
        }
        if fs(&entry, "sig_confidence") == Some("none") {
            let observed = fs(&v, "line_ret").map(is_identifier).unwrap_or(false)
                || fs(&v, "line_kind")
                    .map(|k| k.starts_with("assertion"))
                    .unwrap_or(false);
            if !observed {
                continue;
            }
        }
        let tags = ["v5:source:engine:qemu-pass-driver", "round19:qemu-driver-call"];
        changes.push(obj(vec![
            ("module", Json::str(&mod_)),
            ("export", Json::str(&key)),
            ("mechanism", Json::str("qemu-pass-fresh-driver-call")),
            ("qemu_test", v.get("test").cloned().unwrap_or(Json::Null)),
            (
                "qemu_category",
                v.get("category").cloned().unwrap_or(Json::Null),
            ),
            ("qemu_argc", v.get("argc").cloned().unwrap_or(Json::Null)),
            (
                "qemu_arg_kinds",
                Json::Arr(arg_kinds.iter().map(|k| Json::str(k)).collect()),
            ),
            (
                "qemu_line_ret",
                v.get("line_ret").cloned().unwrap_or(Json::Null),
            ),
            ("realness", Json::str(strength)),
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
        ]));
        promote_low(results, &mod_, &key, &tags, true);
    }
    changes
}

fn qemu_forwarder_lane_ok(entry: &Json, v: &Json) -> bool {
    if fs(entry, "sig_confidence") != Some("low") {
        return false;
    }
    if fs(entry, "export_kind") == Some("data") {
        return false;
    }
    if fs(entry, "sig_source") != Some("inferred") {
        return false;
    }
    let evidence = evidence_of(entry);
    if evidence
        .iter()
        .any(|t| QEMU_FORWARDER_BLOCK.iter().any(|b| t.contains(b)))
    {
        return false;
    }
    if evidence
        .iter()
        .any(|t| t.contains("thunk") || t.contains("tailcall-alias"))
    {
        return false;
    }
    if !state_ok(v) {
        return false;
    }
    if fs(v, "category") != Some("forwarder-via-target") {
        return false;
    }
    if v.get("is_data").map(|x| x.truthy()).unwrap_or(false) {
        return false;
    }
    if !v.get("has_call").map(|x| x.truthy()).unwrap_or(false) {
        return false;
    }
    true
}

fn forwarder_return_observed(ret: Option<&str>, line_ret: Option<&str>) -> bool {
    if ret == Some("void") {
        return false;
    }
    match line_ret {
        Some(s) => !is_hex_literal(s),
        None => false,
    }
}

fn is_hex_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] != b'0' {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() && (bytes[i] == b'x' || bytes[i] == b'X' || bytes[i].is_ascii_hexdigit())
    {
        i += 1;
    }
    while i < bytes.len() && matches!(bytes[i], b'u' | b'U' | b'l' | b'L') {
        i += 1;
    }
    i == bytes.len()
}

pub fn apply_fresh_qemu_pass_forwarder_promotion(
    results: &mut Json,
    verified: &VerifiedMap,
    exclude: &HashSet<(String, String)>,
) -> Vec<Json> {
    let mut changes = Vec::new();
    let mut promote = |results: &mut Json,
                       changes: &mut Vec<Json>,
                       mod_: &str,
                       key: &str,
                       v: &Json,
                       side: &str| {
        let entry = match results.get(mod_).and_then(|m| m.get(key)).cloned() {
            Some(e) => e,
            None => return,
        };
        if !qemu_forwarder_lane_ok(&entry, v) {
            return;
        }
        let (ret, _types, argc) = parse_prototype(
            fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        let argc = match argc {
            Some(a) => a as i64,
            None => return,
        };
        if let Some(va) = fi(v, "argc") {
            if va != argc {
                return;
            }
        }
        let arg_kinds = arg_kinds_of(v);
        if qemu_call_is_weak_all_zero(&arg_kinds) {
            return;
        }
        if qemu_call_is_weak_void_zero_scalars(ret.as_deref(), &arg_kinds, fs(v, "line_ret")) {
            return;
        }
        let (is_real, strength, _) = qemu_call_realness(
            &arg_kinds,
            fs(v, "line_ret"),
            fs(v, "line_kind"),
            ret.as_deref(),
        );
        if !is_real {
            return;
        }
        if !forwarder_return_observed(ret.as_deref(), fs(v, "line_ret")) {
            return;
        }
        let evidence = evidence_of(&entry);
        if stream_entry_verb(key).is_some() {
            return;
        }
        if argc == 0 && has_caller_setup(&evidence) {
            return;
        }
        let tags = ["v5:source:engine:qemu-pass-fresh", "round9:qemu-pass-forwarder"];
        changes.push(obj(vec![
            ("module", Json::str(mod_)),
            ("export", Json::str(key)),
            ("mechanism", Json::str("qemu-pass-fresh-forwarder")),
            ("forwarder_side", Json::str(side)),
            ("qemu_test", v.get("test").cloned().unwrap_or(Json::Null)),
            ("qemu_argc", v.get("argc").cloned().unwrap_or(Json::Null)),
            (
                "qemu_arg_kinds",
                Json::Arr(arg_kinds.iter().map(|k| Json::str(k)).collect()),
            ),
            (
                "qemu_line_ret",
                v.get("line_ret").cloned().unwrap_or(Json::Null),
            ),
            ("realness", Json::str(strength)),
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
                Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
            ),
        ]));
        promote_low(results, mod_, key, &tags, false);
    };
    for (mod_, key) in sorted_entries(results) {
        if exclude.contains(&(mod_.clone(), key.clone())) {
            continue;
        }
        let v = match verified.get(&(mod_.to_lowercase(), key.clone())) {
            Some(v) if v.truthy() => v.clone(),
            _ => continue,
        };
        promote(results, &mut changes, &mod_, &key, &v, "source");
    }
    for (mod_, key) in sorted_entries(results) {
        if exclude.contains(&(mod_.clone(), key.clone())) {
            continue;
        }
        let v = match verified.get(&(mod_.to_lowercase(), key.clone())) {
            Some(v) if v.truthy() && fs(v, "category") == Some("forwarder-via-target") => {
                v.clone()
            }
            _ => continue,
        };
        let src_entry = match results.get(&mod_).and_then(|m| m.get(&key)).cloned() {
            Some(e) => e,
            None => continue,
        };
        let (target_mod, target_name) =
            match forwarder_target_from_tags(&evidence_of(&src_entry), &mod_) {
                Some(e) => e,
                None => continue,
            };
        let target_name = target_name.unwrap_or_else(|| key.clone());
        let real_mod = if results.get(&target_mod).is_some() {
            target_mod.clone()
        } else {
            target_mod.to_lowercase()
        };
        if results
            .get(&real_mod)
            .and_then(|m| m.get(&target_name))
            .is_none()
        {
            continue;
        }
        if exclude.contains(&(real_mod.clone(), target_name.clone())) {
            continue;
        }
        if real_mod == mod_ && target_name == key {
            continue;
        }
        promote(results, &mut changes, &real_mod, &target_name, &v, "target");
    }
    changes
}

pub fn apply_fresh_qemu_pass_none_promotion(
    results: &mut Json,
    rows_by_base: &RowsByBase,
    strong_proof: &BTreeMap<(String, String), Json>,
    exclude: &HashSet<(String, String)>,
) -> Vec<Json> {
    let mut changes = Vec::new();
    for ((mod_lower, base), entry) in strong_proof {
        let lane = fs(entry, "lane").unwrap_or("");
        if lane != "strong" && lane != "twin" {
            continue;
        }
        let mut live: Option<(String, Json)> = None;
        for (mk, recs) in results.fields() {
            if mk.to_lowercase() == *mod_lower {
                if let Some(e) = recs.get(base) {
                    live = Some((mk.clone(), e.clone()));
                    break;
                }
            }
        }
        let (live_mod, live_entry) = match live {
            Some(v) => v,
            None => continue,
        };
        if exclude.contains(&(live_mod.clone(), base.clone())) {
            continue;
        }
        if fs(&live_entry, "sig_confidence") != Some("none") {
            continue;
        }
        if fs(&live_entry, "export_kind") == Some("data") {
            continue;
        }
        if fs(&live_entry, "sig_source") != Some("unknown") {
            continue;
        }
        let (ret, types, filed_argc) = parse_prototype(
            fs(&live_entry, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        if filed_argc != Some(0) || !types.is_empty() {
            continue;
        }
        let evidence = evidence_of(&live_entry);
        if evidence
            .iter()
            .any(|t| NAND_BLOCK.iter().any(|b| t.contains(b)))
        {
            continue;
        }
        if evidence
            .iter()
            .any(|t| t.contains("tailcall-alias") || t.contains("forwarder"))
        {
            continue;
        }
        if lane == "strong" && evidence.iter().any(|t| t.contains("thunk")) {
            continue;
        }
        if stream_entry_verb(base).is_some() {
            continue;
        }
        let test_call = entry.get("test_call").cloned().unwrap_or(Json::Obj(vec![]));
        let argc = match fi(&test_call, "argc") {
            Some(a) if a >= 1 => a,
            _ => continue,
        };
        let arg_kinds = arg_kinds_of(&test_call);
        if arg_kinds.len() as i64 != argc {
            continue;
        }
        let rows = rows_by_base
            .get(&(mod_lower.clone(), base.clone()))
            .cloned()
            .unwrap_or_default();
        let matched = rows.iter().find(|r| {
            r.get("has_call").map(|v| v.truthy()).unwrap_or(false)
                && matches!(
                    fs(r, "category"),
                    Some("user-direct") | Some("user-direct-already-pass")
                )
                && fi(r, "argc") == Some(argc)
                && arg_kinds_of(r) == arg_kinds
        });
        let matched = match matched {
            Some(m) => m.clone(),
            None => continue,
        };
        let (is_real, _, _) = qemu_call_realness(
            &arg_kinds,
            fs(&matched, "line_ret"),
            fs(&matched, "line_kind"),
            ret.as_deref(),
        );
        if !is_real {
            continue;
        }
        let corroborated = rows.iter().all(|r| {
            if fi(r, "argc") != Some(argc) {
                return false;
            }
            let other = arg_kinds_of(r);
            other.len() as i64 == argc
                && other
                    .iter()
                    .zip(arg_kinds.iter())
                    .all(|(a, b)| none_kinds_compatible(a, b))
        });
        if !corroborated {
            continue;
        }
        let proof: Vec<String> = farr(entry, "proof")
            .iter()
            .filter_map(|p| p.as_str().map(|s| s.to_string()))
            .collect();
        let n_obs = farr(entry, "observations").len();
        let (mechanism, tags): (&str, [&str; 2]) = if lane == "strong" {
            if proof.is_empty() {
                continue;
            }
            let shape_ok = proof.iter().all(|tag| {
                match tag.as_str() {
                    "out-write" => arg_kinds.iter().any(|k| k == "buf"),
                    "retval-asserted" => {
                        fs(&matched, "line_ret").map(is_identifier).unwrap_or(false)
                    }
                    "retval-input-dependent" => {
                        fs(&matched, "line_ret").map(is_identifier).unwrap_or(false)
                            && n_obs >= 2
                    }
                    "null-differential" => n_obs >= 2,
                    _ => false,
                }
            });
            if !shape_ok {
                continue;
            }
            (
                "qemu-pass-fresh-none-strong",
                ["v5:source:engine:qemu-pass-none", "round17:qemu-pass-none-strong"],
            )
        } else {
            if proof != ["twin-agreement".to_string()] {
                continue;
            }
            (
                "qemu-pass-fresh-none-twin",
                ["v5:source:engine:qemu-pass-none", "round17:qemu-pass-none-twin"],
            )
        };
        let mut proto_types: Vec<&str> = Vec::new();
        let mut build_ok = true;
        for kind in &arg_kinds {
            match kind.as_str() {
                "zero" | "nonzero-const" | "var" => proto_types.push("DWORD"),
                "buf" | "string" => proto_types.push("LPVOID"),
                _ => {
                    build_ok = false;
                    break;
                }
            }
        }
        if !build_ok || proto_types.is_empty() {
            continue;
        }
        let new_proto = format!(
            "DWORD {}({});",
            base,
            proto_types
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{t} a{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let mut twin_info: Option<(String, Json)> = None;
        if lane == "twin" {
            let twin_mod = if live_mod.to_lowercase().starts_with("k.") {
                live_mod[2..].to_string()
            } else {
                format!("k.{live_mod}")
            };
            let mut twin_entry: Option<Json> = None;
            for (mk, recs) in results.fields() {
                if mk.to_lowercase() == twin_mod.to_lowercase() {
                    if let Some(e) = recs.get(base) {
                        twin_entry = Some(e.clone());
                        break;
                    }
                }
            }
            let twin_entry = match twin_entry {
                Some(e) => e,
                None => continue,
            };
            if !matches!(
                fs(&twin_entry, "sig_confidence"),
                Some("high") | Some("medium")
            ) {
                continue;
            }
            if fs(&twin_entry, "prototype").unwrap_or("") != new_proto {
                continue;
            }
            twin_info = Some((twin_mod, twin_entry));
        }
        let mut change = obj(vec![
            ("module", Json::str(&live_mod)),
            ("export", Json::str(base)),
            ("mechanism", Json::str(mechanism)),
            (
                "qemu_test",
                matched.get("test").cloned().unwrap_or(Json::Null),
            ),
            ("qemu_argc", Json::int(argc)),
            (
                "qemu_arg_kinds",
                Json::Arr(arg_kinds.iter().map(|k| Json::str(k)).collect()),
            ),
            (
                "qemu_line_ret",
                matched.get("line_ret").cloned().unwrap_or(Json::Null),
            ),
            (
                "proof",
                Json::Arr(proof.iter().map(|p| Json::str(p)).collect()),
            ),
            (
                "old_prototype",
                live_entry.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", Json::str("none")),
            ("new_tier", Json::str("medium")),
            (
                "tags_added",
                Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
            ),
        ]);
        if let Some((twin_mod, twin_entry)) = &twin_info {
            change.set("twin_module", Json::str(twin_mod));
            change.set(
                "twin_prototype",
                twin_entry.get("prototype").cloned().unwrap_or(Json::Null),
            );
        }
        changes.push(change);
        if let Some(e) = results.get_mut(&live_mod).and_then(|m| m.get_mut(base)) {
            let mut ev = evidence_of(e);
            for tag in tags {
                if !ev.iter().any(|t| t == tag) {
                    ev.push(tag.to_string());
                }
            }
            e.set("prototype", Json::str(&new_proto));
            e.set("sig_confidence", Json::str("medium"));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, ev);
        }
    }
    changes
}

/// `apply_qemu_pass_to_results` with already-loaded documents.
/// `strong` = (entries, path string) when the strong-proof file
/// exists.
pub fn apply_qemu_pass_to_results(
    results: &mut Json,
    calls: &[Json],
    evidence_path_str: &str,
    strong: Option<(&[Json], &str)>,
) -> (Vec<Json>, Json) {
    let verified = build_qemu_pass_verified(calls, results);
    let exclude: HashSet<(String, String)> = HashSet::new();
    let mut changes = apply_fresh_qemu_pass_promotion(results, &verified, &exclude);
    let forwarder_changes =
        apply_fresh_qemu_pass_forwarder_promotion(results, &verified, &exclude);
    let n_forwarder = forwarder_changes.len();
    changes.extend(forwarder_changes);
    let twin_changes = apply_measured_twin_promotion(results, &verified, &exclude);
    let n_twin = twin_changes.len();
    changes.extend(twin_changes);
    let driver_changes =
        apply_fresh_qemu_driver_call_promotion(results, &verified, &exclude);
    let n_driver = driver_changes.len();
    changes.extend(driver_changes);
    let mut none_lane_summary = obj(vec![
        ("applied", Json::Bool(false)),
        ("reason", Json::str("no-strong-proof-file")),
    ]);
    let mut none_changes: Vec<Json> = Vec::new();
    if let Some((strong_entries, sp_str)) = strong {
        let rows_by_base = build_qemu_pass_rows_by_base(calls, results);
        let (proof_map, skipped) =
            build_strong_proof_map(&rows_by_base, strong_entries, results);
        none_changes =
            apply_fresh_qemu_pass_none_promotion(results, &rows_by_base, &proof_map, &exclude);
        let strong_n = none_changes
            .iter()
            .filter(|c| fs(c, "mechanism") == Some("qemu-pass-fresh-none-strong"))
            .count();
        let twin_n = none_changes
            .iter()
            .filter(|c| fs(c, "mechanism") == Some("qemu-pass-fresh-none-twin"))
            .count();
        none_lane_summary = obj(vec![
            ("applied", Json::Bool(true)),
            ("strong_proof_path", Json::str(sp_str)),
            ("entries", Json::int(strong_entries.len() as i64)),
            ("matched_entries", Json::int(proof_map.len() as i64)),
            ("skipped", Json::Arr(skipped)),
            ("changes", Json::int(none_changes.len() as i64)),
            ("strong_changes", Json::int(strong_n as i64)),
            ("twin_changes", Json::int(twin_n as i64)),
        ]);
    }
    changes.extend(none_changes);
    let summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("evidence_path", Json::str(evidence_path_str)),
        ("rows", Json::int(calls.len() as i64)),
        (
            "rows_with_call",
            Json::int(
                calls
                    .iter()
                    .filter(|r| !matches!(r.get("test_call"), None | Some(Json::Null)))
                    .count() as i64,
            ),
        ),
        ("verified_entries", Json::int(verified.len() as i64)),
        ("changes", Json::int(changes.len() as i64)),
        ("forwarder_changes", Json::int(n_forwarder as i64)),
        ("measured_twin_changes", Json::int(n_twin as i64)),
        ("driver_changes", Json::int(n_driver as i64)),
        ("none_lane", none_lane_summary),
    ]);
    (changes, summary)
}

// ---------------------------------------------------------------------------
// qemu_arity
// ---------------------------------------------------------------------------

fn build_measured(calls: &[Json], results: &Json, kind: Option<&str>) -> MeasuredArgc {
    let mut measured: MeasuredArgc = HashMap::new();
    for r in calls {
        if let Some(kind) = kind {
            if fs(r, "kind").unwrap_or("consumption") != kind {
                continue;
            }
        }
        let module_raw = fs(r, "module").unwrap_or("");
        let module = module_raw.to_lowercase();
        let live = live_mod(results, module_raw);
        let base = match live.and_then(|m| resolve_qemu_pass_base(m, fs(r, "name").unwrap_or(""))) {
            Some(b) => b,
            None => continue,
        };
        let observed = fi(r, "observed_argc").unwrap_or(0);
        let key = (module, base);
        if observed > measured.get(&key).copied().unwrap_or(-1) {
            measured.insert(key, observed);
        }
    }
    measured
}

pub fn build_qemu_arity_measured(calls: &[Json], results: &Json) -> MeasuredArgc {
    build_measured(calls, results, None)
}

pub fn apply_qemu_arity_guard(
    results: &mut Json,
    calls: &[Json],
    evidence_path_str: &str,
) -> (Vec<Json>, Json) {
    let measured = build_measured(calls, results, Some("consumption"));
    let capacity = build_measured(calls, results, Some("capacity"));
    let mut changes = Vec::new();
    let mut capacity_changes = 0i64;
    let find_entry = |results: &Json, module: &str, base: &str| -> Option<(String, Json)> {
        if let Some(e) = results.get(module).and_then(|m| m.get(base)) {
            return Some((module.to_string(), e.clone()));
        }
        for (mk, mv) in results.fields() {
            if mk.to_lowercase() == module {
                if let Some(e) = mv.get(base) {
                    return Some((mk.clone(), e.clone()));
                }
            }
        }
        None
    };
    let mut measured_sorted: Vec<(&(String, String), &i64)> = measured.iter().collect();
    measured_sorted.sort();
    for ((module, base), n) in measured_sorted {
        let (mod_key, entry) = match find_entry(results, module, base) {
            Some(v) => v,
            None => continue,
        };
        let (_r, _t, filed) = parse_prototype(
            fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        let filed = match filed {
            Some(f) => f as i64,
            None => continue,
        };
        if *n <= filed {
            continue;
        }
        if fs(&entry, "sig_confidence") != Some("medium") {
            continue;
        }
        if let Some(e) = results.get_mut(&mod_key).and_then(|m| m.get_mut(base)) {
            e.set("sig_confidence", Json::str("low"));
            let mut evidence = evidence_of(e);
            let tag = format!("qemu:arity-measured-{n}");
            if !evidence.contains(&tag) {
                evidence.push(tag);
            }
            set_evidence(e, evidence);
        }
        changes.push(obj(vec![
            ("module", Json::str(module)),
            ("export", Json::str(base)),
            ("old_tier", Json::str("medium")),
            ("new_tier", Json::str("low")),
            ("filed_argc", Json::int(filed)),
            ("measured_argc", Json::int(*n)),
            ("kind", Json::str("consumption")),
            ("reason", Json::str("measured-arity-r8")),
        ]));
    }
    let mut capacity_sorted: Vec<(&(String, String), &i64)> = capacity.iter().collect();
    capacity_sorted.sort();
    for ((module, base), cap) in capacity_sorted {
        let (mod_key, entry) = match find_entry(results, module, base) {
            Some(v) => v,
            None => continue,
        };
        let (_r, _t, filed) = parse_prototype(
            fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        let filed = match filed {
            Some(f) => f as i64,
            None => continue,
        };
        if filed <= *cap {
            continue;
        }
        if fs(&entry, "sig_confidence") != Some("medium") {
            continue;
        }
        if let Some(e) = results.get_mut(&mod_key).and_then(|m| m.get_mut(base)) {
            e.set("sig_confidence", Json::str("low"));
            let mut evidence = evidence_of(e);
            let tag = format!("qemu:arity-capacity-{cap}");
            if !evidence.contains(&tag) {
                evidence.push(tag);
            }
            set_evidence(e, evidence);
        }
        changes.push(obj(vec![
            ("module", Json::str(module)),
            ("export", Json::str(base)),
            ("old_tier", Json::str("medium")),
            ("new_tier", Json::str("low")),
            ("filed_argc", Json::int(filed)),
            ("measured_argc", Json::int(*cap)),
            ("kind", Json::str("capacity")),
            ("reason", Json::str("measured-capacity-r19")),
        ]));
        capacity_changes += 1;
    }
    let summary = obj(vec![
        ("applied", Json::Bool(true)),
        ("evidence_path", Json::str(evidence_path_str)),
        ("rows", Json::int(calls.len() as i64)),
        ("measured_entries", Json::int(measured.len() as i64)),
        ("capacity_entries", Json::int(capacity.len() as i64)),
        ("changes", Json::int(changes.len() as i64)),
        ("capacity_changes", Json::int(capacity_changes)),
    ]);
    (changes, summary)
}

// ---------------------------------------------------------------------------
// slot passthrough / suspend enum / split adjudication
// ---------------------------------------------------------------------------

use crate::layers_misc::parse_prototype_argc;
use crate::layers_twin::twin_fingerprint;

fn simple_prototype_argc(prototype: &str) -> Option<i64> {
    let text = prototype.trim().trim_end_matches(';').trim();
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open {
        return None;
    }
    let inner = text[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some(0);
    }
    let mut argc = 0i64;
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() || part == "..." {
            continue;
        }
        argc += 1;
    }
    Some(argc)
}

fn kind_prototype(name: &str, arg_kinds: &[String]) -> Option<String> {
    let mut types = Vec::new();
    for kind in arg_kinds {
        types.push(match kind.as_str() {
            "zero" | "nonzero-const" | "var" => "DWORD",
            "buf" | "string" => "LPVOID",
            _ => return None,
        });
    }
    if types.is_empty() {
        return None;
    }
    Some(format!(
        "DWORD {}({});",
        name,
        types
            .iter()
            .enumerate()
            .map(|(i, t)| format!("{t} a{i}"))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn owncode_indirect_join(own: Option<&Json>, forwarded: &[i64]) -> bool {
    let own = match own.filter(|o| o.truthy()) {
        Some(o) => o,
        None => return false,
    };
    let call_live = farr(own, "call_live");
    let call_origin = farr(own, "call_arg_origin");
    if call_live.len() != call_origin.len() {
        return false;
    }
    let mut indirect: Vec<(&Json, &Json)> = Vec::new();
    for (live_row, org_row) in call_live.iter().zip(call_origin.iter()) {
        let (tgt, live) = match live_row.as_arr() {
            Some(a) if a.len() >= 2 => (&a[0], &a[1]),
            _ => continue,
        };
        let org = match org_row.as_arr() {
            Some(a) if a.len() >= 2 => &a[1],
            _ => continue,
        };
        if matches!(tgt, Json::Null) {
            indirect.push((live, org));
        }
    }
    if indirect.len() != 1 {
        return false;
    }
    let (live, org) = indirect[0];
    let mut live_sorted: Vec<i64> = live
        .as_arr()
        .map(|a| a.iter().filter_map(|v| v.as_i64()).collect())
        .unwrap_or_default();
    live_sorted.sort_unstable();
    let mut fwd_sorted = forwarded.to_vec();
    fwd_sorted.sort_unstable();
    if live_sorted != fwd_sorted {
        return false;
    }
    let org_arr: Vec<Json> = org.as_arr().map(|a| a.to_vec()).unwrap_or_default();
    for j in forwarded {
        if *j as usize >= org_arr.len() || org_arr[*j as usize].as_i64() != Some(*j) {
            return false;
        }
    }
    true
}

pub fn apply_slot_passthrough_to_results(
    results: &mut Json,
    analyses: &[Json],
    entries: &[Json],
) -> Vec<Json> {
    let mut by_mod: HashMap<String, &Json> = HashMap::new();
    for a in analyses {
        by_mod
            .entry(fs(a, "module").unwrap_or("").to_lowercase())
            .or_insert(a);
    }
    let mut sorted: Vec<&Json> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        (
            fs(a, "module").unwrap_or("").to_lowercase(),
            fs(a, "name").unwrap_or("").to_string(),
        )
            .cmp(&(
                fs(b, "module").unwrap_or("").to_lowercase(),
                fs(b, "name").unwrap_or("").to_string(),
            ))
    });
    let mut changes = Vec::new();
    for entry in sorted {
        let mod_lower = fs(entry, "module").unwrap_or("").to_lowercase();
        let name = fs(entry, "name").unwrap_or("").to_string();
        let forwarded: Vec<i64> = farr(entry, "forwarded")
            .iter()
            .filter_map(|v| v.as_i64())
            .collect();
        let consumed = match fi(entry, "consumed") {
            Some(c) if c >= 1 => c,
            _ => continue,
        };
        let arg_kinds = arg_kinds_of(entry);
        if arg_kinds.len() as i64 != consumed {
            continue;
        }
        let mut live: Option<(String, Json)> = None;
        for (mk, recs) in results.fields() {
            if mk.to_lowercase() == mod_lower {
                if let Some(e) = recs.get(&name) {
                    live = Some((mk.clone(), e.clone()));
                    break;
                }
            }
        }
        let (live_mod, live_entry) = match live {
            Some(v) => v,
            None => continue,
        };
        if fs(&live_entry, "export_kind") == Some("data") {
            continue;
        }
        let old_tier = live_entry.get("sig_confidence").cloned().unwrap_or(Json::Null);
        if !matches!(fs(&live_entry, "sig_confidence"), Some("low") | Some("none")) {
            continue;
        }
        let evidence = evidence_of(&live_entry);
        if evidence.iter().any(|t| {
            ["forwarder", "tailcall-alias", "thunk"]
                .iter()
                .any(|b| t.contains(b))
        }) {
            continue;
        }
        let old_proto = fs(&live_entry, "prototype").unwrap_or("").to_string();
        let filed_argc = match simple_prototype_argc(&old_proto) {
            Some(f) if f < consumed => f,
            _ => continue,
        };
        let _ = filed_argc;
        let own = by_mod
            .get(&mod_lower)
            .and_then(|a| a.get("owncode"))
            .and_then(|oc| oc.get(&name));
        if !owncode_indirect_join(own, &forwarded) {
            continue;
        }
        let new_proto = match kind_prototype(&name, &arg_kinds) {
            Some(p) => p,
            None => continue,
        };
        let tags = [
            "v5:source:engine:qemu-slot-passthrough",
            "round18:qemu-slot-passthrough",
        ];
        changes.push(obj(vec![
            ("module", Json::str(&live_mod)),
            ("export", Json::str(&name)),
            ("mechanism", Json::str("qemu-slot-passthrough")),
            ("slot", entry.get("slot").cloned().unwrap_or(Json::Null)),
            (
                "forwarded",
                Json::Arr(forwarded.iter().map(|v| Json::int(*v)).collect()),
            ),
            ("consumed", Json::int(consumed)),
            ("qemu_argc", Json::int(consumed)),
            (
                "qemu_arg_kinds",
                Json::Arr(arg_kinds.iter().map(|k| Json::str(k)).collect()),
            ),
            (
                "callee_module",
                entry.get("callee_module").cloned().unwrap_or(Json::Null),
            ),
            (
                "callee_rva",
                entry.get("callee_rva").cloned().unwrap_or(Json::Null),
            ),
            (
                "observations",
                Json::Arr(
                    farr(entry, "observations")
                        .iter()
                        .map(|o| o.get("result_file").cloned().unwrap_or(Json::Null))
                        .collect(),
                ),
            ),
            ("old_prototype", Json::str(&old_proto)),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", old_tier),
            ("new_tier", Json::str("medium")),
            (
                "tags_added",
                Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
            ),
        ]));
        if let Some(e) = results.get_mut(&live_mod).and_then(|m| m.get_mut(&name)) {
            let mut ev = evidence_of(e);
            for tag in tags {
                if !ev.iter().any(|t| t == tag) {
                    ev.push(tag.to_string());
                }
            }
            e.set("prototype", Json::str(&new_proto));
            e.set("sig_confidence", Json::str("medium"));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, ev);
        }
    }
    changes
}

pub fn apply_suspend_enum_to_results(
    results: &mut Json,
    entries: &[Json],
) -> (Vec<Json>, Vec<Json>) {
    let mut changes = Vec::new();
    let mut skipped = Vec::new();
    let mut sorted: Vec<&Json> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        (
            fs(a, "dll").unwrap_or("").to_lowercase(),
            fs(a, "name").unwrap_or("").to_string(),
        )
            .cmp(&(
                fs(b, "dll").unwrap_or("").to_lowercase(),
                fs(b, "name").unwrap_or("").to_string(),
            ))
    });
    for entry in sorted {
        let dll = fs(entry, "dll").unwrap_or("").to_string();
        let prefix = fs(entry, "prefix").unwrap_or("").to_string();
        let name = fs(entry, "name").unwrap_or("").to_string();
        let flags = match entry.get("flags") {
            Some(v @ Json::Num(_)) => match v.as_i64() {
                Some(f) if f >= 0 => f,
                _ => {
                    skipped.push(obj(vec![
                        ("dll", Json::str(&dll)),
                        ("name", Json::str(&name)),
                        ("reason", Json::str("bad-flags")),
                    ]));
                    continue;
                }
            },
            _ => {
                skipped.push(obj(vec![
                    ("dll", Json::str(&dll)),
                    ("name", Json::str(&name)),
                    ("reason", Json::str("bad-flags")),
                ]));
                continue;
            }
        };
        if flags & 16 != 0 {
            skipped.push(obj(vec![
                ("dll", Json::str(&dll)),
                ("name", Json::str(&name)),
                ("flags", Json::int(flags)),
                ("reason", Json::str("route-A-fixed-dispatch")),
            ]));
            continue;
        }
        let live_mod = results
            .fields()
            .iter()
            .find(|(mk, _)| mk.to_lowercase() == dll.to_lowercase())
            .map(|(mk, _)| mk.clone());
        let live_mod = match live_mod {
            Some(m) => m,
            None => {
                skipped.push(obj(vec![
                    ("dll", Json::str(&dll)),
                    ("name", Json::str(&name)),
                    ("flags", Json::int(flags)),
                    ("reason", Json::str("module-not-in-image")),
                ]));
                continue;
            }
        };
        let bare = flags & 8 != 0 || prefix.is_empty();
        let init_name = if bare {
            "Init".to_string()
        } else {
            format!("{prefix}_Init")
        };
        if results
            .get(&live_mod)
            .and_then(|m| m.get(&init_name))
            .is_none()
        {
            skipped.push(obj(vec![
                ("dll", Json::str(&dll)),
                ("name", Json::str(&name)),
                ("flags", Json::int(flags)),
                ("reason", Json::str("init-name-missing")),
                ("init_name", Json::str(&init_name)),
            ]));
            continue;
        }
        let export_names: Vec<String> = ["PowerDown", "PowerUp"]
            .iter()
            .map(|slot| {
                if bare {
                    slot.to_string()
                } else {
                    format!("{prefix}_{slot}")
                }
            })
            .collect();
        for export_name in export_names {
            let live_entry = match results
                .get(&live_mod)
                .and_then(|m| m.get(&export_name))
                .cloned()
            {
                Some(e) => e,
                None => {
                    skipped.push(obj(vec![
                        ("dll", Json::str(&dll)),
                        ("name", Json::str(&name)),
                        ("export", Json::str(&export_name)),
                        ("flags", Json::int(flags)),
                        ("reason", Json::str("export-not-in-image")),
                    ]));
                    continue;
                }
            };
            if fs(&live_entry, "export_kind") == Some("data") {
                skipped.push(obj(vec![
                    ("dll", Json::str(&dll)),
                    ("name", Json::str(&name)),
                    ("export", Json::str(&export_name)),
                    ("reason", Json::str("data-export")),
                ]));
                continue;
            }
            let old_tier = live_entry
                .get("sig_confidence")
                .cloned()
                .unwrap_or(Json::Null);
            if !matches!(fs(&live_entry, "sig_confidence"), Some("low") | Some("none")) {
                skipped.push(obj(vec![
                    ("dll", Json::str(&dll)),
                    ("name", Json::str(&name)),
                    ("export", Json::str(&export_name)),
                    (
                        "reason",
                        Json::str(&format!(
                            "tier-already-{}",
                            fs(&live_entry, "sig_confidence").unwrap_or("None")
                        )),
                    ),
                ]));
                continue;
            }
            let evidence = evidence_of(&live_entry);
            if evidence.iter().any(|t| {
                [
                    "forwarder",
                    "tailcall-alias",
                    "thunk",
                    "split",
                    "hold",
                    "dispute",
                    "conflict",
                ]
                .iter()
                .any(|b| t.contains(b))
            }) {
                skipped.push(obj(vec![
                    ("dll", Json::str(&dll)),
                    ("name", Json::str(&name)),
                    ("export", Json::str(&export_name)),
                    ("reason", Json::str("blocked-tag")),
                ]));
                continue;
            }
            let old_proto = fs(&live_entry, "prototype").unwrap_or("").to_string();
            let filed_argc = simple_prototype_argc(&old_proto);
            let new_proto = if fs(&live_entry, "sig_confidence") == Some("low") {
                if filed_argc != Some(1) {
                    skipped.push(obj(vec![
                        ("dll", Json::str(&dll)),
                        ("name", Json::str(&name)),
                        ("export", Json::str(&export_name)),
                        ("reason", Json::str("filed-argc-not-1")),
                        (
                            "filed_argc",
                            filed_argc.map(Json::int).unwrap_or(Json::Null),
                        ),
                    ]));
                    continue;
                }
                old_proto.clone()
            } else {
                format!("DWORD {export_name}(DWORD a0);")
            };
            let tags = [
                "v5:source:engine:qemu-suspend-enum",
                "round22:qemu-suspend-enum",
            ];
            changes.push(obj(vec![
                ("module", Json::str(&live_mod)),
                ("export", Json::str(&export_name)),
                ("mechanism", Json::str("qemu-suspend-enum")),
                ("route", Json::str("B")),
                ("flags", Json::int(flags)),
                ("prefix", Json::str(&prefix)),
                ("dll", Json::str(&dll)),
                ("active_name", Json::str(&name)),
                ("key", entry.get("key").cloned().unwrap_or(Json::Null)),
                (
                    "observations",
                    Json::Arr(
                        farr(entry, "observations")
                            .iter()
                            .map(|o| o.get("result_file").cloned().unwrap_or(Json::Null))
                            .collect(),
                    ),
                ),
                ("old_prototype", Json::str(&old_proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", old_tier),
                ("new_tier", Json::str("medium")),
                (
                    "tags_added",
                    Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                ),
            ]));
            if let Some(e) = results
                .get_mut(&live_mod)
                .and_then(|m| m.get_mut(&export_name))
            {
                let mut ev = evidence_of(e);
                for tag in tags {
                    if !ev.iter().any(|t| t == tag) {
                        ev.push(tag.to_string());
                    }
                }
                e.set("prototype", Json::str(&new_proto));
                e.set("sig_confidence", Json::str("medium"));
                e.set("sig_source", Json::str("inferred"));
                set_evidence(e, ev);
            }
        }
    }
    (changes, skipped)
}

fn split_sites(record: &Json) -> Option<i64> {
    for t in evidence_of(record) {
        if let Some(rest) = t.strip_prefix("callsites:") {
            if let Some(num) = rest.strip_suffix("-split") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    return num.parse().ok();
                }
            }
        }
    }
    None
}

fn split_eligible(
    record: &Json,
    row: &Json,
    own: Option<&Json>,
    require_split: bool,
) -> (bool, String) {
    if fi(row, "verdict") != Some(1) {
        return (false, "verdict does not adjudicate".into());
    }
    let measured = match fi(row, "measured_argc") {
        Some(m) => m,
        None => return (false, "measured argc unknown".into()),
    };
    if fs(record, "sig_confidence") != Some("medium") {
        return (false, "tier is not medium".into());
    }
    if fs(record, "export_kind") == Some("data") {
        return (false, "data export".into());
    }
    let filed = parse_prototype_argc(fs(record, "prototype").unwrap_or(""));
    let filed = match filed {
        Some(f) => f,
        None => return (false, "filed argc unknown".into()),
    };
    if filed != measured {
        return (false, "measured argc != filed argc".into());
    }
    let own = match own.filter(|o| o.truthy()) {
        Some(o) => o,
        None => return (false, "no owncode".into()),
    };
    let own_argc = match fi(own, "argc") {
        Some(a) => a,
        None => return (false, "no own-code argc".into()),
    };
    if own_argc != measured {
        return (false, "own-code argc != measured argc".into());
    }
    if fs(own, "wrapper_shape").unwrap_or("none") != "none" {
        return (false, "wrapper body".into());
    }
    if require_split {
        match split_sites(record) {
            None => return (false, "no callsite split to adjudicate".into()),
            Some(n) if n < 5 => {
                return (false, "split site count below high bar".into())
            }
            _ => {}
        }
    }
    let others: Vec<String> = evidence_of(record)
        .into_iter()
        .filter(|t| {
            !(t.starts_with("callsites:")
                && t.strip_prefix("callsites:")
                    .and_then(|r| r.strip_suffix("-split"))
                    .map(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                    .unwrap_or(false))
        })
        .collect();
    if others.iter().any(|t| {
        [
            "dispute",
            "conflict",
            "round10:held",
            "round11:holds",
            "withdrawn",
            "ghidra:disagree",
            "forwarder:",
        ]
        .iter()
        .any(|b| t.contains(b))
    }) {
        return (false, "block tag present".into());
    }
    (
        true,
        "live test released both shapes; callsite votes are dead-arg votes".into(),
    )
}

pub fn apply_qemu_split_adjudication(
    results: &mut Json,
    rows: &[Json],
    analyses: &[Json],
) -> (Vec<Json>, Json) {
    let owncode = crate::layers_agree::owncode_map(analyses);
    let mod_by_lower: HashMap<String, String> = results
        .fields()
        .iter()
        .map(|(m, _)| (m.to_lowercase(), m.clone()))
        .collect();
    let mut changes: Vec<Json> = Vec::new();
    let mut held: Vec<Json> = Vec::new();
    for row in rows {
        let (mod_, name) = match (fs(row, "module"), fs(row, "name")) {
            (Some(m), Some(n)) => (m.to_string(), n.to_string()),
            _ => {
                held.push(obj(vec![
                    (
                        "module",
                        row.get("module").cloned().unwrap_or(Json::Null),
                    ),
                    ("name", row.get("name").cloned().unwrap_or(Json::Null)),
                    ("reason", Json::str("row lacks module/name")),
                ]));
                continue;
            }
        };
        let actual_mod = mod_by_lower.get(&mod_.to_lowercase()).cloned();
        let record = actual_mod
            .as_ref()
            .and_then(|am| results.get(am))
            .and_then(|recs| recs.get(&name))
            .cloned();
        let (actual_mod, record) = match (actual_mod, record) {
            (Some(am), Some(r)) => (am, r),
            _ => {
                held.push(obj(vec![
                    ("module", Json::str(&mod_)),
                    ("name", Json::str(&name)),
                    ("reason", Json::str("record not in results")),
                ]));
                continue;
            }
        };
        let own = owncode.get(&(mod_.to_lowercase(), name.clone())).copied();
        let (ok, reason) = split_eligible(&record, row, own, true);
        if !ok {
            held.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("name", Json::str(&name)),
                ("reason", Json::str(&reason)),
            ]));
            continue;
        }
        let tag = format!(
            "qemu:split-adjudicated-{}",
            fi(row, "measured_argc").unwrap_or(0)
        );
        if let Some(e) = results.get_mut(&actual_mod).and_then(|m| m.get_mut(&name)) {
            let mut tags = evidence_of(e);
            if !tags.contains(&tag) {
                tags.push(tag.clone());
            }
            set_evidence(e, tags);
            e.set("sig_confidence", Json::str("high"));
        }
        changes.push(obj(vec![
            ("module", Json::str(&actual_mod)),
            ("name", Json::str(&name)),
            ("batch", row.get("batch").cloned().unwrap_or(Json::Null)),
            ("shard", row.get("shard").cloned().unwrap_or(Json::Null)),
            ("phys", row.get("phys").cloned().unwrap_or(Json::Null)),
            ("test", row.get("test").cloned().unwrap_or(Json::Null)),
            (
                "measured_argc",
                row.get("measured_argc").cloned().unwrap_or(Json::Null),
            ),
            (
                "filed_argc",
                parse_prototype_argc(fs(&record, "prototype").unwrap_or(""))
                    .map(Json::int)
                    .unwrap_or(Json::Null),
            ),
            (
                "split_sites",
                split_sites(&record).map(Json::int).unwrap_or(Json::Null),
            ),
            ("old_tier", Json::str("medium")),
            ("new_tier", Json::str("high")),
            ("reason", Json::str(&reason)),
            ("tags_added", Json::Arr(vec![Json::str(&tag)])),
        ]));
    }
    // twin transfer
    let anchor_changes = changes.clone();
    let mut rvas: HashMap<(String, String), i64> = HashMap::new();
    for a in analyses {
        let mod_ = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let (Some(name), Some(rva)) = (fs(e, "name"), fi(e, "rva")) {
                if !name.is_empty() {
                    rvas.insert((mod_.clone(), name.to_string()), rva);
                }
            }
        }
    }
    let mut twin_changes: Vec<Json> = Vec::new();
    let mut twin_held: Vec<Json> = Vec::new();
    for anchor in &anchor_changes {
        let anchor_mod = fs(anchor, "module").unwrap_or("").to_string();
        let name = fs(anchor, "name").unwrap_or("").to_string();
        let twin_lower = {
            let low = anchor_mod.to_lowercase();
            if let Some(rest) = low.strip_prefix("k.") {
                rest.to_string()
            } else {
                format!("k.{low}")
            }
        };
        let twin_actual = match mod_by_lower.get(&twin_lower) {
            Some(m) => m.clone(),
            None => {
                twin_held.push(obj(vec![
                    ("module", Json::str(&twin_lower)),
                    ("name", Json::str(&name)),
                    ("reason", Json::str("no twin module in results")),
                ]));
                continue;
            }
        };
        let twin = match results.get(&twin_actual).and_then(|m| m.get(&name)).cloned() {
            Some(t) => t,
            None => {
                twin_held.push(obj(vec![
                    ("module", Json::str(&twin_actual)),
                    ("name", Json::str(&name)),
                    ("reason", Json::str("no twin record")),
                ]));
                continue;
            }
        };
        let anchor_record = match results
            .get(&anchor_mod)
            .and_then(|m| m.get(&name))
            .cloned()
        {
            Some(r) => r,
            None => {
                twin_held.push(obj(vec![
                    ("module", Json::str(&twin_actual)),
                    ("name", Json::str(&name)),
                    ("reason", Json::str("anchor record missing")),
                ]));
                continue;
            }
        };
        if fs(&twin, "prototype").unwrap_or("") != fs(&anchor_record, "prototype").unwrap_or("") {
            twin_held.push(obj(vec![
                ("module", Json::str(&twin_actual)),
                ("name", Json::str(&name)),
                ("reason", Json::str("twin prototype differs")),
            ]));
            continue;
        }
        let twin_rows: Vec<&Json> = rows
            .iter()
            .filter(|r| {
                fs(r, "module").unwrap_or("").to_lowercase() == twin_lower
                    && fs(r, "name") == Some(name.as_str())
            })
            .collect();
        let twin_row = match twin_rows.iter().find(|r| fi(r, "verdict") == Some(1)) {
            Some(r) => (*r).clone(),
            None => {
                twin_held.push(obj(vec![
                    ("module", Json::str(&twin_actual)),
                    ("name", Json::str(&name)),
                    (
                        "reason",
                        Json::str(if twin_rows.is_empty() {
                            "no live row for twin"
                        } else {
                            "no verdict-1 live row for twin"
                        }),
                    ),
                ]));
                continue;
            }
        };
        let own_t = owncode.get(&(twin_lower.clone(), name.clone())).copied();
        let (ok, why) = split_eligible(&twin, &twin_row, own_t, false);
        if !ok {
            twin_held.push(obj(vec![
                ("module", Json::str(&twin_actual)),
                ("name", Json::str(&name)),
                ("reason", Json::str(&why)),
            ]));
            continue;
        }
        let anchor_rva = rvas.get(&(anchor_mod.to_lowercase(), name.clone())).copied();
        let twin_rva = rvas.get(&(twin_lower.clone(), name.clone())).copied();
        let (anchor_rva, twin_rva) = match (anchor_rva, twin_rva) {
            (Some(a), Some(t)) => (a, t),
            _ => {
                twin_held.push(obj(vec![
                    ("module", Json::str(&twin_actual)),
                    ("name", Json::str(&name)),
                    ("reason", Json::str("export rva unknown")),
                ]));
                continue;
            }
        };
        if anchor_rva != twin_rva {
            twin_held.push(obj(vec![
                ("module", Json::str(&twin_actual)),
                ("name", Json::str(&name)),
                (
                    "reason",
                    Json::str(&format!(
                        "rva differs (0x{anchor_rva:x} vs 0x{twin_rva:x})"
                    )),
                ),
            ]));
            continue;
        }
        let own_a = owncode
            .get(&(anchor_mod.to_lowercase(), name.clone()))
            .copied();
        let fp_a = twin_fingerprint(own_a);
        let fp_t = twin_fingerprint(own_t);
        if fp_a.is_none() || fp_t.is_none() || fp_a != fp_t {
            twin_held.push(obj(vec![
                ("module", Json::str(&twin_actual)),
                ("name", Json::str(&name)),
                ("reason", Json::str("twin fingerprint differs")),
            ]));
            continue;
        }
        let is_wrapper = |own: Option<&Json>| {
            own.map(|o| {
                o.get("is_stub").map(|v| v.truthy()).unwrap_or(false)
                    || o.get("is_thunk").map(|v| v.truthy()).unwrap_or(false)
                    || o.get("is_tailcall_alias")
                        .map(|v| v.truthy())
                        .unwrap_or(false)
            })
            .unwrap_or(false)
        };
        if is_wrapper(own_a) || is_wrapper(own_t) {
            let has_targets = |own: Option<&Json>| {
                own.and_then(|o| o.get("call_targets"))
                    .map(|v| v.truthy())
                    .unwrap_or(false)
            };
            if has_targets(own_a) || has_targets(own_t) {
                twin_held.push(obj(vec![
                    ("module", Json::str(&twin_actual)),
                    ("name", Json::str(&name)),
                    ("reason", Json::str("wrapper-direct-call")),
                ]));
                continue;
            }
        }
        let tag = format!(
            "qemu:split-adjudicated-twin-{}",
            fi(&twin_row, "measured_argc").unwrap_or(0)
        );
        if let Some(e) = results.get_mut(&twin_actual).and_then(|m| m.get_mut(&name)) {
            let mut tags = evidence_of(e);
            if !tags.contains(&tag) {
                tags.push(tag.clone());
            }
            set_evidence(e, tags);
            e.set("sig_confidence", Json::str("high"));
        }
        twin_changes.push(obj(vec![
            ("module", Json::str(&twin_actual)),
            ("name", Json::str(&name)),
            ("mechanism", Json::str("qemu-split-twin-transfer")),
            ("anchor", Json::str(&format!("{anchor_mod}:{name}"))),
            ("batch", twin_row.get("batch").cloned().unwrap_or(Json::Null)),
            ("shard", twin_row.get("shard").cloned().unwrap_or(Json::Null)),
            ("phys", twin_row.get("phys").cloned().unwrap_or(Json::Null)),
            ("test", twin_row.get("test").cloned().unwrap_or(Json::Null)),
            (
                "measured_argc",
                twin_row.get("measured_argc").cloned().unwrap_or(Json::Null),
            ),
            (
                "filed_argc",
                parse_prototype_argc(fs(&twin, "prototype").unwrap_or(""))
                    .map(Json::int)
                    .unwrap_or(Json::Null),
            ),
            ("rva", Json::str(&format!("{twin_rva:#x}"))),
            ("old_tier", Json::str("medium")),
            ("new_tier", Json::str("high")),
            (
                "reason",
                Json::str(
                    "twin of split-adjudicated record; own verdict-1 live row and identical body",
                ),
            ),
            ("tags_added", Json::Arr(vec![Json::str(&tag)])),
        ]));
    }
    let n_twin_changes = twin_changes.len();
    let n_twin_held = twin_held.len();
    changes.extend(twin_changes);
    held.extend(twin_held);
    let stats = obj(vec![
        ("changes", Json::int(changes.len() as i64)),
        ("held", Json::int(held.len() as i64)),
        ("candidates", Json::int(rows.len() as i64)),
        ("twin_changes", Json::int(n_twin_changes as i64)),
        ("twin_held", Json::int(n_twin_held as i64)),
        ("held_entries", Json::Arr(held)),
    ]);
    (changes, stats)
}

pub fn apply_qemu_arity_refutation(
    results: &mut Json,
    calls: &[Json],
) -> (Vec<Json>, Vec<Json>) {
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for row in calls {
        let tc = match row.get("test_call") {
            Some(t @ Json::Obj(_)) => t.clone(),
            _ => continue,
        };
        if row.get("is_data").map(|v| v.truthy()).unwrap_or(false) {
            continue;
        }
        let result_ret = farr(row, "result_ret");
        if result_ret.first().and_then(|v| v.as_str()) != Some("PASS") {
            continue;
        }
        let test_argc = fi(&tc, "argc").unwrap_or(0);
        if test_argc < 1 {
            continue;
        }
        let kinds = arg_kinds_of(&tc);
        if qemu_call_is_weak_all_zero(&kinds) {
            continue;
        }
        let module_raw = fs(row, "module").unwrap_or("");
        let module = module_raw.to_lowercase();
        let live_key = if results.get(module_raw).map(|m| m.truthy()).unwrap_or(false) {
            module_raw.to_string()
        } else {
            module.clone()
        };
        let base = match results
            .get(&live_key)
            .and_then(|m| resolve_qemu_pass_base(m, fs(row, "name").unwrap_or("")))
        {
            Some(b) => b,
            None => continue,
        };
        let entry = match results.get(&live_key).and_then(|m| m.get(&base)).cloned() {
            Some(e) => e,
            None => continue,
        };
        let proto = fs(&entry, "prototype").unwrap_or("").trim_end_matches(';');
        let (ret, _types, filed_argc) = parse_prototype(proto);
        let is_placeholder =
            proto.trim().trim_end_matches(';') == format!("void *{base}(void)");
        if filed_argc != Some(0) || !is_placeholder {
            continue;
        }
        if qemu_call_is_weak_void_zero_scalars(ret.as_deref(), &kinds, fs(row, "line_ret")) {
            continue;
        }
        let evidence = evidence_of(&entry);
        if evidence.iter().any(|t| {
            t.contains("forwarder") || t.contains("thunk") || t.contains("tailcall-alias")
        }) {
            held.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&base)),
                ("reason", Json::str("forwarder/thunk/alias record")),
                ("test_argc", Json::int(test_argc)),
                ("test", row.get("key").cloned().unwrap_or(Json::Null)),
            ]));
            continue;
        }
        if stream_entry_verb(&base).is_some() {
            held.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&base)),
                ("reason", Json::str("stream-driver entry")),
                ("test_argc", Json::int(test_argc)),
                ("test", row.get("key").cloned().unwrap_or(Json::Null)),
            ]));
            continue;
        }
        let twin_mod = if let Some(rest) = module.strip_prefix("k.") {
            rest.to_string()
        } else {
            format!("k.{module}")
        };
        let twin = results
            .get(&twin_mod)
            .and_then(|m| m.get(&base))
            .cloned()
            .unwrap_or(Json::Obj(vec![]));
        let twin_proto = fs(&twin, "prototype").unwrap_or("").trim_end_matches(';');
        let (_tret, _ttypes, twin_argc) = parse_prototype(twin_proto);
        let twin_placeholder =
            twin_proto.trim().trim_end_matches(';') == format!("void *{base}(void)");
        if !matches!(fs(&twin, "sig_confidence"), Some("medium") | Some("high"))
            || twin_argc.map(|a| a as i64) != Some(test_argc)
            || twin_placeholder
        {
            held.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&base)),
                (
                    "reason",
                    Json::str(&format!(
                        "no usable kernel twin with argc == test argc {test_argc}"
                    )),
                ),
                ("test_argc", Json::int(test_argc)),
                ("test", row.get("key").cloned().unwrap_or(Json::Null)),
            ]));
            continue;
        }
        let tag = "round10:qemu-arity-refutation";
        changes.push(obj(vec![
            ("module", Json::str(&module)),
            ("export", Json::str(&base)),
            ("mechanism", Json::str("qemu-arity-refutation")),
            (
                "old_prototype",
                entry.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            (
                "new_prototype",
                twin.get("prototype").cloned().unwrap_or(Json::Null),
            ),
            (
                "old_tier",
                entry.get("sig_confidence").cloned().unwrap_or(Json::Null),
            ),
            ("new_tier", Json::str("medium")),
            ("test_argc", Json::int(test_argc)),
            ("test", row.get("key").cloned().unwrap_or(Json::Null)),
            ("twin_module", Json::str(&twin_mod)),
        ]));
        if let Some(e) = results.get_mut(&live_key).and_then(|m| m.get_mut(&base)) {
            let mut ev = evidence_of(e);
            if !ev.iter().any(|t| t == tag) {
                ev.push(tag.to_string());
            }
            e.set(
                "prototype",
                twin.get("prototype").cloned().unwrap_or(Json::Null),
            );
            e.set("sig_confidence", Json::str("medium"));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, ev);
        }
    }
    (changes, held)
}
