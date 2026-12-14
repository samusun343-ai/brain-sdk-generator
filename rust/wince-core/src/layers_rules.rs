//! Remaining infer_rules promotions: NAND consensus, forwarder
//! propagation, measured-twin (+ QEMU call realness helpers) and
//! the QEMU unobserved-forwarder veto builder.

use crate::infer::{
    evidence_of, farr, fi, fs, ghidra_kind, has_caller_setup, obj, set_evidence,
    sorted_keys, stream_entry_verb,
};
use crate::layers_agree::{owncode_map, parse_filed_argc, VetoSet};
use crate::layers_internal::forwarder_target_from_tags;
use crate::model::{parse_prototype, Json};
use std::collections::{BTreeMap, HashMap, HashSet};

pub type VerifiedMap = HashMap<(String, String), Json>;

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

fn nand_agreeing_sites(evidence: &[String]) -> i64 {
    let mut best = 0i64;
    for e in evidence {
        // re.match('nand:callsites:(\d+)-agree$', e)
        if let Some(rest) = e.strip_prefix("nand:callsites:") {
            if let Some(num) = rest.strip_suffix("-agree") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    if let Ok(n) = num.parse::<i64>() {
                        best = best.max(n);
                    }
                }
            }
        }
    }
    best
}

fn nand_ghidra_kind(
    entry: &Json,
    mod_: &str,
    key: &str,
    ghidra_argc: Option<&Json>,
) -> Option<&'static str> {
    if let Some(k) = ghidra_kind(fs(entry, "ghidra_prototype")) {
        return Some(k);
    }
    if let Some(g) = ghidra_argc {
        let fn_ = g.get(&mod_.to_lowercase()).and_then(|m| m.get(key));
        let sig = fn_.and_then(|f| fs(f, "signature"));
        if let Some(k) = ghidra_kind(sig) {
            return Some(k);
        }
    }
    if evidence_of(entry)
        .iter()
        .any(|t| t == "layers:ghidra-analyzer:void-sig")
    {
        return Some("void");
    }
    None
}

pub fn apply_nand_consensus_promotion(
    results: &mut Json,
    exclude: &HashSet<(String, String)>,
    ghidra_argc: Option<&Json>,
) -> Vec<Json> {
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let keys = results.get(&mod_).map(sorted_keys).unwrap_or_default();
        for key in keys {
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
            let (_ret, _types, argc) = parse_prototype(
                fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            match argc {
                Some(a) if a >= 1 => {}
                _ => continue,
            }
            let evidence = evidence_of(&entry);
            if nand_agreeing_sites(&evidence) < 2 {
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
            if stream_entry_verb(&key).is_some() {
                continue;
            }
            if !matches!(
                nand_ghidra_kind(&entry, &mod_, &key, ghidra_argc),
                Some("void") | Some("invented")
            ) {
                continue;
            }
            let tags = ["v5:source:engine:nand-consensus", "round32:nand-consensus"];
            let mut new_evidence = evidence.clone();
            for tag in tags {
                if !new_evidence.iter().any(|t| t == tag) {
                    new_evidence.push(tag.to_string());
                }
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("nand-consensus")),
                (
                    "nand_agreeing_sites",
                    Json::int(nand_agreeing_sites(&new_evidence)),
                ),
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
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                e.set("sig_confidence", Json::str("medium"));
                set_evidence(e, new_evidence);
            }
        }
    }
    changes
}

pub fn apply_forwarder_propagation_promotion(
    results: &mut Json,
    analyses: &[Json],
    veto: &VetoSet,
    exclude: &HashSet<(String, String)>,
) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut site_max: HashMap<(String, String), i64> = HashMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            let key = match fs(cs, "target_key") {
                Some(k) => k.to_string(),
                None => continue,
            };
            let argc = match fi(cs, "argc") {
                Some(v) => v,
                None => continue,
            };
            let e = site_max.entry((dll, key)).or_insert(0);
            *e = (*e).max(argc);
        }
    }
    let mut fwd_out: HashMap<(String, String), (String, String)> = HashMap::new();
    let mut fwd_in: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
    for (mod_, recs) in results.fields() {
        for (key, entry) in recs.fields() {
            if let Some((target_mod, target_name)) =
                forwarder_target_from_tags(&evidence_of(entry), mod_)
            {
                let tgt = (
                    target_mod.to_lowercase(),
                    target_name.unwrap_or_else(|| key.clone()),
                );
                fwd_out.insert((mod_.to_lowercase(), key.clone()), tgt.clone());
                fwd_in
                    .entry(tgt)
                    .or_default()
                    .push((mod_.to_lowercase(), key.clone()));
            }
        }
    }
    let usable_same_proto = |results: &Json, mod_lower: &str, key: &str, entry: &Json| -> bool {
        let other = results
            .get(mod_lower)
            .or_else(|| results.get(&mod_lower.to_lowercase()))
            .and_then(|m| m.get(key));
        match other {
            Some(o) => {
                matches!(fs(o, "sig_confidence"), Some("medium") | Some("high"))
                    && o.get("prototype") == entry.get("prototype")
            }
            None => false,
        }
    };
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let keys = results.get(&mod_).map(sorted_keys).unwrap_or_default();
        for key in keys {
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
            let evidence = evidence_of(&entry);
            if evidence
                .iter()
                .any(|t| QEMU_FORWARDER_BLOCK.iter().any(|b| t.contains(b)))
            {
                continue;
            }
            let filed = match parse_filed_argc(&entry) {
                Some(f) => f,
                None => continue,
            };
            if site_max
                .get(&(mod_.to_lowercase(), key.clone()))
                .copied()
                .unwrap_or(0)
                > filed
            {
                continue;
            }
            if let Some(own) = owncode
                .get(&(mod_.to_lowercase(), key.clone()))
                .copied()
                .filter(|o| o.truthy())
            {
                if let Some(pt) = fi(own, "passthrough_argc") {
                    if pt > filed {
                        continue;
                    }
                }
                if let Some(oa) = fi(own, "argc") {
                    if oa != filed {
                        continue;
                    }
                }
            }
            let mut fire = false;
            if let Some(tgt) = fwd_out.get(&(mod_.to_lowercase(), key.clone())) {
                if !veto.contains(tgt)
                    && usable_same_proto(results, &tgt.0, &tgt.1, &entry)
                {
                    fire = true;
                }
            }
            if !fire && !veto.contains(&(mod_.to_lowercase(), key.clone())) {
                if let Some(sources) = fwd_in.get(&(mod_.to_lowercase(), key.clone())) {
                    for (sm, sn) in sources {
                        if usable_same_proto(results, sm, sn, &entry) {
                            fire = true;
                            break;
                        }
                    }
                }
            }
            if !fire {
                continue;
            }
            let tags = ["round9:forwarder-propagation"];
            let mut new_evidence = evidence.clone();
            for tag in tags {
                if !new_evidence.iter().any(|t| t == tag) {
                    new_evidence.push(tag.to_string());
                }
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("forwarder-propagation")),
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
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                e.set("sig_confidence", Json::str("medium"));
                set_evidence(e, new_evidence);
            }
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// QEMU call realness + measured twin
// ---------------------------------------------------------------------------

fn is_hex_literal(s: &str) -> bool {
    // re.fullmatch('0[xX0-9a-fA-F]*[uUlL]*', s)
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] != b'0' {
        return false;
    }
    let mut i = 1;
    while i < bytes.len()
        && (bytes[i] == b'x'
            || bytes[i] == b'X'
            || bytes[i].is_ascii_hexdigit())
    {
        i += 1;
    }
    while i < bytes.len() && matches!(bytes[i], b'u' | b'U' | b'l' | b'L') {
        i += 1;
    }
    i == bytes.len()
}

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn qemu_call_is_weak_all_zero(arg_kinds: &[String]) -> bool {
    !arg_kinds.is_empty() && arg_kinds.iter().all(|k| k == "zero")
}

pub fn qemu_call_is_weak_void_zero_scalars(
    ret: Option<&str>,
    arg_kinds: &[String],
    line_ret: Option<&str>,
) -> bool {
    if ret != Some("void") || arg_kinds.is_empty() {
        return false;
    }
    let scalars: Vec<&String> = arg_kinds
        .iter()
        .filter(|k| matches!(k.as_str(), "zero" | "nonzero-const"))
        .collect();
    if scalars.is_empty() || !scalars.iter().all(|k| *k == "zero") {
        return false;
    }
    line_ret.map(is_hex_literal).unwrap_or(false)
}

pub fn qemu_call_realness(
    arg_kinds: &[String],
    line_ret: Option<&str>,
    line_kind: Option<&str>,
    ret: Option<&str>,
) -> (bool, &'static str, Vec<&'static str>) {
    if arg_kinds.is_empty() {
        return (true, "real", vec!["argc-0"]);
    }
    if qemu_call_is_weak_all_zero(arg_kinds) {
        return (false, "not-real", vec!["all-zero-args"]);
    }
    if qemu_call_is_weak_void_zero_scalars(ret, arg_kinds, line_ret) {
        return (false, "not-real", vec!["void-zero-scalars-unobserved"]);
    }
    if !arg_kinds
        .iter()
        .any(|k| matches!(k.as_str(), "buf" | "string" | "nonzero-const" | "var"))
    {
        return (false, "not-real", vec!["no-real-arg-kind"]);
    }
    let observed = line_ret.map(is_identifier).unwrap_or(false)
        || line_kind.map(|k| k.starts_with("assertion")).unwrap_or(false);
    if observed {
        return (true, "strong", vec!["real-arg-observed"]);
    }
    if arg_kinds.iter().any(|k| k == "buf") {
        return (true, "strong", vec!["real-arg-buffer-channel"]);
    }
    (true, "real", vec!["real-arg-unobserved"])
}

pub fn apply_measured_twin_promotion(
    results: &mut Json,
    verified: &VerifiedMap,
    exclude: &HashSet<(String, String)>,
) -> Vec<Json> {
    let mut changes = Vec::new();
    for mod_ in sorted_keys(results) {
        let keys = results.get(&mod_).map(sorted_keys).unwrap_or_default();
        for key in keys {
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
            let evidence = evidence_of(&entry);
            if evidence
                .iter()
                .any(|t| QEMU_FORWARDER_BLOCK.iter().any(|b| t.contains(b)))
            {
                continue;
            }
            if evidence
                .iter()
                .any(|t| t.contains("thunk") || t.contains("tailcall-alias"))
            {
                continue;
            }
            let mod_lower = mod_.to_lowercase();
            let twin_mod = if let Some(rest) = mod_lower.strip_prefix("k.") {
                rest.to_string()
            } else {
                format!("k.{mod_lower}")
            };
            let twin = results
                .get(&twin_mod)
                .or_else(|| results.get(&twin_mod.to_lowercase()))
                .and_then(|m| m.get(&key))
                .cloned();
            let twin = match twin {
                Some(t) => t,
                None => continue,
            };
            if !matches!(fs(&twin, "sig_confidence"), Some("medium") | Some("high")) {
                continue;
            }
            if twin.get("prototype") != entry.get("prototype") {
                continue;
            }
            let v = match verified.get(&(twin_mod.to_lowercase(), key.clone())) {
                Some(v) if v.truthy() => v.clone(),
                _ => continue,
            };
            if !matches!(
                fs(&v, "category"),
                Some("user-direct") | Some("user-direct-already-pass")
            ) {
                continue;
            }
            if !matches!(v.get("state"), None | Some(Json::Null))
                && fs(&v, "state") != Some("success")
            {
                continue;
            }
            if v.get("is_data").map(|x| x.truthy()).unwrap_or(false)
                || !v.get("has_call").map(|x| x.truthy()).unwrap_or(false)
            {
                continue;
            }
            let (ret, _types, argc) = parse_prototype(
                fs(&entry, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            let argc = match argc {
                Some(a) => a as i64,
                None => continue,
            };
            if let Some(va) = fi(&v, "argc") {
                if va != argc {
                    continue;
                }
            }
            let arg_kinds: Vec<String> = farr(&v, "arg_kinds")
                .iter()
                .filter_map(|k| k.as_str().map(|s| s.to_string()))
                .collect();
            if qemu_call_is_weak_all_zero(&arg_kinds) {
                continue;
            }
            if qemu_call_is_weak_void_zero_scalars(
                ret.as_deref(),
                &arg_kinds,
                fs(&v, "line_ret"),
            ) {
                continue;
            }
            let (is_real, strength, _reasons) = qemu_call_realness(
                &arg_kinds,
                fs(&v, "line_ret"),
                fs(&v, "line_kind"),
                ret.as_deref(),
            );
            if !is_real {
                continue;
            }
            if stream_entry_verb(&key).is_some() {
                continue;
            }
            if argc == 0 && has_caller_setup(&evidence) {
                continue;
            }
            let tags = ["v5:source:engine:qemu-pass-fresh", "round9:measured-twin"];
            let mut new_evidence = evidence.clone();
            for tag in tags {
                if !new_evidence.iter().any(|t| t == tag) {
                    new_evidence.push(tag.to_string());
                }
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_)),
                ("export", Json::str(&key)),
                ("mechanism", Json::str("measured-twin")),
                ("twin_module", Json::str(&twin_mod)),
                (
                    "twin_tier",
                    twin.get("sig_confidence").cloned().unwrap_or(Json::Null),
                ),
                ("qemu_test", v.get("test").cloned().unwrap_or(Json::Null)),
                ("qemu_argc", v.get("argc").cloned().unwrap_or(Json::Null)),
                (
                    "qemu_arg_kinds",
                    v.get("arg_kinds")
                        .cloned()
                        .unwrap_or_else(|| Json::Arr(vec![])),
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
            if let Some(e) = results.get_mut(&mod_).and_then(|m| m.get_mut(&key)) {
                e.set("sig_confidence", Json::str("medium"));
                set_evidence(e, new_evidence);
            }
        }
    }
    changes
}

fn qemu_forwarder_return_observed(ret: Option<&str>, line_ret: Option<&str>) -> bool {
    if ret == Some("void") {
        return false;
    }
    match line_ret {
        Some(s) => !is_hex_literal(s),
        None => false,
    }
}

pub fn build_qemu_unobserved_forwarder_targets(
    results: &Json,
    verified: &VerifiedMap,
) -> VetoSet {
    let mut sorted: Vec<(&(String, String), &Json)> = verified.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut veto: VetoSet = HashSet::new();
    for ((mod_, key), v) in sorted {
        if fs(v, "category") != Some("forwarder-via-target") {
            continue;
        }
        let entry = results
            .get(mod_)
            .or_else(|| results.get(&mod_.to_lowercase()))
            .and_then(|m| m.get(key));
        let entry = match entry {
            Some(e) => e,
            None => continue,
        };
        let (ret, _t, _a) = parse_prototype(
            fs(entry, "prototype").unwrap_or("").trim_end_matches(';'),
        );
        if qemu_forwarder_return_observed(ret.as_deref(), fs(v, "line_ret")) {
            continue;
        }
        if let Some((target_mod, target_name)) =
            forwarder_target_from_tags(&evidence_of(entry), mod_)
        {
            veto.insert((
                target_mod.to_lowercase(),
                target_name.unwrap_or_else(|| key.clone()),
            ));
        }
    }
    let mut extra: VetoSet = HashSet::new();
    for (mod_, name) in &veto {
        let twin = if let Some(rest) = mod_.strip_prefix("k.") {
            rest.to_string()
        } else {
            format!("k.{mod_}")
        };
        let a = results.get(mod_).and_then(|m| m.get(name));
        let b = results.get(&twin).and_then(|m| m.get(name));
        if let (Some(a), Some(b)) = (a, b) {
            if a.get("prototype") == b.get("prototype") {
                extra.insert((twin, name.clone()));
            }
        }
    }
    veto.extend(extra);
    veto
}

/// `_rename_layer_map_keys`: rename Ordinal_N keys in a layer map
/// using the forwarder rename map.
pub fn rename_layer_map_keys(
    layer_map: &Json,
    rename_map: &BTreeMap<(String, i64), String>,
) -> Json {
    if rename_map.is_empty() || !layer_map.truthy() {
        return layer_map.clone();
    }
    let mut out_fields = Vec::new();
    for (mod_, entries) in layer_map.fields() {
        let mut new_fields = Vec::new();
        for (key, val) in entries.fields() {
            let mut new_key = key.clone();
            if let Some(num) = key.strip_prefix("Ordinal_") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    if let Ok(ord) = num.parse::<i64>() {
                        if let Some(real) =
                            rename_map.get(&(mod_.to_lowercase(), ord))
                        {
                            if entries.get(real).is_none() {
                                new_key = real.clone();
                            }
                        }
                    }
                }
            }
            // dict assignment: later duplicate keys overwrite in
            // place, keeping first position
            match new_fields.iter_mut().find(|(k, _)| *k == new_key) {
                Some(slot) => slot.1 = val.clone(),
                None => new_fields.push((new_key, val.clone())),
            }
        }
        out_fields.push((mod_.clone(), Json::Obj(new_fields)));
    }
    Json::Obj(out_fields)
}
